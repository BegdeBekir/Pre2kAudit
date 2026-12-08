"""Minimal Kerberos AS-REQ client (RFC 4120) for read-only KDC probes.

Builds an AS-REQ without pre-authentication and classifies the KDC's answer: the account does not exist, needs
pre-authentication (with the encryption types it has keys for, from PA-ETYPE-INFO2), is disabled, or answered
with an AS-REP (pre-authentication not required). Only metadata is returned; the encrypted part of an AS-REP is
never kept or printed. ``pa_enc_timestamp`` builds RC4-HMAC pre-authentication for opt-in credential checks."""
from __future__ import annotations

import hashlib
import hmac
import os
import math
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

ETYPES = {1: "des-cbc-crc", 3: "des-cbc-md5", 17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
          23: "rc4-hmac", 24: "rc4-hmac-exp"}
ERRORS = {6: "KDC_ERR_C_PRINCIPAL_UNKNOWN", 7: "KDC_ERR_S_PRINCIPAL_UNKNOWN", 12: "KDC_ERR_POLICY", 14: "KDC_ERR_ETYPE_NOSUPP",
          18: "KDC_ERR_CLIENT_REVOKED", 23: "KDC_ERR_KEY_EXPIRED", 24: "KDC_ERR_PREAUTH_FAILED", 25: "KDC_ERR_PREAUTH_REQUIRED",
          37: "KRB_AP_ERR_SKEW", 68: "KDC_ERR_WRONG_REALM", 60: "KRB_ERR_GENERIC"}
PA_ETYPE_INFO2 = 19
PA_PAC_REQUEST = 128


# --- DER -----------------------------------------------------------------------------------------------------------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def ctx(n: int, value: bytes) -> bytes:
    return tlv(0xA0 + n, value)


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_int(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def gstr(s: str) -> bytes:
    return tlv(0x1B, s.encode("utf-8"))


def gtime(t: datetime) -> bytes:
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    tag = data[pos]
    ln = data[pos + 1]
    p = pos + 2
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(data[p:p + nb], "big")
        p += nb
    if p + ln > len(data):
        raise ValueError("truncated DER")
    return tag, data[p:p + ln], p + ln


def fields(value: bytes) -> dict:
    """Context-tagged fields of a SEQUENCE body: {n: inner value bytes (TLV)}."""
    out, p = {}, 0
    while p < len(value):
        t, v, p = read_tlv(value, p)
        if t & 0xE0 == 0xA0:
            out[t & 0x1F] = v
    return out


def items(value: bytes) -> list[bytes]:
    out, p = [], 0
    while p < len(value):
        t, v, p = read_tlv(value, p)
        out.append(v)
    return out


def as_int(v: bytes) -> int:
    _, b, _ = read_tlv(v)
    return int.from_bytes(b, "big", signed=True)


def as_str(v: bytes) -> str:
    _, b, _ = read_tlv(v)
    return b.decode("utf-8", "replace")


def principal(name_type: int, *names: str) -> bytes:
    return seq(ctx(0, der_int(name_type)), ctx(1, seq(*(gstr(n) for n in names))))


# --- messages ------------------------------------------------------------------------------------------------------

def as_req(user: str, realm: str, etypes=(18, 17, 23), nonce: int | None = None, pac: bool | None = True, extra_padata=()) -> bytes:
    """pac: True asks for a PAC, False asks for none (KERB-PA-PAC-REQUEST include-pac FALSE), None leaves the request out."""
    realm = realm.upper()
    till = datetime.now(timezone.utc) + timedelta(days=1)
    padata = list(extra_padata)
    if pac is not None:
        padata.append(seq(ctx(1, der_int(PA_PAC_REQUEST)), ctx(2, tlv(0x04, seq(ctx(0, tlv(0x01, b"\xff" if pac else b"\x00")))))))
    body = seq(ctx(0, tlv(0x03, b"\x00\x50\x80\x00\x10")),  # forwardable, renewable, canonicalize, renewable-ok
               ctx(1, principal(1, user)),
               ctx(2, gstr(realm)),
               ctx(3, principal(2, "krbtgt", realm)),
               ctx(5, gtime(till)),
               ctx(7, der_int(nonce if nonce is not None else struct.unpack(">I", os.urandom(4))[0] & 0x7FFFFFFF)),
               ctx(8, seq(*(der_int(e) for e in etypes))))
    parts = [ctx(1, der_int(5)), ctx(2, der_int(10))]
    if padata:
        parts.append(ctx(3, seq(*padata)))
    parts.append(ctx(4, body))
    return tlv(0x6A, seq(*parts))


@dataclass
class Reply:
    kind: str                      # "as-rep" | "error"
    code: int = 0
    name: str = ""
    etypes: list = field(default_factory=list)   # PA-ETYPE-INFO2 etypes (preauth required) or [enc-part etype] for AS-REP
    salts: list = field(default_factory=list)
    realm: str = ""
    text: str = ""
    ticket_len: int = 0            # AS-REP: size of the ticket's encrypted part (grows with the PAC)

    @property
    def exists(self) -> bool | None:
        if self.kind == "as-rep":
            return True
        if self.code in (25, 24, 18, 23, 14, 12):
            return True
        if self.code == 6:
            return False
        return None

    @property
    def roastable(self) -> bool:
        return self.kind == "as-rep"


def parse(data: bytes) -> Reply:
    tag, body, _ = read_tlv(data)
    if tag == 0x6B:  # AS-REP
        _, s, _ = read_tlv(body)
        f = fields(s)
        enc = fields(read_tlv(f[6])[1]) if 6 in f else {}
        tlen = 0
        if 5 in f:
            try:
                tf = fields(read_tlv(read_tlv(f[5])[1])[1])                # Ticket ::= [APPLICATION 1] SEQUENCE
                tlen = len(read_tlv(fields(read_tlv(tf[3])[1])[2])[1])    # enc-part [3] EncryptedData, cipher [2]
            except (ValueError, KeyError, IndexError):
                tlen = len(f[5])
        return Reply("as-rep", etypes=[as_int(enc[0])] if 0 in enc else [], realm=as_str(f[3]) if 3 in f else "", ticket_len=tlen)
    if tag != 0x7E:
        raise ValueError("not a Kerberos reply (tag 0x%02x)" % tag)
    _, s, _ = read_tlv(body)
    f = fields(s)
    code = as_int(f[6])
    r = Reply("error", code, ERRORS.get(code, "KDC_ERR_%d" % code), realm=as_str(f[9]) if 9 in f else "",
              text=as_str(f[11]) if 11 in f else "")
    if 12 in f:
        try:
            edata = read_tlv(f[12])[1]
            for pa in items(read_tlv(edata)[1]):
                pf = fields(pa)
                if as_int(pf[1]) != PA_ETYPE_INFO2:
                    continue
                for entry in items(read_tlv(read_tlv(pf[2])[1])[1]):
                    ef = fields(entry)
                    r.etypes.append(as_int(ef[0]))
                    r.salts.append(as_str(ef[1]) if 1 in ef else "")
        except (ValueError, KeyError, IndexError):
            pass
    return r


_UDP_ONLY: set = set()                      # KDCs whose TCP port did not connect: use UDP for them from then on


def exchange(host: str, msg: bytes, timeout: float = 5.0, port: int = 88) -> bytes:
    """One Kerberos request / reply: TCP, falling back to UDP when the TCP port does not connect (filtered 88/tcp).
    A UDP reply of KRB_ERR_RESPONSE_TOO_BIG is returned as it is (the caller sees error 52)."""
    if (host, port) not in _UDP_ONLY:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except (ConnectionRefusedError, socket.timeout, TimeoutError):
            _UDP_ONLY.add((host, port))
        else:
            return _exchange_tcp(sock, msg, timeout)
    return _exchange_udp(host, msg, timeout, port)


def _exchange_udp(host: str, msg: bytes, timeout: float, port: int) -> bytes:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.send(msg)
        return s.recv(65535)


def _exchange_tcp(sock, msg: bytes, timeout: float) -> bytes:
    with sock as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">I", len(msg)) + msg)
        hdr = _recv(s, 4)
        n = struct.unpack(">I", hdr)[0]
        if n > 1 << 20:
            raise ValueError("oversized Kerberos reply")
        return _recv(s, n)


def _recv(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("KDC closed the connection")
        buf += chunk
    return buf


def probe(host: str, user: str, realm: str, etypes=(18, 17, 23), timeout: float = 5.0, port: int = 88) -> Reply:
    """One AS-REQ without pre-authentication. Never counts as a failed logon (no password is sent)."""
    return parse(exchange(host, as_req(user, realm, etypes), timeout, port))


def etype_names(ids) -> list[str]:
    return [ETYPES.get(e, str(e)) for e in ids]


# msDS-SupportedEncryptionTypes bits
SET_DES_CRC, SET_DES_MD5, SET_RC4, SET_AES128, SET_AES256 = 1, 2, 4, 8, 16


def supported_names(v: int) -> list[str]:
    names = [(SET_DES_CRC, "DES-CBC-CRC"), (SET_DES_MD5, "DES-CBC-MD5"), (SET_RC4, "RC4"), (SET_AES128, "AES128"), (SET_AES256, "AES256")]
    return [n for b, n in names if v & b]


# --- RC4-HMAC pre-authentication (RFC 4757), for opt-in credential checks ---------------------------------------------
def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def rc4_hmac_encrypt(key: bytes, usage: int, plaintext: bytes, confounder: bytes | None = None) -> bytes:
    k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
    data = (confounder if confounder is not None else os.urandom(8)) + plaintext
    chk = hmac.new(k1, data, hashlib.md5).digest()
    k3 = hmac.new(k1, chk, hashlib.md5).digest()
    return chk + rc4(k3, data)


def rc4_hmac_decrypt(key: bytes, usage: int, blob: bytes) -> bytes:
    k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
    chk, enc = blob[:16], blob[16:]
    k3 = hmac.new(k1, chk, hashlib.md5).digest()
    data = rc4(k3, enc)
    if not hmac.compare_digest(hmac.new(k1, data, hashlib.md5).digest(), chk):
        raise ValueError("RC4-HMAC checksum mismatch")
    return data[8:]


def pa_enc_timestamp(nt_hash: bytes) -> bytes:
    """PA-DATA (type 2) with the current time encrypted under the account's RC4 key (its NT hash), key usage 1."""
    now = datetime.now(timezone.utc)
    ts = seq(ctx(0, gtime(now)), ctx(1, der_int(now.microsecond)))
    enc = seq(ctx(0, der_int(23)), ctx(2, tlv(0x04, rc4_hmac_encrypt(nt_hash, 1, ts))))
    return seq(ctx(1, der_int(2)), ctx(2, tlv(0x04, enc)))


# --- AES (RFC 3961 / 3962): enough to build PA-ENC-TIMESTAMP for AES-only accounts --------------------------------------

def _nfold(data: bytes, n: int) -> bytes:
    def rot13(b: bytes, bits: int) -> bytes:
        q, r = divmod(bits % (len(b) * 8), 8)
        return bytes(((b[i - q] >> r) | (b[i - q - 1] << (8 - r))) & 0xFF for i in range(len(b)))

    def add(a: bytes, b: bytes) -> bytes:
        v = [x + y for x, y in zip(a, b)]
        while any(x > 0xFF for x in v):
            v = [(v[i - len(v) + 1] >> 8) + (v[i] & 0xFF) for i in range(len(v))]
        return bytes(v)
    lcm = n * len(data) // math.gcd(n, len(data))
    big = b"".join(rot13(data, 13 * i) for i in range(lcm // len(data)))
    out = big[:n]
    for p in range(n, lcm, n):
        out = add(out, big[p:p + n])
    return out


def _dk(key: bytes, constant: bytes) -> bytes:
    from . import _aes
    block = _nfold(constant, 16)
    out = b""
    while len(out) < len(key):
        block = _aes.encrypt_block_any(key, block)
        out += block
    return out[:len(key)]


def aes_string_to_key(password: str, salt: str, etype: int = 18, iterations: int = 4096) -> bytes:
    size = 32 if etype == 18 else 16
    tkey = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt.encode("utf-8"), iterations, size)
    return _dk(tkey, b"kerberos")


def _cts_encrypt(key: bytes, data: bytes) -> bytes:
    from . import _aes
    if len(data) == 16:
        return _aes.encrypt_block_any(key, data)
    pad = data + bytes(-len(data) % 16)
    c = _aes.cbc_encrypt(key, bytes(16), pad)
    n = len(pad) // 16
    last = len(data) - 16 * (n - 1)
    return c[:16 * (n - 2)] + c[16 * (n - 1):] + c[16 * (n - 2):16 * (n - 2) + last]


def aes_encrypt(key: bytes, usage: int, plaintext: bytes, confounder: bytes | None = None) -> bytes:
    """RFC 3962 encrypt: CTS(Ke, confounder | plaintext) | HMAC-SHA1-96(Ki, confounder | plaintext)."""
    ke = _dk(key, struct.pack(">I", usage) + b"\xAA")
    ki = _dk(key, struct.pack(">I", usage) + b"\x55")
    data = (confounder if confounder is not None else os.urandom(16)) + plaintext
    return _cts_encrypt(ke, data) + hmac.new(ki, data, hashlib.sha1).digest()[:12]


def pa_enc_timestamp_aes(key: bytes, etype: int = 18) -> bytes:
    """PA-DATA (type 2) with the current time encrypted under an AES key (aes_string_to_key), key usage 1."""
    now = datetime.now(timezone.utc)
    ts = seq(ctx(0, gtime(now)), ctx(1, der_int(now.microsecond)))
    enc = seq(ctx(0, der_int(etype)), ctx(2, tlv(0x04, aes_encrypt(key, 1, ts))))
    return seq(ctx(1, der_int(2)), ctx(2, tlv(0x04, enc)))
