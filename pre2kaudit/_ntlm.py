"""NTLMSSP (MS-NLMP) without third-party libraries: negotiate, challenge parsing (host names, domain, OS build)
and NTLMv2 / anonymous authenticate messages. MD4 is implemented here because OpenSSL 3 no longer provides it."""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

SIGNATURE = b"NTLMSSP\x00"

NEGOTIATE_UNICODE = 0x00000001
REQUEST_TARGET = 0x00000004
NEGOTIATE_SIGN = 0x00000010
NEGOTIATE_SEAL = 0x00000020
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_ANONYMOUS = 0x00000800
NEGOTIATE_ALWAYS_SIGN = 0x00008000
NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NEGOTIATE_TARGET_INFO = 0x00800000
NEGOTIATE_VERSION = 0x02000000
NEGOTIATE_128 = 0x20000000
NEGOTIATE_KEY_EXCH = 0x40000000
NEGOTIATE_56 = 0x80000000

DEFAULT_FLAGS = (NEGOTIATE_UNICODE | REQUEST_TARGET | NEGOTIATE_SIGN | NEGOTIATE_NTLM | NEGOTIATE_ALWAYS_SIGN
                 | NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_TARGET_INFO | NEGOTIATE_VERSION | NEGOTIATE_128
                 | NEGOTIATE_KEY_EXCH | NEGOTIATE_56)

AV_EOL, AV_NB_COMPUTER, AV_NB_DOMAIN, AV_DNS_COMPUTER, AV_DNS_DOMAIN, AV_DNS_TREE, AV_FLAGS, AV_TIMESTAMP = 0, 1, 2, 3, 4, 5, 6, 7


# --------------------------------------------------------------------------- MD4 (RFC 1320)


def _lrot(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    msg = bytearray(data)
    bit_len = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", bytes(msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d
        f = lambda x_, y, z: (x_ & y) | (~x_ & z)  # noqa: E731
        g = lambda x_, y, z: (x_ & y) | (x_ & z) | (y & z)  # noqa: E731
        h = lambda x_, y, z: x_ ^ y ^ z  # noqa: E731
        for i in range(16):
            k, s = i, (3, 7, 11, 19)[i % 4]
            if i % 4 == 0:
                a = _lrot(a + f(b, c, d) + x[k], s)
            elif i % 4 == 1:
                d = _lrot(d + f(a, b, c) + x[k], s)
            elif i % 4 == 2:
                c = _lrot(c + f(d, a, b) + x[k], s)
            else:
                b = _lrot(b + f(c, d, a) + x[k], s)
        for i in range(16):
            k, s = (i % 4) * 4 + i // 4, (3, 5, 9, 13)[i % 4]
            if i % 4 == 0:
                a = _lrot(a + g(b, c, d) + x[k] + 0x5A827999, s)
            elif i % 4 == 1:
                d = _lrot(d + g(a, b, c) + x[k] + 0x5A827999, s)
            elif i % 4 == 2:
                c = _lrot(c + g(d, a, b) + x[k] + 0x5A827999, s)
            else:
                b = _lrot(b + g(c, d, a) + x[k] + 0x5A827999, s)
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            k, s = order[i], (3, 9, 11, 15)[i % 4]
            if i % 4 == 0:
                a = _lrot(a + h(b, c, d) + x[k] + 0x6ED9EBA1, s)
            elif i % 4 == 1:
                d = _lrot(d + h(a, b, c) + x[k] + 0x6ED9EBA1, s)
            elif i % 4 == 2:
                c = _lrot(c + h(d, a, b) + x[k] + 0x6ED9EBA1, s)
            else:
                b = _lrot(b + h(c, d, a) + x[k] + 0x6ED9EBA1, s)
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


class _MD4Obj:
    def __init__(self, data: bytes = b"") -> None:
        self._d = bytearray(data)

    def update(self, data: bytes) -> None:
        self._d += data

    def digest(self) -> bytes:
        return md4(bytes(self._d))


def patch_hashlib_md4() -> None:
    """Lets libraries that call ``hashlib.new('md4')`` (e.g. ldap3's NTLM) work on OpenSSL 3."""
    try:
        hashlib.new("md4", b"")
        return
    except ValueError:
        pass
    orig = hashlib.new

    def new(name, data=b"", **kw):
        if str(name).lower() == "md4":
            return _MD4Obj(data)
        return orig(name, data, **kw)

    hashlib.new = new


# --------------------------------------------------------------------------- messages


def negotiate(flags: int = DEFAULT_FLAGS) -> bytes:
    # Version 6.1 build 7601 rev 15: a neutral client version some servers require when NEGOTIATE_VERSION is set.
    return SIGNATURE + struct.pack("<II", 1, flags) + struct.pack("<HHI", 0, 0, 0) * 2 + struct.pack("<BBH3xB", 6, 1, 7601, 15)


@dataclass
class Challenge:
    flags: int
    server_challenge: bytes
    target_name: str = ""
    info: dict = field(default_factory=dict)  # AV id -> value
    version: Optional[tuple] = None  # (major, minor, build)
    target_info_raw: bytes = b""

    @property
    def nb_computer(self) -> str:
        return self.info.get(AV_NB_COMPUTER, "")

    @property
    def nb_domain(self) -> str:
        return self.info.get(AV_NB_DOMAIN, "")

    @property
    def dns_computer(self) -> str:
        return self.info.get(AV_DNS_COMPUTER, "")

    @property
    def dns_domain(self) -> str:
        return self.info.get(AV_DNS_DOMAIN, "")

    @property
    def dns_tree(self) -> str:
        return self.info.get(AV_DNS_TREE, "")

    def as_dict(self) -> dict:
        return {"netbios_name": self.nb_computer, "netbios_domain": self.nb_domain, "dns_name": self.dns_computer,
                "dns_domain": self.dns_domain, "forest": self.dns_tree,
                "os_version": "%d.%d.%d" % self.version if self.version else ""}


def find_ntlm(blob: bytes) -> Optional[bytes]:
    i = blob.find(SIGNATURE)
    return blob[i:] if i >= 0 else None


def parse_challenge(blob: bytes) -> Challenge:
    msg = find_ntlm(blob)
    if not msg or len(msg) < 32 or struct.unpack("<I", msg[8:12])[0] != 2:
        raise ValueError("not an NTLM challenge")
    tlen, _, toff = struct.unpack("<HHI", msg[12:20])
    flags = struct.unpack("<I", msg[20:24])[0]
    chal = msg[24:32]
    uni = bool(flags & NEGOTIATE_UNICODE)
    target = msg[toff:toff + tlen].decode("utf-16-le" if uni else "latin-1", "replace") if tlen else ""
    info: dict = {}
    raw = b""
    if len(msg) >= 48:
        ilen, _, ioff = struct.unpack("<HHI", msg[40:48])
        raw = msg[ioff:ioff + ilen]
        p = 0
        while p + 4 <= len(raw):
            av, ln = struct.unpack("<HH", raw[p:p + 4])
            val = raw[p + 4:p + 4 + ln]
            p += 4 + ln
            if av == AV_EOL:
                break
            if av in (AV_NB_COMPUTER, AV_NB_DOMAIN, AV_DNS_COMPUTER, AV_DNS_DOMAIN, AV_DNS_TREE):
                info[av] = val.decode("utf-16-le", "replace")
            elif av == AV_TIMESTAMP and ln == 8:
                info[av] = struct.unpack("<Q", val)[0]
            elif av == AV_FLAGS and ln == 4:
                info[av] = struct.unpack("<I", val)[0]
    version = None
    if flags & NEGOTIATE_VERSION and len(msg) >= 56:
        major, minor, build = struct.unpack("<BBH", msg[48:52])
        if major:
            version = (major, minor, build)
    return Challenge(flags, chal, target, info, version, raw)


def _field(data: bytes, offset: int) -> bytes:
    return struct.pack("<HHI", len(data), len(data), offset)


AV_CHANNEL_BINDINGS = 10


def tls_cbt(cert_der: bytes) -> bytes:
    """MsvAvChannelBindings value for a TLS server certificate: MD5 of the gss_channel_bindings_struct carrying
    'tls-server-end-point:' + SHA-256(cert) (RFC 5929; SHA-256 also for the MD5 / SHA-1 signed certificates)."""
    app = b"tls-server-end-point:" + hashlib.sha256(cert_der).digest()
    return hashlib.md5(b"\x00" * 16 + struct.pack("<I", len(app)) + app).digest()


def with_av(target_info: bytes, av_id: int, value: bytes) -> bytes:
    """target_info with one AV pair added (or replaced) before MsvAvEOL."""
    out, p = b"", 0
    while p + 4 <= len(target_info):
        aid, ln = struct.unpack_from("<HH", target_info, p)
        if aid == AV_EOL:
            break
        if aid != av_id:
            out += target_info[p:p + 4 + ln]
        p += 4 + ln
    return out + struct.pack("<HH", av_id, len(value)) + value + struct.pack("<HH", AV_EOL, 0)


def authenticate(chal: Challenge, user: str = "", password: str = "", domain: str = "", nthash: bytes = b"",
                 workstation: str = "", anon_lm_zero: bool = False, channel_bindings: Optional[bytes] = None) -> tuple[bytes, bytes]:
    """AUTHENTICATE message and the exported session key. Empty user = anonymous. channel_bindings: the 16-byte
    MsvAvChannelBindings value (tls_cbt) to send, b"" for an explicit all-zero value, None to send the target info as is."""
    flags = chal.flags & ~NEGOTIATE_VERSION
    uni = True
    enc = (lambda s: s.encode("utf-16-le")) if uni else (lambda s: s.encode("latin-1"))
    if not user:
        flags |= NEGOTIATE_ANONYMOUS
        flags &= ~NEGOTIATE_KEY_EXCH
        lm, nt, session_key, enc_key = (b"\x00" if anon_lm_zero else b""), b"", b"\x00" * 16, b""
    else:
        key = nthash or nt_hash(password)
        ntowf = hmac.new(key, (user.upper() + domain).encode("utf-16-le"), hashlib.md5).digest()
        client_chal = os.urandom(8)
        ts = chal.info.get(AV_TIMESTAMP) or int((time.time() + 11644473600) * 10_000_000)
        info = chal.target_info_raw
        if channel_bindings is not None:
            info = with_av(info, AV_CHANNEL_BINDINGS, channel_bindings or b"\x00" * 16)
        temp = b"\x01\x01" + b"\x00" * 6 + struct.pack("<Q", ts) + client_chal + b"\x00" * 4 + info + b"\x00" * 4
        proof = hmac.new(ntowf, chal.server_challenge + temp, hashlib.md5).digest()
        nt = proof + temp
        lm = b"\x00" * 24
        base_key = hmac.new(ntowf, proof, hashlib.md5).digest()
        if flags & NEGOTIATE_KEY_EXCH:
            session_key = os.urandom(16)
            enc_key = _rc4(base_key, session_key)
        else:
            session_key, enc_key = base_key, b""
    d, u, w = enc(domain), enc(user), enc(workstation)
    off = 64
    payload = b""
    fields = []
    for part in (lm, nt, d, u, w, enc_key):
        fields.append(_field(part, off + len(payload)))
        payload += part
    msg = SIGNATURE + struct.pack("<I", 3) + b"".join(fields[:5]) + fields[5] + struct.pack("<I", flags) + payload
    return msg, session_key


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


# --------------------------------------------------------------------------- SPNEGO (just enough DER)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


NTLMSSP_OID = bytes.fromhex("2b0601040182370202 0a".replace(" ", ""))
SPNEGO_OID = bytes.fromhex("2b0601050502")


def spnego_init(ntlm_msg: bytes) -> bytes:
    mech_types = _tlv(0xA0, _tlv(0x30, _tlv(0x06, NTLMSSP_OID)))
    mech_token = _tlv(0xA2, _tlv(0x04, ntlm_msg))
    neg_init = _tlv(0xA0, _tlv(0x30, mech_types + mech_token))
    return _tlv(0x60, _tlv(0x06, SPNEGO_OID) + neg_init)


def spnego_resp(ntlm_msg: bytes) -> bytes:
    return _tlv(0xA1, _tlv(0x30, _tlv(0xA2, _tlv(0x04, ntlm_msg))))


# --------------------------------------------------------------------------- session security (sign + seal)


class RC4:
    """Stateful RC4 (NTLM sealing keeps one keystream per direction for the whole session)."""

    def __init__(self, key: bytes) -> None:
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) % 256
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def update(self, data: bytes) -> bytes:
        s, i, j = self.s, self.i, self.j
        out = bytearray()
        for b in data:
            i = (i + 1) % 256
            j = (j + s[i]) % 256
            s[i], s[j] = s[j], s[i]
            out.append(b ^ s[(s[i] + s[j]) % 256])
        self.i, self.j = i, j
        return bytes(out)


def _magic(key: bytes, what: str) -> bytes:
    return hashlib.md5(key + ("session key to %s key magic constant" % what).encode() + b"\x00").digest()


class Session:
    """NTLMv2 extended session security (MS-NLMP 3.4.4 / 3.4.3): client-side seal and unseal."""

    def __init__(self, exported_key: bytes, flags: int) -> None:
        self.flags = flags
        self.c_sign = _magic(exported_key, "client-to-server signing")
        self.s_sign = _magic(exported_key, "server-to-client signing")
        self.c_seal = RC4(_magic(exported_key, "client-to-server sealing"))
        self.s_seal = RC4(_magic(exported_key, "server-to-client sealing"))
        self.c_seq = 0
        self.s_seq = 0

    def seal(self, msg: bytes) -> tuple[bytes, bytes]:
        """(signature, sealed message)."""
        seq = struct.pack("<I", self.c_seq)
        sealed = self.c_seal.update(msg)
        checksum = hmac.new(self.c_sign, seq + msg, hashlib.md5).digest()[:8]
        if self.flags & NEGOTIATE_KEY_EXCH:
            checksum = self.c_seal.update(checksum)
        self.c_seq += 1
        return struct.pack("<I", 1) + checksum + seq, sealed

    def sign(self, msg: bytes) -> bytes:
        seq = struct.pack("<I", self.c_seq)
        checksum = hmac.new(self.c_sign, seq + msg, hashlib.md5).digest()[:8]
        if self.flags & NEGOTIATE_KEY_EXCH:
            checksum = self.c_seal.update(checksum)
        self.c_seq += 1
        return struct.pack("<I", 1) + checksum + seq

    def unseal(self, signature: bytes, sealed: bytes) -> bytes:
        msg = self.s_seal.update(sealed)
        checksum = signature[4:12]
        seq = signature[12:16]
        expected = hmac.new(self.s_sign, seq + msg, hashlib.md5).digest()[:8]
        if self.flags & NEGOTIATE_KEY_EXCH:
            expected = self.s_seal.update(expected)
        if expected != checksum:
            raise ValueError("NTLM signature check failed")
        self.s_seq += 1
        return msg
