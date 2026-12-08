"""A small read-only LDAP v3 client for Active Directory, without third-party libraries.

Binds: anonymous, simple, and SASL GSS-SPNEGO with NTLMv2 — with NTLM signing + sealing, so it works on domain
controllers that require LDAP signing (the Windows Server 2025 default) and over LDAPS. Searches support RFC 4515
filters (including AD's bitwise matching rules), paged results and the SD-flags control for reading security
descriptors. Nothing here modifies the directory."""
from __future__ import annotations

import socket
import ssl
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import _ntlm as ntlm

# --------------------------------------------------------------------------- BER


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def ber_int(n: int, tag: int = 0x02) -> bytes:
    return tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def ber_str(s, tag: int = 0x04) -> bytes:
    return tlv(tag, s.encode("utf-8") if isinstance(s, str) else s)


def ber_bool(v: bool, tag: int = 0x01) -> bytes:
    return tlv(tag, b"\xff" if v else b"\x00")


def seq(*items: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b"".join(items))


def read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """(tag, value, next position); raises IndexError when incomplete."""
    tag = data[pos]
    ln = data[pos + 1]
    p = pos + 2
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(data[p:p + nb], "big")
        p += nb
    if p + ln > len(data):
        raise IndexError("incomplete BER element")
    return tag, data[p:p + ln], p + ln


def children(value: bytes) -> list[tuple[int, bytes]]:
    out, p = [], 0
    while p < len(value):
        t, v, p = read_tlv(value, p)
        out.append((t, v))
    return out


def to_int(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=True) if b else 0


# --------------------------------------------------------------------------- filters (RFC 4515)


class FilterError(ValueError):
    pass


def _unescape(v: str) -> bytes:
    out = bytearray()
    i = 0
    raw = v.encode("utf-8")
    while i < len(raw):
        if raw[i:i + 1] == b"\\" and i + 2 < len(raw) + 1:
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(raw[i])
            i += 1
    return bytes(out)


def escape(v: str) -> str:
    return "".join("\\%02x" % ord(c) if c in "*()\\\x00" else c for c in v)


def compile_filter(f: str) -> bytes:
    f = f.strip()
    if not f.startswith("("):
        f = "(" + f + ")"
    enc, pos = _parse(f, 0)
    if pos != len(f):
        raise FilterError("trailing characters in filter: " + f[pos:])
    return enc


def _parse(f: str, pos: int) -> tuple[bytes, int]:
    if f[pos] != "(":
        raise FilterError("expected '(' at %d" % pos)
    pos += 1
    c = f[pos]
    if c in "&|":
        items = b""
        pos += 1
        while f[pos] == "(":
            e, pos = _parse(f, pos)
            items += e
        if f[pos] != ")":
            raise FilterError("expected ')' at %d" % pos)
        return tlv(0xA0 if c == "&" else 0xA1, items), pos + 1
    if c == "!":
        e, pos = _parse(f, pos + 1)
        if f[pos] != ")":
            raise FilterError("expected ')' at %d" % pos)
        return tlv(0xA2, e), pos + 1
    depth, end = 0, pos
    while end < len(f):
        if f[end] == "(":
            depth += 1
        elif f[end] == ")":
            if depth == 0:
                break
            depth -= 1
        end += 1
    item = f[pos:end]
    return _item(item), end + 1


def _item(item: str) -> bytes:
    if ":=" in item and ":" in item.split("=", 1)[0] + ":":
        left, value = item.split(":=", 1)
        parts = left.split(":")
        attr, rule, dn = parts[0], "", False
        for p in parts[1:]:
            if p.lower() == "dn":
                dn = True
            elif p:
                rule = p
        body = (ber_str(rule, 0x81) if rule else b"") + (ber_str(attr, 0x82) if attr else b"") + tlv(0x83, _unescape(value))
        if dn:
            body += ber_bool(True, 0x84)
        return tlv(0xA9, body)
    for op, tag in ((">=", 0xA5), ("<=", 0xA6), ("~=", 0xA8)):
        if op in item:
            a, v = item.split(op, 1)
            return seq(ber_str(a), tlv(0x04, _unescape(v)), tag=tag)
    if "=" not in item:
        raise FilterError("bad filter item: " + item)
    a, v = item.split("=", 1)
    if v == "*":
        return ber_str(a, 0x87)
    if "*" in v:
        pieces = v.split("*")
        subs = b""
        if pieces[0]:
            subs += tlv(0x80, _unescape(pieces[0]))
        for mid in pieces[1:-1]:
            if mid:
                subs += tlv(0x81, _unescape(mid))
        if pieces[-1]:
            subs += tlv(0x82, _unescape(pieces[-1]))
        return seq(ber_str(a), seq(subs), tag=0xA4)
    return seq(ber_str(a), tlv(0x04, _unescape(v)), tag=0xA3)


# --------------------------------------------------------------------------- client

RESULT_NAMES = {0: "success", 1: "operationsError", 2: "protocolError", 3: "timeLimitExceeded", 4: "sizeLimitExceeded",
                7: "authMethodNotSupported", 8: "strongerAuthRequired", 13: "confidentialityRequired", 14: "saslBindInProgress",
                32: "noSuchObject", 34: "invalidDNSyntax", 48: "inappropriateAuthentication", 49: "invalidCredentials",
                50: "insufficientAccessRights", 51: "busy", 52: "unavailable", 53: "unwillingToPerform"}

PAGED_OID = "1.2.840.113556.1.4.319"
SD_FLAGS_OID = "1.2.840.113556.1.4.801"
BASE, ONELEVEL, SUBTREE = 0, 1, 2


class LDAPError(Exception):
    def __init__(self, code: int, message: str = "", where: str = "") -> None:
        self.code, self.message, self.where = code, message, where
        super().__init__("%s: %s (%d) %s" % (where, RESULT_NAMES.get(code, "error"), code, message.strip()))


@dataclass
class Entry:
    dn: str
    attrs: dict = field(default_factory=dict)  # lower-case name -> list[bytes]

    def raw(self, name: str) -> list:
        return self.attrs.get(name.lower(), [])

    def get(self, name: str, default: str = "") -> str:
        v = self.raw(name)
        return v[0].decode("utf-8", "replace") if v else default

    def all(self, name: str) -> list[str]:
        return [x.decode("utf-8", "replace") for x in self.raw(name)]

    def int(self, name: str, default: int = 0) -> int:
        v = self.get(name)
        try:
            return int(v)
        except ValueError:
            return default

    def bytes(self, name: str) -> bytes:
        v = self.raw(name)
        return v[0] if v else b""


class LDAP:
    def __init__(self, host: str, port: int = 389, tls: bool = False, timeout: float = 10.0) -> None:
        self.host, self.port, self.tls, self.timeout = host, port, tls, timeout
        sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        self.sock = sock
        self.msg_id = 0
        self.session: Optional[ntlm.Session] = None
        self.buf = b""
        self.bound_as = ""
        self.challenge: Optional[ntlm.Challenge] = None

    def close(self) -> None:
        try:
            self._send(seq(ber_int(self._next_id()), tlv(0x42, b"")))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "LDAP":
        return self

    def __exit__(self, *a) -> None:
        self.close()

    # -- transport --------------------------------------------------------------

    def _next_id(self) -> int:
        self.msg_id += 1
        return self.msg_id

    def _send(self, msg: bytes) -> None:
        if self.session:
            sig, sealed = self.session.seal(msg)
            body = sig + sealed
            self.sock.sendall(struct.pack(">I", len(body)) + body)
        else:
            self.sock.sendall(msg)

    def _recv_exact(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("LDAP connection closed")
            out += chunk
        return out

    def _fill(self) -> None:
        if self.session:
            n = struct.unpack(">I", self._recv_exact(4))[0]
            data = self._recv_exact(n)
            self.buf += self.session.unseal(data[:16], data[16:])
        else:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("LDAP connection closed")
            self.buf += chunk

    def _recv_msg(self) -> tuple[int, int, bytes, list]:
        """(message id, protocolOp tag, op value, controls)."""
        while True:
            try:
                _, value, end = read_tlv(self.buf, 0)
                break
            except IndexError:
                self._fill()
        self.buf = self.buf[end:]
        parts = children(value)
        mid = to_int(parts[0][1])
        tag, op = parts[1]
        controls = []
        for t, v in parts[2:]:
            if t == 0xA0:
                for _, c in children(v):
                    cc = children(c)
                    oid = cc[0][1].decode()
                    val = next((x[1] for x in cc[1:] if x[0] == 0x04), b"")
                    controls.append((oid, val))
        return mid, tag, op, controls

    @staticmethod
    def _result(op: bytes) -> tuple[int, str, str, list]:
        parts = children(op)
        return to_int(parts[0][1]), parts[1][1].decode("utf-8", "replace"), parts[2][1].decode("utf-8", "replace"), parts[3:]

    # -- bind -------------------------------------------------------------------

    def _bind(self, auth: bytes, name: str = "") -> tuple[int, str, bytes]:
        mid = self._next_id()
        self._send(seq(ber_int(mid), seq(ber_int(3), ber_str(name), auth, tag=0x60)))
        while True:
            rid, tag, op, _ = self._recv_msg()
            if rid == mid and tag == 0x61:
                code, _, diag, rest = self._result(op)
                creds = next((v for t, v in rest if t == 0x87), b"")
                return code, diag, creds

    def bind_anonymous(self) -> None:
        code, diag, _ = self._bind(tlv(0x80, b""))
        if code:
            raise LDAPError(code, diag, "anonymous bind")
        self.bound_as = "anonymous"

    def bind_simple(self, user: str, password: str) -> None:
        code, diag, _ = self._bind(tlv(0x80, password.encode("utf-8")), user)
        if code:
            raise LDAPError(code, diag, "simple bind")
        self.bound_as = user

    def bind_ntlm(self, user: str, password: str = "", domain: str = "", nthash: bytes = b"", seal: bool = True) -> None:
        """SASL GSS-SPNEGO / NTLMv2. ``seal`` adds NTLM signing + sealing (required when the DC enforces LDAP
        signing on port 389). Over LDAPS Windows wants it off, Samba wants it on: connect() tries both."""
        flags = ntlm.DEFAULT_FLAGS
        if seal:
            flags |= ntlm.NEGOTIATE_SEAL | ntlm.NEGOTIATE_SIGN | ntlm.NEGOTIATE_KEY_EXCH
        else:
            flags &= ~(ntlm.NEGOTIATE_SEAL | ntlm.NEGOTIATE_SIGN | ntlm.NEGOTIATE_ALWAYS_SIGN | ntlm.NEGOTIATE_KEY_EXCH)
        mech = ber_str("GSS-SPNEGO")
        code, diag, creds = self._bind(seq(mech, ber_str(ntlm.spnego_init(ntlm.negotiate(flags))), tag=0xA3))
        if code != 14:
            raise LDAPError(code, diag, "NTLM bind (negotiate)")
        chal = ntlm.parse_challenge(creds)
        self.challenge = chal
        if not seal:
            chal.flags &= ~(ntlm.NEGOTIATE_SEAL | ntlm.NEGOTIATE_SIGN | ntlm.NEGOTIATE_ALWAYS_SIGN | ntlm.NEGOTIATE_KEY_EXCH)
        auth, key = ntlm.authenticate(chal, user, password, domain, nthash)
        code, diag, _ = self._bind(seq(mech, ber_str(ntlm.spnego_resp(auth)), tag=0xA3))
        if code:
            raise LDAPError(code, diag, "NTLM bind")
        if seal and chal.flags & ntlm.NEGOTIATE_SEAL:
            self.session = ntlm.Session(key, chal.flags)
        self.bound_as = ("%s\\%s" % (domain, user)) if domain else user

    # -- search -----------------------------------------------------------------

    def search(self, base: str, filt: str = "(objectClass=*)", attrs=(), scope: int = SUBTREE, page_size: int = 500,
               sd_flags: Optional[int] = None, size_limit: int = 0) -> list[Entry]:
        out: list[Entry] = []
        cookie = b""
        fenc = compile_filter(filt)
        while True:
            ctrls = b""
            if page_size:
                ctrls += seq(ber_str(PAGED_OID), ber_bool(False), ber_str(seq(ber_int(page_size), ber_str(cookie))))
            if sd_flags is not None:
                ctrls += seq(ber_str(SD_FLAGS_OID), ber_bool(True), ber_str(seq(ber_int(sd_flags))))
            req = seq(ber_str(base), ber_int(scope, 0x0A), ber_int(0, 0x0A), ber_int(size_limit), ber_int(0), ber_bool(False),
                      fenc, seq(*[ber_str(a) for a in attrs]), tag=0x63)
            mid = self._next_id()
            self._send(seq(ber_int(mid), req, tlv(0xA0, ctrls)) if ctrls else seq(ber_int(mid), req))
            cookie = b""
            while True:
                rid, tag, op, controls = self._recv_msg()
                if rid != mid:
                    continue
                if tag == 0x64:
                    parts = children(op)
                    e = Entry(parts[0][1].decode("utf-8", "replace"))
                    for _, pa in children(parts[1][1]):
                        pc = children(pa)
                        e.attrs[pc[0][1].decode("utf-8", "replace").lower().split(";range=")[0]] = [v for _, v in children(pc[1][1])]
                    out.append(e)
                elif tag == 0x65:
                    code, _, diag, _ = self._result(op)
                    if code not in (0, 4):
                        raise LDAPError(code, diag, "search " + filt)
                    for oid, val in controls:
                        if oid == PAGED_OID and val:
                            cookie = children(read_tlv(val)[1])[1][1]  # controlValue: SEQUENCE { size, cookie }
                    break
            if not cookie or (size_limit and len(out) >= size_limit):
                return out

    def rootdse(self, attrs=("*", "+")) -> Entry:
        r = self.search("", "(objectClass=*)", attrs, BASE, page_size=0)
        return r[0] if r else Entry("")


# --------------------------------------------------------------------------- connecting with whatever works


@dataclass
class Creds:
    user: str = ""
    password: str = ""
    domain: str = ""
    nthash: bytes = b""

    @property
    def anonymous(self) -> bool:
        return not self.user


def creds_from_args(args) -> Creds:
    nthash = b""
    if getattr(args, "hashes", None):
        nthash = bytes.fromhex(args.hashes.split(":")[-1])
    user = getattr(args, "user", None) or ""
    domain = getattr(args, "domain", "") or ""
    if "\\" in user:
        domain, user = user.split("\\", 1)
    elif "@" in user and not domain:
        user, domain = user.split("@", 1)
    return Creds(user, getattr(args, "password", None) or "", domain, nthash)


def connect(host: str, creds: Creds, timeout: float = 10.0, prefer_ldaps: bool = False, port: int = 0) -> LDAP:
    """Bound connection: LDAP 389 with NTLM sealing (or anonymous), falling back to LDAPS 636."""
    order = [(636, True), (389, False)] if prefer_ldaps else [(389, False), (636, True)]
    if port:
        order = [(port, port in (636, 3269))]
    last: Exception = ConnectionError("no LDAP port reachable")
    for p, tls in order:
        for seal in ((False, True, "simple") if tls else (True,)):
            if seal == "simple" and (creds.anonymous or not creds.password):
                continue
            try:
                c = LDAP(host, p, tls, timeout)
            except (OSError, ssl.SSLError) as e:
                last = e
                break
            try:
                if creds.anonymous:
                    c.bind_anonymous()
                elif seal == "simple":  # Samba rejects NTLM over TLS in some configurations; a TLS simple bind works
                    u = creds.user
                    if creds.domain and "@" not in u:
                        u = ("%s@%s" % (u, creds.domain)) if "." in creds.domain else ("%s\\%s" % (creds.domain, u))
                    c.bind_simple(u, creds.password)
                else:
                    c.bind_ntlm(creds.user, creds.password, creds.domain, creds.nthash, seal=seal)
                return c
            except (LDAPError, OSError, ValueError, IndexError, ConnectionError) as e:
                last = e
                c.close()
                if isinstance(e, LDAPError) and e.code == 49:  # wrong credentials: no point trying other transports
                    raise
    raise last


# --------------------------------------------------------------------------- AD value helpers

UAC = {"SCRIPT": 0x1, "ACCOUNTDISABLE": 0x2, "HOMEDIR_REQUIRED": 0x8, "LOCKOUT": 0x10, "PASSWD_NOTREQD": 0x20,
       "PASSWD_CANT_CHANGE": 0x40, "ENCRYPTED_TEXT_PWD_ALLOWED": 0x80, "NORMAL_ACCOUNT": 0x200, "INTERDOMAIN_TRUST_ACCOUNT": 0x800,
       "WORKSTATION_TRUST_ACCOUNT": 0x1000, "SERVER_TRUST_ACCOUNT": 0x2000, "DONT_EXPIRE_PASSWORD": 0x10000, "SMARTCARD_REQUIRED": 0x40000,
       "TRUSTED_FOR_DELEGATION": 0x80000, "NOT_DELEGATED": 0x100000, "USE_DES_KEY_ONLY": 0x200000, "DONT_REQ_PREAUTH": 0x400000,
       "PASSWORD_EXPIRED": 0x800000, "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000, "PARTIAL_SECRETS_ACCOUNT": 0x4000000}


def uac_flags(v: int) -> list[str]:
    return [k for k, bit in UAC.items() if v & bit]


def filetime(v) -> Optional[datetime]:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    if n <= 0 or n >= 0x7FFFFFFFFFFFFFFF:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=n / 10)


def generalized_time(v: str) -> Optional[datetime]:
    try:
        return datetime.strptime(v[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def interval(v) -> Optional[timedelta]:
    """AD negative 100 ns intervals (maxPwdAge, lockoutDuration …)."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    if n == -0x8000000000000000 or n == 0:
        return None
    return timedelta(microseconds=abs(n) / 10)


def sid_to_str(b: bytes) -> str:
    if len(b) < 8:
        return ""
    rev, count = b[0], b[1]
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack("<%dI" % count, b[8:8 + 4 * count])
    return "S-%d-%d" % (rev, auth) + "".join("-%d" % s for s in subs)


def guid_to_str(b: bytes) -> str:
    import uuid
    return str(uuid.UUID(bytes_le=b)) if len(b) == 16 else ""


def domain_dn(name: str) -> str:
    return ",".join("DC=" + p for p in name.strip(".").split("."))


def dn_to_domain(dn: str) -> str:
    return ".".join(p.split("=", 1)[1] for p in dn.split(",") if p.strip().upper().startswith("DC="))


# --------------------------------------------------------------------------- CLDAP netlogon ping (MS-ADTS 6.3.3)

NL_OPCODES = {23: "found", 25: "user unknown", 19: "found (legacy)", 21: "user unknown (legacy)"}


def cldap_ping(host: str, domain: str = "", user: str = "", ntver: int = 0x16, timeout: float = 3.0, port: int = 389,
               aac: int = 0x10):
    """Unauthenticated UDP 'LDAP ping' -> parsed NETLOGON_SAM_LOGON_RESPONSE_EX dict, or None. With ``user``, the
    opcode tells whether the DC knows an account of that name whose account control matches ``aac`` (ACB_NORMAL 0x10
    for users, ACB_WSTRUST 0x80 for computers): 23 found / 25 unknown — no logon attempt, no failure event."""
    import socket

    def octets(v: int) -> str:
        return "".join("\\%02x" % b for b in struct.pack("<I", v))
    parts = ("(DnsDomain=%s)" % escape(domain) if domain else "") + \
        ("(User=%s)(AAC=%s)" % (escape(user), octets(aac)) if user else "") + "(NtVer=%s)" % octets(ntver)
    flt = compile_filter("(&%s)" % parts)
    req = seq(ber_int(1), tlv(0x63, ber_str("") + ber_int(0, 0x0A) + ber_int(0, 0x0A) + ber_int(0) + ber_int(0) + ber_bool(False)
                              + flt + seq(ber_str("Netlogon"))))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(req, (host, port))
        data, _ = s.recvfrom(65535)
    except OSError:
        return None
    finally:
        s.close()
    try:
        _, msg, _ = read_tlv(data)
        for tag, op in children(msg):
            if tag != 0x64:
                continue
            ch = children(op)
            for _, attr in children(ch[1][1]):
                a = children(attr)
                if a[0][1].lower() == b"netlogon":
                    vals = children(a[1][1])
                    return parse_netlogon(vals[0][1]) if vals else None
    except (IndexError, ValueError):
        return None
    return None


def parse_netlogon(b: bytes) -> dict:
    opcode = struct.unpack_from("<H", b, 0)[0]
    out = {"opcode": opcode, "status": NL_OPCODES.get(opcode, str(opcode))}
    if opcode not in (23, 25) or len(b) < 24:
        return out
    out["flags"] = struct.unpack_from("<I", b, 4)[0]
    p = 24
    names = []
    for _ in range(8):
        name, p = _nl_name(b, p)
        names.append(name)
    keys = ["forest", "domain", "dc_host", "netbios_domain", "netbios_dc", "user", "dc_site", "client_site"]
    out.update(dict(zip(keys, names)))
    return out


def _nl_name(b: bytes, p: int, depth: int = 0):
    """RFC 1035 compressed name with pointers relative to the start of the structure."""
    labels, end = [], None
    while p < len(b) and depth < 20:
        n = b[p]
        if n == 0:
            p += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = p + 2
            p = ((n & 0x3F) << 8) | b[p + 1]
            depth += 1
            continue
        labels.append(b[p + 1:p + 1 + n].decode("utf-8", "replace"))
        p += 1 + n
    return ".".join(labels), (end if end is not None else p)
