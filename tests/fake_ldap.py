"""A tiny in-memory directory for unit tests of the AD tools (copied into tests/ by scaffold)."""
from __future__ import annotations

import re
import struct


def sid_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


class FakeEntry:
    def __init__(self, dn: str, **attrs) -> None:
        self.dn = dn
        self.attrs = {}
        for k, v in attrs.items():
            vals = v if isinstance(v, list) else [v]
            self.attrs[k.lower().replace("_", "-") if k.startswith("ms_") else k.lower()] = [x if isinstance(x, bytes) else str(x).encode() for x in vals]

    def raw(self, name):
        return self.attrs.get(name.lower(), [])

    def get(self, name, default=""):
        v = self.raw(name)
        return v[0].decode("utf-8", "replace") if v else default

    def all(self, name):
        return [x.decode("utf-8", "replace") for x in self.raw(name)]

    def int(self, name, default=0):
        try:
            return int(self.get(name))
        except ValueError:
            return default

    def bytes(self, name):
        v = self.raw(name)
        return v[0] if v else b""


class FakeDirectory:
    """search() evaluates a useful subset of LDAP filters against the entries."""

    def __init__(self, entries) -> None:
        self.entries = entries
        self.bound_as = "test"

    def close(self):
        pass

    def rootdse(self, attrs=()):
        return FakeEntry("", defaultNamingContext="DC=corp,DC=local", configurationNamingContext="CN=Configuration,DC=corp,DC=local",
                         schemaNamingContext="CN=Schema,CN=Configuration,DC=corp,DC=local", dnsHostName="dc01.corp.local",
                         domainFunctionality="7")

    def search(self, base, filt="(objectClass=*)", attrs=(), scope=2, page_size=500, sd_flags=None, size_limit=0):
        out = []
        for e in self.entries:
            if scope == 0 and e.dn.lower() != base.lower():
                continue
            if scope != 0 and base and not e.dn.lower().endswith(base.lower()):
                continue
            if scope == 1 and e.dn.lower().split(",", 1)[-1] != base.lower():
                continue
            if self._match(e, filt):
                out.append(e)
        return out

    def _match(self, e, f: str) -> bool:
        f = f.strip()
        if f.startswith("(") and f.endswith(")"):
            f = f[1:-1]
        if f[:1] in "&|":
            parts = self._split(f[1:])
            res = [self._match(e, p) for p in parts]
            return all(res) if f[0] == "&" else any(res)
        if f[:1] == "!":
            return not self._match(e, f[1:])
        m = re.match(r"([\w-]+)(?::([\d.]+))?:?=(.*)", f)
        if not m:
            return False
        attr, rule, val = m.group(1).lower(), m.group(2), m.group(3)
        if attr == "objectcategory":
            attr = "objectclass"
            val = {"person": "user"}.get(val.lower(), val)
        vals = [x.decode("utf-8", "replace") for x in e.raw(attr)]
        if attr == "objectsid":
            from_b = [self._sid(x) for x in e.raw(attr)]
            return val in from_b
        if rule == "1.2.840.113556.1.4.803":
            return any(int(v) & int(val) == int(val) for v in vals if v.lstrip("-").isdigit())
        if rule == "1.2.840.113556.1.4.804":
            return any(int(v) & int(val) for v in vals if v.lstrip("-").isdigit())
        if rule == "1.2.840.113556.1.4.1941":
            return self._in_chain(e, val.replace("\\2c", ",").lower(), set())
        if val == "*":
            return bool(vals)
        if "*" in val:
            rx = re.compile("^" + ".*".join(re.escape(p) for p in val.split("*")) + "$", re.I)
            return any(rx.match(v) for v in vals)
        return any(v.lower() == val.lower() for v in vals)

    def _in_chain(self, e, group_dn, seen) -> bool:
        for g in e.all("memberOf"):
            if g.lower() == group_dn:
                return True
            if g.lower() not in seen:
                seen.add(g.lower())
                ge = next((x for x in self.entries if x.dn.lower() == g.lower()), None)
                if ge and self._in_chain(ge, group_dn, seen):
                    return True
        return False

    @staticmethod
    def _sid(b: bytes) -> str:
        if len(b) < 8:
            return ""
        count = b[1]
        subs = struct.unpack("<%dI" % count, b[8:8 + 4 * count])
        return "S-%d-%d" % (b[0], int.from_bytes(b[2:8], "big")) + "".join("-%d" % s for s in subs)

    @staticmethod
    def _split(s: str) -> list:
        out, depth, start = [], 0, None
        for i, ch in enumerate(s):
            if ch == "(":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    out.append(s[start:i + 1])
        return out
