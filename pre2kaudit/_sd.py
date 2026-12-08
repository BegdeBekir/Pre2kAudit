"""Windows security descriptors (MS-DTYP 2.4.6, self-relative form): owner, DACL and ACEs, with the rights and
extended-right GUIDs that matter for Active Directory attack paths."""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass
from typing import Optional

ACCESS_ALLOWED, ACCESS_DENIED, ACCESS_ALLOWED_OBJECT, ACCESS_DENIED_OBJECT = 0x00, 0x01, 0x05, 0x06
ACE_OBJECT_TYPE_PRESENT, ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x1, 0x2
INHERITED_ACE, INHERIT_ONLY_ACE = 0x10, 0x08

# access mask bits (directory services)
CREATE_CHILD, DELETE_CHILD, LIST, SELF, READ_PROP, WRITE_PROP, DELETE_TREE, LIST_OBJECT, CONTROL_ACCESS = (
    0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100)
DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER = 0x10000, 0x20000, 0x40000, 0x80000
GENERIC_ALL, GENERIC_WRITE = 0x10000000, 0x40000000
FULL_CONTROL = 0xF01FF

RIGHTS = {  # extended rights / property sets / attributes by GUID (lower case)
    "00299570-246d-11d0-a768-00aa006e0529": "User-Force-Change-Password",
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
    "0e10c968-78fb-11d2-90d4-00c04f79dc55": "Certificate-Enrollment",
    "a05b8cc2-17bc-4802-a710-e7c15ab866a2": "Certificate-AutoEnrollment",
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "servicePrincipalName",
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink",
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "bf967a7f-0de6-11d0-a285-00aa003049e2": "userCertificate",
    "4c164200-20c0-11d0-a768-00aa006e0529": "User-Account-Restrictions",
    "5f202010-79a5-11d0-9020-00c04fc2d4cf": "User-Logon",
    "e45795b2-9455-11d1-aebd-0000f80367c1": "Email-Information",
    "72e39547-7b18-11d1-adef-00c04fd8d5cd": "Validated-DNS-Host-Name",
    "bf9679a8-0de6-11d0-a285-00aa003049e2": "scriptPath",
    "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "gPLink",
    "f30e3bc1-9ff0-11d1-b603-0000f80367c1": "gPCFileSysPath",
    "00fbf30c-91fe-11d1-aebc-0000f80367c1": "altSecurityIdentities",
    "28630ebb-41d5-11d1-a9c1-0000f80367c1": "userPrincipalName",
    "bf967aa5-0de6-11d0-a285-00aa003049e2": "organizationalUnit (class)",
    "f30e3bc2-9ff0-11d1-b603-0000f80367c1": "groupPolicyContainer (class)",
    "19195a5b-6da0-11d0-afd3-00c04fd930c9": "domainDNS (class)",
    "7b8b558a-93a5-4af7-adca-c017e67f1057": "msDS-GroupManagedServiceAccount (class)",
    "ea1b7b93-5e48-46d5-bc6c-4df4fda78a35": "msTPM-TpmInformationForComputer",
    "bf967950-0de6-11d0-a285-00aa003049e2": "description",
    "28630ebf-41d5-11d1-a9c1-0000f80367c1": "Lockout-Time",
    "bf967a86-0de6-11d0-a285-00aa003049e2": "computer (class)",
    "bf967aba-0de6-11d0-a285-00aa003049e2": "user (class)",
    "bf967a9c-0de6-11d0-a285-00aa003049e2": "group (class)",
}

WELL_KNOWN = {
    "S-1-0-0": "Nobody", "S-1-1-0": "Everyone", "S-1-3-0": "Creator Owner", "S-1-5-7": "Anonymous Logon",
    "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-10": "Self", "S-1-5-11": "Authenticated Users", "S-1-5-18": "Local System",
    "S-1-5-32-544": "BUILTIN\\Administrators", "S-1-5-32-545": "BUILTIN\\Users", "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-554": "Pre-Windows 2000 Compatible Access", "S-1-5-32-560": "Windows Authorization Access Group",
    "S-1-5-32-561": "Terminal Server License Servers", "S-1-5-32-557": "Incoming Forest Trust Builders",
}
DOMAIN_RIDS = {512: "Domain Admins", 513: "Domain Users", 514: "Domain Guests", 515: "Domain Computers", 516: "Domain Controllers",
               517: "Cert Publishers", 518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners",
               521: "Read-only Domain Controllers", 522: "Cloneable Domain Controllers", 525: "Protected Users", 526: "Key Admins",
               527: "Enterprise Key Admins", 553: "RAS and IAS Servers", 498: "Enterprise Read-only Domain Controllers",
               500: "Administrator", 502: "krbtgt"}
PRIVILEGED_RIDS = {500, 502, 512, 516, 518, 519, 498, 521, 526, 527}
PRIVILEGED_SIDS = {"S-1-5-18", "S-1-5-32-544", "S-1-5-9", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-3-0", "S-1-5-10"}
BROAD_SIDS = {"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"}
BROAD_RIDS = {513, 515, 514}


def sid_from(b: bytes, off: int = 0) -> tuple[str, int]:
    rev, count = b[off], b[off + 1]
    auth = int.from_bytes(b[off + 2:off + 8], "big")
    subs = struct.unpack_from("<%dI" % count, b, off + 8)
    return "S-%d-%d" % (rev, auth) + "".join("-%d" % s for s in subs), 8 + 4 * count


def sid_to_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def guid_str(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b)))


@dataclass
class Ace:
    type: int
    flags: int
    mask: int
    sid: str
    object_type: str = ""
    inherited_object_type: str = ""

    @property
    def allow(self) -> bool:
        return self.type in (ACCESS_ALLOWED, ACCESS_ALLOWED_OBJECT)

    @property
    def inherited(self) -> bool:
        return bool(self.flags & INHERITED_ACE)

    @property
    def inherit_only(self) -> bool:
        return bool(self.flags & INHERIT_ONLY_ACE)

    def right_name(self) -> str:
        return RIGHTS.get(self.object_type, self.object_type)


@dataclass
class SecurityDescriptor:
    owner: str = ""
    group: str = ""
    dacl: Optional[list] = None   # None = no DACL (everyone has full access)
    control: int = 0


def parse(b: bytes) -> SecurityDescriptor:
    if len(b) < 20:
        raise ValueError("security descriptor too short")
    rev, _, control, o_owner, o_group, o_sacl, o_dacl = struct.unpack_from("<BBHIIII", b, 0)
    sd = SecurityDescriptor(control=control)
    if o_owner:
        sd.owner = sid_from(b, o_owner)[0]
    if o_group:
        sd.group = sid_from(b, o_group)[0]
    if o_dacl and control & 0x4:
        sd.dacl = _acl(b, o_dacl)
    return sd


def _acl(b: bytes, off: int) -> list[Ace]:
    _, _, size, count, _ = struct.unpack_from("<BBHHH", b, off)
    p, out = off + 8, []
    for _ in range(count):
        atype, aflags, asize = struct.unpack_from("<BBH", b, p)
        if asize < 8 or p + asize > len(b):
            break
        body = p + 4
        if atype in (ACCESS_ALLOWED, ACCESS_DENIED, 0x09, 0x0A):  # plain and callback ACEs
            mask = struct.unpack_from("<I", b, body)[0]
            out.append(Ace(ACCESS_ALLOWED if atype in (ACCESS_ALLOWED, 0x09) else ACCESS_DENIED, aflags, mask, sid_from(b, body + 4)[0]))
        elif atype in (ACCESS_ALLOWED_OBJECT, ACCESS_DENIED_OBJECT, 0x0B, 0x0C):
            mask, oflags = struct.unpack_from("<II", b, body)
            q = body + 8
            ot = it = ""
            if oflags & ACE_OBJECT_TYPE_PRESENT:
                ot = guid_str(b[q:q + 16])
                q += 16
            if oflags & ACE_INHERITED_OBJECT_TYPE_PRESENT:
                it = guid_str(b[q:q + 16])
                q += 16
            out.append(Ace(ACCESS_ALLOWED_OBJECT if atype in (ACCESS_ALLOWED_OBJECT, 0x0B) else ACCESS_DENIED_OBJECT, aflags, mask,
                           sid_from(b, q)[0], ot, it))
        p += asize
    return out


def build(owner: str, aces: list[Ace], group: str = "") -> bytes:
    """Self-relative SD (used by tests and fakes)."""
    body = b""
    for a in aces:
        sid = sid_to_bytes(a.sid)
        if a.object_type or a.inherited_object_type:
            flags = (ACE_OBJECT_TYPE_PRESENT if a.object_type else 0) | (ACE_INHERITED_OBJECT_TYPE_PRESENT if a.inherited_object_type else 0)
            inner = struct.pack("<II", a.mask, flags) + (uuid.UUID(a.object_type).bytes_le if a.object_type else b"") + \
                (uuid.UUID(a.inherited_object_type).bytes_le if a.inherited_object_type else b"") + sid
            t = ACCESS_ALLOWED_OBJECT if a.allow else ACCESS_DENIED_OBJECT
        else:
            inner = struct.pack("<I", a.mask) + sid
            t = ACCESS_ALLOWED if a.allow else ACCESS_DENIED
        body += struct.pack("<BBH", t, a.flags, 4 + len(inner)) + inner
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(body), len(aces), 0) + body
    ob = sid_to_bytes(owner)
    gb = sid_to_bytes(group) if group else b""
    o_owner = 20
    o_group = o_owner + len(ob) if gb else 0
    o_dacl = o_owner + len(ob) + len(gb)
    return struct.pack("<BBHIIII", 1, 0, 0x8004, o_owner, o_group, 0, o_dacl) + ob + gb + acl


def mask_names(m: int) -> list[str]:
    if m & GENERIC_ALL or m & FULL_CONTROL == FULL_CONTROL:
        return ["GenericAll"]
    names = []
    for bit, n in ((GENERIC_WRITE, "GenericWrite"), (WRITE_DAC, "WriteDacl"), (WRITE_OWNER, "WriteOwner"), (WRITE_PROP, "WriteProperty"),
                   (CONTROL_ACCESS, "ExtendedRight"), (SELF, "Self"), (CREATE_CHILD, "CreateChild"), (DELETE, "Delete"),
                   (READ_PROP, "ReadProperty")):
        if m & bit:
            names.append(n)
    return names


def sid_name(sid: str, domain_sid: str = "", cache: Optional[dict] = None) -> str:
    if cache and sid in cache:
        return cache[sid]
    if sid in WELL_KNOWN:
        return WELL_KNOWN[sid]
    if domain_sid and sid.startswith(domain_sid + "-"):
        rid = int(sid.rsplit("-", 1)[1])
        if rid in DOMAIN_RIDS:
            return DOMAIN_RIDS[rid]
    return sid


def is_privileged(sid: str, domain_sid: str = "") -> bool:
    if sid in PRIVILEGED_SIDS:
        return True
    if "-" in sid and sid.startswith("S-1-5-21-"):
        return int(sid.rsplit("-", 1)[1]) in PRIVILEGED_RIDS
    return False


def is_broad(sid: str) -> bool:
    if sid in BROAD_SIDS:
        return True
    return sid.startswith("S-1-5-21-") and int(sid.rsplit("-", 1)[1]) in BROAD_RIDS
