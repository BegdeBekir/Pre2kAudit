"""Active Directory helpers on top of _ldap: domain facts, privileged groups, recursive membership, common options."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from . import _ldap as L

IN_CHAIN = "1.2.840.113556.1.4.1941"
BIT_AND = "1.2.840.113556.1.4.803"

# name -> (relative id under the domain SID, or a full builtin SID)
PRIVILEGED = {
    "Domain Admins": "-512", "Enterprise Admins": "-519", "Schema Admins": "-518", "Administrators": "S-1-5-32-544",
    "Account Operators": "S-1-5-32-548", "Server Operators": "S-1-5-32-549", "Print Operators": "S-1-5-32-550",
    "Backup Operators": "S-1-5-32-551", "Group Policy Creator Owners": "-520", "Key Admins": "-526",
    "Enterprise Key Admins": "-527", "DnsAdmins": None,
}
TIER0 = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Key Admins", "Enterprise Key Admins")

USER_ATTRS = ["sAMAccountName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp", "description", "info", "adminCount",
              "whenCreated", "servicePrincipalName", "memberOf", "objectSid", "msDS-SupportedEncryptionTypes", "userPrincipalName",
              "displayName", "distinguishedName"]


@dataclass
class Domain:
    host: str
    base: str
    dns: str
    netbios: str = ""
    sid: str = ""
    config: str = ""
    schema: str = ""
    dc_name: str = ""
    level: int = -1
    root: Optional[L.Entry] = None
    obj: Optional[L.Entry] = None
    cache: dict = field(default_factory=dict)

    def sid_of(self, rel: str) -> str:
        return rel if rel.startswith("S-") else self.sid + rel


def add_auth_args(p, required: bool = True) -> None:
    a = p.add_argument_group("credentials" + ("" if required else " (optional)"))
    a.add_argument("-u", "--user", required=False, help="domain user (alice, CORP\\alice or alice@corp.local)")
    a.add_argument("-p", "--password", help="password")
    a.add_argument("-d", "--domain", default="", help="domain (NetBIOS or DNS name)")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT) instead of a password")
    a.add_argument("--ldaps", action="store_true", help="prefer LDAPS (636) over LDAP with NTLM sealing (389)")
    a.add_argument("--ldap-port", type=int, default=0, help="force an LDAP port")


def open_domain(host: str, args) -> tuple[L.LDAP, Domain]:
    creds = L.creds_from_args(args)
    c = L.connect(host, creds, args.timeout, getattr(args, "ldaps", False), getattr(args, "ldap_port", 0))
    root = c.rootdse(["defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName",
                      "domainFunctionality", "rootDomainNamingContext"])
    base = root.get("defaultNamingContext")
    d = Domain(host, base, L.dn_to_domain(base), config=root.get("configurationNamingContext"), schema=root.get("schemaNamingContext"),
               dc_name=root.get("dnsHostName"), level=root.int("domainFunctionality", -1), root=root)
    objs = c.search(base, "(objectClass=*)", ["objectSid", "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge",
                                              "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow", "pwdProperties",
                                              "ms-DS-MachineAccountQuota", "msDS-Behavior-Version", "whenCreated", "name"], L.BASE, 0)
    if objs:
        d.obj = objs[0]
        d.sid = L.sid_to_str(objs[0].bytes("objectSid"))
    try:
        parts = c.search("CN=Partitions," + d.config, "(&(objectClass=crossRef)(nCName=%s))" % L.escape(base), ["nETBIOSName"], L.ONELEVEL, 0)
        d.netbios = parts[0].get("nETBIOSName") if parts else d.dns.split(".")[0].upper()
    except L.LDAPError:
        d.netbios = d.dns.split(".")[0].upper()
    return c, d


def group_dn(c: L.LDAP, d: Domain, name: str) -> str:
    key = "group:" + name
    if key in d.cache:
        return d.cache[key]
    rel = PRIVILEGED.get(name)
    dn = ""
    try:
        if rel:
            r = c.search(d.base, "(objectSid=%s)" % d.sid_of(rel), ["distinguishedName"], page_size=0)
            if not r and rel.startswith("S-1-5-32"):
                r = c.search("CN=Builtin," + d.base, "(&(objectClass=group)(cn=%s))" % L.escape(name), ["distinguishedName"], page_size=0)
        else:
            r = c.search(d.base, "(&(objectClass=group)(sAMAccountName=%s))" % L.escape(name), ["distinguishedName"], page_size=0)
        dn = r[0].dn if r else ""
    except L.LDAPError:
        dn = ""
    d.cache[key] = dn
    return dn


def members(c: L.LDAP, d: Domain, gdn: str, attrs=USER_ATTRS, users_only: bool = False) -> list[L.Entry]:
    """Recursive members (LDAP_MATCHING_RULE_IN_CHAIN), falling back to manual expansion."""
    if not gdn:
        return []
    flt = "(memberOf:%s:=%s)" % (IN_CHAIN, L.escape(gdn))
    if users_only:
        flt = "(&(objectCategory=person)(objectClass=user)%s)" % flt
    try:
        res = c.search(d.base, flt, list(attrs) + ["objectClass"])
        if res:
            return res
    except L.LDAPError:
        pass
    seen, out, queue = set(), [], [gdn]
    while queue:
        g = queue.pop()
        if g in seen:
            continue
        seen.add(g)
        try:
            for e in c.search(d.base, "(memberOf=%s)" % L.escape(g), list(attrs) + ["objectClass"]):
                classes = [x.lower() for x in e.all("objectClass")]
                if "group" in classes:
                    queue.append(e.dn)
                    if not users_only:
                        out.append(e)
                elif not users_only or "user" in classes:
                    out.append(e)
        except L.LDAPError:
            break
    return out


def privileged_members(c: L.LDAP, d: Domain, groups=None) -> dict:
    """{group name: [user entries]} for the privileged groups."""
    out = {}
    for name in groups or PRIVILEGED:
        gdn = group_dn(c, d, name)
        if gdn:
            out[name] = [e for e in members(c, d, gdn) if "user" in [x.lower() for x in e.all("objectClass")] and
                         "computer" not in [x.lower() for x in e.all("objectClass")]]
    return out


def enabled(e: L.Entry) -> bool:
    return not e.int("userAccountControl") & 0x2


def age_days(v, now: Optional[datetime] = None) -> Optional[int]:
    t = L.filetime(v) if not isinstance(v, datetime) else v
    if not t:
        return None
    return ((now or datetime.now(timezone.utc)) - t).days
