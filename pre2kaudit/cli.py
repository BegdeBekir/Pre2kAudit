"""Pre2kAudit — "pre-Windows 2000" leftovers in Active Directory: computer accounts pre-created with the
"Assign this computer account as a pre-Windows 2000 computer" box (their password is the lower-case computer name),
found from their flags and history in LDAP; computers still flagged PASSWD_NOTREQD; and who sits in the
Pre-Windows 2000 Compatible Access group (Everyone / Anonymous Logon there means anonymous directory reads).

LDAP reads only by default. --verify (with --i-have-permission) confirms candidates with one Kerberos
pre-authentication per account using the name-derived password — a real logon attempt."""
from __future__ import annotations

import functools
import socket
import struct
from datetime import datetime, timezone

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _krb as krb
from . import _ldap as L
from . import _ntlm as ntlm
from . import _sd as SD

UAC_DISABLED, UAC_PASSWD_NOTREQD, UAC_WORKSTATION, UAC_SERVER_TRUST = 0x2, 0x20, 0x1000, 0x2000
PRE2K_GROUP = "S-1-5-32-554"
WK_NAMES = {"everyone": "S-1-1-0", "anonymous logon": "S-1-5-7", "authenticated users": "S-1-5-11"}


def pre2k_password(sam: str) -> str:
    return sam.rstrip("$").lower()[:14]


def gentime(v: str):
    try:
        return datetime.strptime(v[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def verify(host: str, realm: str, sam: str, password: str, timeout: float) -> tuple[str, str]:
    """One logon attempt: an AS-REQ with encrypted-timestamp pre-authentication, RC4 when the KDC offers it for the
    account, otherwise AES with the salt from PA-ETYPE-INFO2 (a first AS-REQ without pre-authentication, not a logon
    attempt, tells which). ('valid' | 'invalid' | 'unverified', detail)."""
    et, salt = 23, ""
    try:
        first = krb.parse(krb.exchange(host, krb.as_req(sam, realm, etypes=(18, 17, 23)), timeout))
        if first.kind == "error" and first.etypes and 23 not in first.etypes:
            et = next((e for e in (18, 17) if e in first.etypes), 23)
            salt = first.salts[first.etypes.index(et)] if et != 23 else ""
    except (OSError, ValueError, struct.error):
        pass
    if et == 23:
        pa = krb.pa_enc_timestamp(ntlm.nt_hash(password))
    else:
        pa = krb.pa_enc_timestamp_aes(krb.aes_string_to_key(password, salt or realm.upper() + sam, et), et)
    msg = krb.as_req(sam, realm, etypes=(et,), extra_padata=[pa])
    try:
        r = krb.parse(krb.exchange(host, msg, timeout))
    except (OSError, ValueError, struct.error) as e:
        return "unverified", "KDC: %s" % e
    if r.kind == "as-rep":
        return "valid", ""
    if r.code == 24:
        return "invalid", ""
    if r.code == 14:
        return "unverified", "the KDC refuses %s for this account" % krb.ETYPES.get(et, et)
    if r.code == 18:
        return "unverified", "account disabled or locked (KDC_ERR_CLIENT_REVOKED)"
    return "unverified", r.name


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []

    def find(self, check, title, sev, detail, fix, ev):
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, ev, fix))

    def run(self) -> None:
        self.computers()
        if self.args.try_empty:
            self.empty_users()
        self.group()

    def empty_users(self) -> None:
        """--try-empty: enabled users flagged PASSWD_NOTREQD, one logon attempt each with an empty password."""
        flt = ("(&(objectCategory=person)(objectClass=user)(!(objectClass=computer))(userAccountControl:1.2.840.113556.1.4.803:=%d)"
               "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" % UAC_PASSWD_NOTREQD)
        try:
            ents = self.c.search(self.d.base, flt, ["sAMAccountName", "adminCount", "pwdLastSet"])
        except L.LDAPError as e:
            core.debug("PASSWD_NOTREQD users: %s" % e)
            return
        empty = []
        for e in ents[:self.args.max_verify]:
            sam = e.get("sAMAccountName")
            res, detail = verify(self.host, self.d.dns, sam, "", self.args.timeout)
            self.rows.append({"host": self.host, "domain": self.d.dns, "kind": "user", "name": sam, "verdict": "PASSWD_NOTREQD",
                              "verified": "empty password %s" % res + (" (%s)" % detail if detail else "")})
            if res == "valid":
                empty.append((sam, e.int("adminCount") == 1))
        if empty:
            admins = [s for s, a in empty if a]
            self.find("empty-password-user", "%d user account(s) log on with an empty password" % len(empty),
                      "critical" if admins else "high",
                      "These enabled users are flagged PASSWD_NOTREQD and Kerberos pre-authentication succeeded with an empty "
                      "password: %s.%s Anyone on the network can log on as them." % (
                          ", ".join(s for s, _ in empty), " Protected (adminCount=1) accounts among them: %s." % ", ".join(admins)
                          if admins else ""),
                      "Set a strong password on each and clear the flag (Set-ADUser <name> -PasswordNotRequired $false).",
                      {"accounts": [s for s, _ in empty], "admin_count": admins})

    def computers(self) -> None:
        flt = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=%d))" % UAC_PASSWD_NOTREQD
        ents = self.c.search(self.d.base, flt, ["sAMAccountName", "userAccountControl", "logonCount", "lastLogonTimestamp", "pwdLastSet",
                                                "whenCreated", "operatingSystem", "description"])
        likely, possible, leftover = [], [], []
        for e in ents:
            uac = e.int("userAccountControl")
            if uac & (UAC_DISABLED | UAC_SERVER_TRUST) or not uac & UAC_WORKSTATION:
                continue
            sam = e.get("sAMAccountName")
            never_on = e.int("logonCount") == 0 and not L.filetime(e.get("lastLogonTimestamp"))
            created = gentime(e.get("whenCreated"))
            pls = L.filetime(e.get("pwdLastSet"))
            unchanged = bool(created and pls and abs((pls - created).total_seconds()) <= self.args.rotation_window)
            # a joined machine rotates its password at join time, so a password still dating from creation is the pre-created
            # one, whatever the logon counters say (someone may already be using it); never logged on alone is weaker evidence
            verdict = "likely" if unchanged else "possible" if never_on else "flag left"
            row = {"host": self.host, "domain": self.d.dns, "kind": "computer", "name": sam, "verdict": verdict,
                   "logon_count": e.int("logonCount"), "created": created.strftime("%Y-%m-%d") if created else "",
                   "password_set": pls.strftime("%Y-%m-%d") if pls else "", "verified": "not tested"}
            self.rows.append(row)
            (likely if verdict == "likely" else possible if verdict == "possible" else leftover).append((sam, row))
        if self.args.verify:
            for sam, row in (likely + possible)[:self.args.max_verify]:
                res, detail = verify(self.host, self.d.dns, sam, pre2k_password(sam), self.args.timeout)
                row["verified"] = res if not detail else "%s (%s)" % (res, detail)
        empty = []
        if self.args.try_empty:
            for sam, row in (likely + possible + leftover)[:self.args.max_verify]:
                if row["verified"] == "valid":
                    continue
                res, detail = verify(self.host, self.d.dns, sam, "", self.args.timeout)
                row["empty_password"] = res if not detail else "%s (%s)" % (res, detail)
                if res == "valid":
                    empty.append(sam)
        if empty:
            self.find("pre2k-empty-password", "%d computer account(s) log on with an empty password" % len(empty), "high",
                      "Kerberos pre-authentication succeeded with an empty password for these PASSWD_NOTREQD computer accounts: %s. "
                      "Each is a working domain account for anyone on the network." % ", ".join(empty),
                      "Reset the accounts (or delete unused ones) and clear PASSWD_NOTREQD.", {"accounts": empty})
        valid = [s for s, r in likely + possible if r["verified"] == "valid"]
        if valid:
            self.find("pre2k-password-valid", "%d computer account(s) use their pre-Windows 2000 password" % len(valid), "high",
                      "Kerberos pre-authentication succeeded with the lower-case computer name as the password for: %s. Each is a "
                      "working domain account for anyone who guesses it (no lockout on a correct password), enough to read the "
                      "directory, request service tickets (Kerberoasting) and enrol in machine certificate templates." %
                      ", ".join(valid), "Reset these computer accounts (or delete the unused ones) and stop pre-creating computers "
                                        "with the pre-Windows 2000 option.", {"accounts": valid})
        cand = [s for s, r in likely + possible if r["verified"] not in ("valid", "invalid")]
        if cand:
            lk = [s for s, r in likely if r["verified"] not in ("valid", "invalid")]
            self.find("pre2k-candidates", "%d computer account(s) look pre-created as pre-Windows 2000" % len(cand), "medium",
                      "Enabled workstation accounts with PASSWD_NOTREQD whose password dates from their creation or that never logged on%s: %s. Accounts created with the "
                      "pre-Windows 2000 option get the lower-case computer name as password; %s." % (
                          " (%d with the creation-time password)" % len(lk) if lk else "", ", ".join(cand[:40]),
                          "run again with --verify --i-have-permission to confirm with one Kerberos pre-authentication each"
                          if not self.args.verify else "verification was inconclusive (see the rows)"),
                      "Reset or delete unused pre-created computer accounts; clear PASSWD_NOTREQD.",
                      {"likely": [s for s, _ in likely], "possible": [s for s, _ in possible]})
        leftover += [(s, r) for s, r in likely + possible if r["verified"] == "invalid"]
        if leftover:
            self.find("pre2k-notreqd-flag", "%d computer(s) still flagged PASSWD_NOTREQD" % len(leftover), "low",
                      "The password of these computers is no longer the pre-Windows 2000 one (they logged on and rotated it, or "
                      "--verify ruled it out), but the flag still allows an empty password to be set on them at any time: %s." %
                      ", ".join(s for s, _ in leftover[:40]),
                      "Clear the flag: Set-ADComputer <name> -PasswordNotRequired $false.", {"accounts": [s for s, _ in leftover]})

    def group(self) -> None:
        try:
            g = self.c.search(self.d.base, "(objectSid=%s)" % PRE2K_GROUP, ["member", "distinguishedName"], page_size=0)
            if not g:
                g = self.c.search("CN=Builtin," + self.d.base, "(cn=Pre-Windows 2000 Compatible Access)", ["member"], L.ONELEVEL, 0)
        except L.LDAPError as e:
            core.debug("pre2k group: %s" % e)
            return
        if not g:
            return
        members = []
        for dn in g[0].all("member"):
            sid = self.member_sid(dn)
            members.append((dn, sid, SD.sid_name(sid, self.d.sid) if sid else dn.split(",")[0][3:]))
        self.rows.append({"host": self.host, "domain": self.d.dns, "kind": "group", "name": "Pre-Windows 2000 Compatible Access",
                          "verdict": ", ".join(n for _, _, n in members) or "(empty)", "members": [n for _, _, n in members]})
        sids = {s for _, s, _ in members}
        if "S-1-5-7" in sids:
            self.find("pre2k-group-anonymous", "Anonymous Logon is in Pre-Windows 2000 Compatible Access", "high",
                      "Anonymous (null-session) connections get read access to user and group objects in %s: user lists, group "
                      "memberships and attributes without any account." % self.d.dns,
                      "Remove Anonymous Logon (and Everyone) from the group; keep Authenticated Users only if legacy applications "
                      "need it.", {"members": [n for _, _, n in members]})
        if "S-1-1-0" in sids:
            self.find("pre2k-group-everyone", "Everyone is in Pre-Windows 2000 Compatible Access", "medium",
                      "Everyone has the group's read access to user and group objects. Since Windows Server 2003 Everyone excludes "
                      "anonymous sessions unless 'Network access: Let Everyone permissions apply to anonymous users' is enabled "
                      "(often set together with this membership) — then the directory is readable without an account.",
                      "Replace Everyone with Authenticated Users (or empty the group).", {"members": [n for _, _, n in members]})

    def member_sid(self, dn: str) -> str:
        cn = dn.split(",")[0][3:] if dn.upper().startswith("CN=") else ""
        if cn.startswith("S-1-"):
            return cn
        if cn.lower() in WK_NAMES:
            return WK_NAMES[cn.lower()]
        try:
            r = self.c.search(dn, "(objectClass=*)", ["objectSid"], L.BASE, 0)
            return L.sid_to_str(r[0].bytes("objectSid")) if r and r[0].bytes("objectSid") else ""
        except L.LDAPError:
            return ""


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except (L.LDAPError, socket.error) as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("pre2kaudit: an account is needed (-u / -p or -H)", False)
        return 2
    if args.try_empty and not args.i_have_permission:
        core.info("pre2kaudit: --try-empty attempts one Kerberos logon per PASSWD_NOTREQD account; add --i-have-permission", False)
        return 2
    if args.verify and not args.i_have_permission:
        core.info("pre2kaudit: --verify attempts one Kerberos logon per candidate; add --i-have-permission to confirm you are "
                  "authorised", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("pre2kaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("pre2kaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("name", "NAME"), ("verdict", "VERDICT"), ("logon_count", "LOGONS"), ("created", "CREATED"),
           ("password_set", "PWD SET"), ("verified", "VERIFIED")]


def parser():
    p = core.base_parser("pre2kaudit", "Pre-Windows 2000 computer accounts (password = name), PASSWD_NOTREQD computers and the "
                         "Pre-Windows 2000 Compatible Access group. --verify confirms with one Kerberos logon per candidate.",
                         __version__, epilog="examples:\n  pre2kaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                             "  pre2kaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP --verify --i-have-permission")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--verify", action="store_true", help="confirm candidates with one Kerberos pre-authentication each (a logon attempt)")
    g.add_argument("--try-empty", action="store_true", help="one Kerberos logon with an EMPTY password for every enabled PASSWD_NOTREQD "
                   "user and computer (a failed attempt counts toward lockout)")
    g.add_argument("--i-have-permission", action="store_true", help="required with --verify / --try-empty")
    g.add_argument("--max-verify", type=int, default=50, help="most candidates verified (default %(default)s)")
    g.add_argument("--rotation-window", type=int, default=300,
                   help="seconds between creation and pwdLastSet still counted as 'never changed' (default %(default)s)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
