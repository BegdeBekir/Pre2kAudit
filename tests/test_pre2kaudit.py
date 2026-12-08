import argparse
from datetime import datetime, timedelta, timezone

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from pre2kaudit import _krb as krb
from pre2kaudit import _ntlm as ntlm
from pre2kaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def ft(t):
    return str(int((t - EPOCH).total_seconds() * 10_000_000))


def gt(t):
    return t.strftime("%Y%m%d%H%M%S.0Z")


def computer(name, uac=0x1020, logons=0, last=None, pw_delay=0, created_days=400):
    c = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=created_days)
    kw = {"sAMAccountName": name + "$", "userAccountControl": uac, "logonCount": logons, "whenCreated": gt(c),
          "pwdLastSet": ft(c + timedelta(seconds=pw_delay))}
    if last:
        kw["lastLogonTimestamp"] = ft(c + timedelta(days=1))
    return FakeEntry("CN=%s,CN=Computers,%s" % (name, BASE), objectClass=["top", "user", "computer"], **kw)


def directory(extra=(), members=()):
    entries = [
        FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM)),
        FakeEntry("CN=Pre-Windows 2000 Compatible Access,CN=Builtin," + BASE, objectClass=["top", "group"],
                  objectSid=sid_bytes("S-1-5-32-554"), member=list(members)),
    ]
    return FakeDirectory(entries + list(extra))


def run(monkeypatch, d, verify_result=None, **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    calls = []
    if verify_result:
        def fake(host, realm, sam, pw, timeout):
            calls.append((sam, pw))
            return verify_result(sam)
        monkeypatch.setattr(cli, "verify", fake)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           verify=bool(verify_result), max_verify=50, rotation_window=300, try_empty=False)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}, calls


def test_password_derivation():
    assert cli.pre2k_password("KIOSK-LOBBY$") == "kiosk-lobby"
    assert cli.pre2k_password("VERYLONGCOMPUTERNAME$") == "verylongcomput"
    assert len(cli.pre2k_password("ABCDEFGHIJKLMNO$")) == 14


def test_rc4_known_vector():
    assert krb.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"


def test_rc4_hmac_roundtrip():
    key = ntlm.nt_hash("pre2k01")
    ct = krb.rc4_hmac_encrypt(key, 1, b"hello timestamp", confounder=b"\x01" * 8)
    assert krb.rc4_hmac_decrypt(key, 1, ct) == b"hello timestamp"
    assert len(ct) == 16 + 8 + len(b"hello timestamp")


def test_pa_enc_timestamp_shape():
    pa = krb.pa_enc_timestamp(ntlm.nt_hash("x"))
    assert pa[:1] == b"\x30" and b"\xa1\x03\x02\x01\x02" in pa  # padata-type 2


def test_classification(monkeypatch):
    d = directory([computer("PRE2K01"), computer("OLDPC", pw_delay=86400 * 30), computer("USED", logons=12, last=True, pw_delay=86400 * 60),
                   computer("REUSED", logons=3, last=True),
                   computer("CLEAN", uac=0x1000), computer("OFF", uac=0x1022), computer("DC1", uac=0x2020)])
    rows, by, _ = run(monkeypatch, d)
    v = {r["name"]: r["verdict"] for r in rows if r["kind"] == "computer"}
    assert v == {"PRE2K01$": "likely", "OLDPC$": "possible", "USED$": "flag left", "REUSED$": "likely"}
    assert set(by) == {"pre2k-candidates", "pre2k-notreqd-flag"}
    assert by["pre2k-candidates"].severity == "medium" and "--verify" in by["pre2k-candidates"].detail
    assert by["pre2k-candidates"].evidence == {"likely": ["PRE2K01$", "REUSED$"], "possible": ["OLDPC$"]}
    assert by["pre2k-notreqd-flag"].severity == "low"


def test_verify_valid_and_invalid(monkeypatch):
    d = directory([computer("PRE2K01"), computer("KIOSK-LOBBY"), computer("CHANGED")])
    res = {"PRE2K01$": ("valid", ""), "KIOSK-LOBBY$": ("valid", ""), "CHANGED$": ("invalid", "")}
    rows, by, calls = run(monkeypatch, d, verify_result=lambda s: res[s])
    assert ("KIOSK-LOBBY$", "kiosk-lobby") in calls
    assert by["pre2k-password-valid"].severity == "high"
    assert sorted(by["pre2k-password-valid"].evidence["accounts"]) == ["KIOSK-LOBBY$", "PRE2K01$"]
    assert "pre2k-candidates" not in by
    assert by["pre2k-notreqd-flag"].evidence["accounts"] == ["CHANGED$"]
    assert {r["name"]: r["verified"] for r in rows if r["kind"] == "computer"}["CHANGED$"] == "invalid"


def test_verify_unverified_keeps_candidate(monkeypatch):
    d = directory([computer("AESONLY")])
    rows, by, _ = run(monkeypatch, d, verify_result=lambda s: ("unverified", "AES-only"))
    assert "pre2k-password-valid" not in by
    assert "inconclusive" in by["pre2k-candidates"].detail
    assert rows[0]["verified"] == "unverified (AES-only)"


def test_max_verify(monkeypatch):
    d = directory([computer("PC%02d" % i) for i in range(10)])
    _, _, calls = run(monkeypatch, d, verify_result=lambda s: ("invalid", ""), max_verify=3)
    assert len(calls) == 3


def test_group_everyone_wellknown_dn(monkeypatch):
    m = ["CN=Everyone,CN=WellKnown Security Principals,CN=Configuration," + BASE,
         "CN=S-1-5-11,CN=ForeignSecurityPrincipals," + BASE]
    rows, by, _ = run(monkeypatch, directory(members=m))
    g = [r for r in rows if r["kind"] == "group"][0]
    assert g["members"] == ["Everyone", "Authenticated Users"]
    assert set(by) == {"pre2k-group-everyone"} and by["pre2k-group-everyone"].severity == "medium"


def test_group_anonymous(monkeypatch):
    m = ["CN=S-1-5-7,CN=ForeignSecurityPrincipals," + BASE, "CN=S-1-1-0,CN=ForeignSecurityPrincipals," + BASE]
    _, by, _ = run(monkeypatch, directory(members=m))
    assert by["pre2k-group-anonymous"].severity == "high" and "pre2k-group-everyone" in by


def test_group_resolves_member_sid(monkeypatch):
    user = FakeEntry("CN=svc,CN=Users," + BASE, objectClass=["top", "user"], objectSid=sid_bytes(DOM + "-1105"))
    rows, by, _ = run(monkeypatch, directory([user], members=[user.dn]))
    g = [r for r in rows if r["kind"] == "group"][0]
    assert g["members"] and not by


def test_clean_domain(monkeypatch):
    rows, by, _ = run(monkeypatch, directory([computer("WS01", uac=0x1000, logons=5, last=True)],
                                             members=["CN=S-1-5-11,CN=ForeignSecurityPrincipals," + BASE]))
    assert not by and [r["kind"] for r in rows] == ["group"]


def test_verify_requires_permission(capsys):
    assert cli.main(["10.0.0.10", "-u", "a", "-p", "b", "-d", "C", "--verify"]) == 2


def test_needs_account():
    assert cli.main(["10.0.0.10"]) == 2


def test_verify_maps_kdc_errors(monkeypatch):
    monkeypatch.setattr(cli.krb, "exchange", lambda *a, **k: b"")
    for code, want in ((24, "invalid"), (14, "unverified"), (18, "unverified"), (6, "unverified")):
        monkeypatch.setattr(cli.krb, "parse", lambda data, c=code: krb.Reply("error", c, "KDC_ERR_%d" % c))
        assert cli.verify("dc", "CORP.LOCAL", "PC$", "pc", 1)[0] == want
    monkeypatch.setattr(cli.krb, "parse", lambda data: krb.Reply("as-rep"))
    assert cli.verify("dc", "CORP.LOCAL", "PC$", "pc", 1) == ("valid", "")
    def boom(*a, **k):
        raise OSError("refused")
    monkeypatch.setattr(cli.krb, "exchange", boom)
    assert cli.verify("dc", "CORP.LOCAL", "PC$", "pc", 1)[0] == "unverified"


# --- final pass: --try-empty and AES pre-authentication -------------------------------------------------------------------

def user(name, uac=0x220, admin=0):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "person", "user"], objectCategory="person",
                     sAMAccountName=name, userAccountControl=uac, adminCount=admin)


def test_try_empty_users_and_computers(monkeypatch):
    d = directory([computer("KIOSK", logons=3, last=True, pw_delay=86400 * 30), user("svc_print", admin=1), user("temp"),
                   user("gone", uac=0x222)])
    empties = {"KIOSK$", "svc_print"}
    rows, checks, calls = run(monkeypatch, d, verify_result=lambda sam: ("valid", "") if sam in empties else ("invalid", ""),
                              verify=False, try_empty=True)
    assert sorted(calls) == [("KIOSK$", ""), ("svc_print", ""), ("temp", "")]
    assert checks["pre2k-empty-password"].evidence["accounts"] == ["KIOSK$"]
    f = checks["empty-password-user"]
    assert f.severity == "critical" and f.evidence["accounts"] == ["svc_print"] and f.evidence["admin_count"] == ["svc_print"]
    assert {r["name"]: r["verified"] for r in rows if r["kind"] == "user"} == {"svc_print": "empty password valid",
                                                                                "temp": "empty password invalid"}


def test_try_empty_needs_permission():
    assert cli.main(["10.0.0.10", "-u", "a", "-p", "b", "--try-empty"]) == 2


def test_verify_uses_aes_when_rc4_refused(monkeypatch):
    sent = []

    def exchange(host, msg, timeout):
        sent.append(msg)
        return msg

    def parse(msg):
        if len(sent) == 1:
            return krb.Reply("error", 25, etypes=[18, 17], salts=["CORP.LOCALhostkiosk.corp.local", ""])
        return krb.Reply("as-rep")
    monkeypatch.setattr(krb, "exchange", exchange)
    monkeypatch.setattr(krb, "parse", parse)
    assert cli.verify("dc", "corp.local", "KIOSK$", "kiosk", 1) == ("valid", "")
    assert b"\xa0\x03\x02\x01\x12" in sent[1]           # EncryptedData etype 18 in PA-ENC-TIMESTAMP
