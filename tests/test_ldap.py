"""Tests for the shared LDAP client (BER, filters, NTLM sealing, value helpers). Generated from net/core."""
from datetime import timedelta

import pytest

from pre2kaudit import _ldap as L
from pre2kaudit import _ntlm as ntlm


def test_ber_roundtrip():
    enc = L.seq(L.ber_int(5), L.ber_str("abc"), L.ber_bool(True))
    tag, value, end = L.read_tlv(enc)
    assert tag == 0x30 and end == len(enc)
    kids = L.children(value)
    assert L.to_int(kids[0][1]) == 5 and kids[1][1] == b"abc" and kids[2][1] == b"\xff"


def test_ber_long_length_and_negative_int():
    big = L.ber_str("x" * 300)
    assert big[1] == 0x82 and L.read_tlv(big)[1] == b"x" * 300
    assert L.to_int(L.read_tlv(L.ber_int(-1))[1]) == -1
    assert L.to_int(L.read_tlv(L.ber_int(128))[1]) == 128


def test_incomplete_element_raises():
    with pytest.raises(IndexError):
        L.read_tlv(L.ber_str("hello")[:-1])


def test_filter_equality_presence_and_boolean():
    assert L.compile_filter("(cn=bob)") == L.seq(L.ber_str("cn"), L.ber_str("bob"), tag=0xA3)
    assert L.compile_filter("(objectClass=*)") == L.ber_str("objectClass", 0x87)
    f = L.compile_filter("(&(objectCategory=person)(!(cn=x))(|(a=1)(b=2)))")
    assert f[0] == 0xA0
    kids = L.children(L.read_tlv(f)[1])
    assert [k[0] for k in kids] == [0xA3, 0xA2, 0xA1]


def test_filter_bitwise_matching_rule():
    f = L.compile_filter("(userAccountControl:1.2.840.113556.1.4.803:=4194304)")
    tag, value, _ = L.read_tlv(f)
    assert tag == 0xA9
    kids = dict(L.children(value))
    assert kids[0x81] == b"1.2.840.113556.1.4.803" and kids[0x82] == b"userAccountControl" and kids[0x83] == b"4194304"


def test_filter_substring_and_escape():
    tag, value, _ = L.read_tlv(L.compile_filter("(servicePrincipalName=MSSQL*)"))
    assert tag == 0xA4
    assert L.escape("a*b(c)") == "a\\2ab\\28c\\29"
    assert L.read_tlv(L.compile_filter("(cn=a\\2ab)"))[1].endswith(b"a*b")


def test_bad_filter():
    with pytest.raises(L.FilterError):
        L.compile_filter("(cn=a))")


def test_ntlm_seal_roundtrip_against_server_side():
    key = bytes(range(16))
    flags = ntlm.NEGOTIATE_KEY_EXCH | ntlm.NEGOTIATE_SEAL | ntlm.NEGOTIATE_SIGN
    client = ntlm.Session(key, flags)
    server = ntlm.Session(key, flags)
    # A server is the mirror image: swap directions.
    server.c_sign, server.s_sign = server.s_sign, server.c_sign
    server.c_seal, server.s_seal = server.s_seal, server.c_seal
    for msg in (b"first ldap message", b"second"):
        sig, sealed = client.seal(msg)
        assert sealed != msg and len(sig) == 16
        assert server.unseal(sig, sealed) == msg
    sig, sealed = server.seal(b"reply")
    assert client.unseal(sig, sealed) == b"reply"


def test_unseal_detects_tampering():
    key = b"k" * 16
    a, b = ntlm.Session(key, ntlm.NEGOTIATE_KEY_EXCH), ntlm.Session(key, ntlm.NEGOTIATE_KEY_EXCH)
    b.c_sign, b.s_sign, b.c_seal, b.s_seal = b.s_sign, b.c_sign, b.s_seal, b.c_seal
    sig, sealed = a.seal(b"payload")
    with pytest.raises(ValueError):
        b.unseal(sig, sealed[:-1] + bytes([sealed[-1] ^ 1]))


def test_value_helpers():
    assert L.uac_flags(0x10200) == ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]
    assert L.filetime("0") is None and L.filetime("9223372036854775807") is None
    assert L.filetime("132000000000000000").year == 2019
    assert L.interval("-36288000000000") == timedelta(days=42)
    sid = bytes([1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]) + (1).to_bytes(4, "little") + (2).to_bytes(4, "little") + (3).to_bytes(4, "little") + (500).to_bytes(4, "little")
    assert L.sid_to_str(sid) == "S-1-5-21-1-2-3-500"
    assert L.domain_dn("corp.example.com") == "DC=corp,DC=example,DC=com"
    assert L.dn_to_domain("CN=x,OU=y,DC=corp,DC=local") == "corp.local"


def test_creds_parsing():
    import argparse
    c = L.creds_from_args(argparse.Namespace(user="CORP\\alice", password="pw", domain="", hashes=None))
    assert (c.domain, c.user) == ("CORP", "alice")
    c = L.creds_from_args(argparse.Namespace(user="bob@corp.local", password="", domain="", hashes="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"))
    assert (c.user, c.domain, c.nthash.hex()) == ("bob", "corp.local", "8846f7eaee8fb117ad06bdd830b7586c")
