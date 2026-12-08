"""Kerberos AS-REQ / reply codec tests (shared core module)."""
from pre2kaudit import _krb as K


def krb_error(code, etypes=(), realm="CORP.LOCAL"):
    f = [K.ctx(0, K.der_int(5)), K.ctx(1, K.der_int(30)), K.ctx(4, K.tlv(0x18, b"20261208120000Z")), K.ctx(5, K.der_int(0)),
         K.ctx(6, K.der_int(code)), K.ctx(9, K.gstr(realm)), K.ctx(10, K.principal(2, "krbtgt", realm))]
    if etypes:
        info = K.seq(*(K.seq(K.ctx(0, K.der_int(e)), K.ctx(1, K.gstr(realm + "user"))) for e in etypes))
        method = K.seq(K.seq(K.ctx(1, K.der_int(2)), K.ctx(2, K.tlv(0x04, b""))),
                       K.seq(K.ctx(1, K.der_int(K.PA_ETYPE_INFO2)), K.ctx(2, K.tlv(0x04, info))))
        f.append(K.ctx(12, K.tlv(0x04, method)))
    return K.tlv(0x7E, K.seq(*f))


def as_rep(etype=23):
    enc = K.seq(K.ctx(0, K.der_int(etype)), K.ctx(2, K.tlv(0x04, b"\x00" * 32)))
    return K.tlv(0x6B, K.seq(K.ctx(0, K.der_int(5)), K.ctx(1, K.der_int(11)), K.ctx(3, K.gstr("CORP.LOCAL")),
                             K.ctx(4, K.principal(1, "bob")), K.ctx(5, K.tlv(0x61, b"")), K.ctx(6, enc)))


def test_as_req_structure():
    msg = K.as_req("alice", "corp.local", (18, 23), nonce=1234)
    tag, body, end = K.read_tlv(msg)
    assert tag == 0x6A and end == len(msg)
    f = K.fields(K.read_tlv(body)[1])
    assert K.as_int(f[1]) == 5 and K.as_int(f[2]) == 10
    req = K.fields(K.read_tlv(f[4])[1])
    assert K.as_str(req[2]) == "CORP.LOCAL"
    cname = K.fields(K.read_tlv(req[1])[1])
    assert K.items(K.read_tlv(cname[1])[1]) == [b"alice"]
    assert [int.from_bytes(b, "big") for b in K.items(K.read_tlv(req[8])[1])] == [18, 23]
    assert K.as_int(req[7]) == 1234


def test_parse_preauth_required_with_etype_info2():
    r = K.parse(krb_error(25, (18, 23)))
    assert r.kind == "error" and r.name == "KDC_ERR_PREAUTH_REQUIRED"
    assert r.etypes == [18, 23] and r.salts[0] == "CORP.LOCALuser"
    assert r.exists is True and not r.roastable


def test_parse_unknown_and_revoked():
    assert K.parse(krb_error(6)).exists is False
    assert K.parse(krb_error(18)).exists is True
    assert K.parse(krb_error(14)).name == "KDC_ERR_ETYPE_NOSUPP"


def test_parse_as_rep_keeps_only_etype():
    r = K.parse(as_rep(23))
    assert r.roastable and r.exists and r.etypes == [23] and r.realm == "CORP.LOCAL"
    assert not hasattr(r, "cipher")


def test_der_lengths():
    long = K.tlv(0x04, b"x" * 300)
    tag, v, end = K.read_tlv(long)
    assert v == b"x" * 300 and end == len(long)
    assert K.der_int(128) == b"\x02\x02\x00\x80"


def test_supported_names():
    assert K.supported_names(24) == ["AES128", "AES256"]
    assert K.supported_names(7) == ["DES-CBC-CRC", "DES-CBC-MD5", "RC4"]
    assert K.etype_names([18, 23]) == ["aes256-cts-hmac-sha1-96", "rc4-hmac"]
