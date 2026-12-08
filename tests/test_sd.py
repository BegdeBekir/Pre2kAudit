"""Security descriptor parser tests (shared core module)."""
import struct

from pre2kaudit import _sd as SD

DOM = "S-1-5-21-111-222-333"


def test_roundtrip_plain_and_object_aces():
    aces = [SD.Ace(SD.ACCESS_ALLOWED, 0, SD.FULL_CONTROL, DOM + "-512"),
            SD.Ace(SD.ACCESS_ALLOWED_OBJECT, SD.INHERITED_ACE, SD.CONTROL_ACCESS, DOM + "-1105", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
            SD.Ace(SD.ACCESS_DENIED_OBJECT, 0, SD.WRITE_PROP, "S-1-1-0", "bf9679c0-0de6-11d0-a285-00aa003049e2",
                   "bf967a9c-0de6-11d0-a285-00aa003049e2")]
    sd = SD.parse(SD.build("S-1-5-32-544", aces, DOM + "-513"))
    assert sd.owner == "S-1-5-32-544" and sd.group == DOM + "-513"
    assert [(a.type, a.mask, a.sid, a.object_type, a.inherited_object_type) for a in sd.dacl] == \
        [(a.type, a.mask, a.sid, a.object_type, a.inherited_object_type) for a in aces]
    assert sd.dacl[1].right_name() == "DS-Replication-Get-Changes-All" and sd.dacl[1].inherited
    assert not sd.dacl[2].allow


def test_no_dacl_present():
    raw = struct.pack("<BBHIIII", 1, 0, 0x8000, 20, 0, 0, 0) + SD.sid_to_bytes("S-1-5-18")
    assert SD.parse(raw).dacl is None


def test_sid_helpers():
    b = SD.sid_to_bytes(DOM + "-500")
    assert SD.sid_from(b)[0] == DOM + "-500"
    assert SD.sid_name(DOM + "-512", DOM) == "Domain Admins"
    assert SD.sid_name("S-1-5-11") == "Authenticated Users"
    assert SD.is_privileged(DOM + "-519") and not SD.is_privileged(DOM + "-1200")
    assert SD.is_broad(DOM + "-513") and SD.is_broad("S-1-1-0") and not SD.is_broad(DOM + "-512")


def test_mask_names():
    assert SD.mask_names(SD.FULL_CONTROL) == ["GenericAll"]
    assert SD.mask_names(SD.WRITE_DAC | SD.WRITE_OWNER) == ["WriteDacl", "WriteOwner"]


def test_truncated_descriptor_rejected():
    try:
        SD.parse(b"\x01\x00")
    except ValueError:
        return
    raise AssertionError("expected ValueError")
