"""Unit tests for redis2relay.ntlm -- the byte-level pieces.

These would have caught the DER length-drift bug (a3/30 lengths off by two)
and the empty-target-info INVALID_PARAMETER issue. Run: python3 -m pytest
tests/ -q  (or: python3 tests/test_ntlm.py)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from redis2relay import ntlm  # noqa: E402

CHAL = bytes.fromhex("1122334455667788")


def der_walk(buf, depth=0):
    """Yield (tag, content, rest_ok) for a flat DER buffer; assert lengths."""
    i, out = 0, []
    while i < len(buf):
        tag, ln, p = buf[i], buf[i + 1], i + 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[p:p + n], "big")
            p += n
        content = buf[p:p + ln]
        assert len(content) == ln, "DER underrun at tag %#x" % tag
        out.append((tag, content))
        i = p + ln
    assert i == len(buf), "DER overrrun: %d trailing bytes" % (len(buf) - i)
    return out


def test_negtokeninit_der_walks():
    b = ntlm.spnego_negtokeninit()
    top = der_walk(b)
    assert top[0][0] == 0x60                       # [APPLICATION 0] SPNEGO
    assert b.startswith(b"\x60")                   # sane prefix
    # nested SEQUENCEs must parse without underrun (the old a3/30 bug)
    der_walk(top[0][1])


def test_negtokenresp_shape_matches_responder():
    t2 = ntlm.build_type2(CHAL)
    r = ntlm.spnego_negtokenresp(t2)
    assert r[:2] == b"\xa1\x82"                    # long-form A1 like Responder
    assert b"\xa0\x03\x0a\x01\x01" in r            # negState accept-incomplete
    assert b"\xa1\x0c\x06\x0a" + ntlm.NTLMSSP_OID in r   # supportedMech
    der_walk(r)


def test_type2_layout_populated():
    t2 = ntlm.build_type2(CHAL)
    assert t2[:8] == b"NTLMSSP\x00"
    assert struct.unpack("<I", t2[8:12])[0] == 2
    tn_len = struct.unpack("<H", t2[12:14])[0]
    assert tn_len > 0, "TargetName must be non-empty (Responder-proven)"
    assert struct.unpack("<I", t2[16:20])[0] == 0x38          # TN offset
    ti_len = struct.unpack("<H", t2[40:42])[0]
    assert ti_len > 0, "target-info must be populated (EOL at minimum)"
    assert struct.unpack("<I", t2[44:48])[0] == 0x38 + tn_len  # TI offset
    assert t2[48:56] == b"\x06\x03\x80\x25\x00\x00\x00\x0f"    # Version
    assert t2.endswith(struct.pack("<HH", 0, 0))               # MsvAvEOL
    assert len(t2) == 0x38 + tn_len + ti_len
    # ESS default flags byte-identical to Responder's
    assert struct.unpack("<I", t2[20:24])[0] == 0xE2898215


def test_v2_v1_formats():
    nt2 = bytes(range(48))                          # >24 bytes => v2
    assert ntlm.is_v2(nt2)
    line = ntlm.format_v2("u", "DOM", nt2, CHAL)
    assert line.startswith("u::DOM:1122334455667788:")
    assert line.count(":") == 5
    nt1 = bytes(range(24))                          # exactly 24 => v1
    assert not ntlm.is_v2(nt1)
    cts, ct3, cracksh = ntlm.split_v1_des(nt1, CHAL)
    assert cts == ["%s:1122334455667788" % bytes(range(8)).hex(),
                   "%s:1122334455667788" % bytes(range(8, 16)).hex()]
    assert ct3 == bytes(range(16, 24)).hex()
    assert cracksh == "NTHASH:%s:1122334455667788" % nt1.hex()


if __name__ == "__main__":
    for fn in (test_negtokeninit_der_walks,
               test_negtokenresp_shape_matches_responder,
               test_type2_layout_populated,
               test_v2_v1_formats):
        fn()
        print("PASS %s" % fn.__name__)
    print("all tests passed")
