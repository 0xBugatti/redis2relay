"""NTLM message building/parsing and hash formatting. No external deps.

v1 CT-splitting logic credited to evilmog/ntlmv1-multi.
"""
import struct

NTLM_SIG = b"NTLMSSP\x00"


def find_ntlm(blob):
    """Locate a raw NTLMSSP message inside a possibly SPNEGO-wrapped blob.
    Returns (type, message-bytes) or (None, None)."""
    i = blob.find(NTLM_SIG)
    if i < 0:
        return None, None
    m = blob[i:]
    typ = struct.unpack("<I", m[8:12])[0]
    return typ, m


def parse_type3(msg):
    """Parse NTLMSSP Type3 -> dict(lm, nt, domain, user, host) or None."""
    def fld(off):
        ln, _max, fo = struct.unpack("<HHI", msg[off:off + 8])
        return msg[fo:fo + ln]
    try:
        return {
            "lm": fld(12),
            "nt": fld(20),
            "domain": fld(28).decode("utf-16-le", "replace"),
            "user": fld(36).decode("utf-16-le", "replace"),
            "host": fld(44).decode("utf-16-le", "replace"),
        }
    except Exception:
        return None


def _der(n):
    return bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n <= 0xFF
                                        else b"\x82" + n.to_bytes(2, "big"))


def build_type2(challenge, flags=0xE2898215, domain="", server="", fqdn=""):
    """NTLMSSP Type2, MS-NLMP 2.2.1.3: Unicode|NTLM|AlwaysSign|TargetType-
    Server|128|56|KeyExch|Version(+ESS 0x00080000 by default; pass
    flags=0xE2828215 to force non-ESS v1). Optional target-info AV pairs."""
    av = b""
    if domain or server or fqdn:
        def pair(i, v):
            b = v.encode("utf-16-le")
            return struct.pack("<HH", i, len(b)) + b
        # MS-NLMP 2.2.2.1 ids: 1 NbDomain, 2 NbComputer, 3 DnsDomain,
        # 4 DnsComputer (impacket client REQUIRES this), 5 DnsTree
        if domain:
            av += pair(1, domain)
        if server:
            av += pair(2, server)
        if fqdn:
            av += pair(3, fqdn)
            av += pair(4, server + "." + fqdn if server else fqdn)
            av += pair(5, fqdn)
        av += struct.pack("<HH", 0, 0)                 # MsvAvEOL
    return (NTLM_SIG + struct.pack("<I", 2)
            + struct.pack("<HHI", 0, 0, 56)            # TargetName: empty
            + struct.pack("<I", flags)
            + challenge + b"\x00" * 8                  # 8B chal + 8B reserved
            + struct.pack("<HHI", len(av), len(av), 56 if av else 0)
            + b"\x06\x03\xd5\x00\x00\x00\x0f\x00"      # Version 6.3.9600 NTLM
            + av)


def spnego_negtokenresp(token):
    """Wrap raw NTLMSSP Type2 in GSS NegTokenResp [A1]{negState=
    accept-incomplete, mechType=NTLMSSP, mechToken}. Windows redirector
    requires this; matches Responder's proven SMB2Session1Data bytes."""
    oid = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"  # 1.3.6.1.4.1.311.2.2.10
    t0 = b"\xa0\x03\x0a\x01\x01"
    t1 = b"\xa1" + _der(len(oid) + 2) + b"\x06" + bytes([len(oid)]) + oid
    t2 = (b"\xa2" + _der(len(token) + 2 + len(_der(len(token))))
          + b"\x04" + _der(len(token)) + token)
    inner = t0 + t1 + t2
    seq = b"\x30" + _der(len(inner)) + inner
    return b"\xa1" + _der(len(seq)) + seq


NTLMSSP_OID = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"   # 1.3.6.1.4.1.311.2.2.10
NTLM_OID = b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"          # 1.3.6.1.4.1.311.2.2.2


def spnego_negtokeninit():
    """GSS NegTokenInit for the NEGOTIATE sec blob:
    60{spnego-OID, A0{30{A0{30{mechOIDs}}}, A3{30{A0{1b hint}}}} --
    nesting verified byte-for-byte against impacket's SPNEGO_NegTokenInit."""
    oids = b"".join(b"\x06" + bytes([len(m)]) + m
                    for m in (NTLMSSP_OID, NTLM_OID))
    ml = b"\xa0" + _der(len(oids) + 2) + b"\x30" + _der(len(oids)) + oids
    tok = b"\xa0" + _der(len(b"\x30" + _der(len(ml)) + ml)) \
        + b"\x30" + _der(len(ml)) + ml
    hint = b"not_defined_in_RFC4178@please_ignore"
    t3in = b"\x1b" + bytes([len(hint)]) + hint
    t3 = (b"\xa3" + _der(2 + len(b"\xa0" + _der(len(t3in)) + t3in))
          + b"\x30" + _der(2 + len(b"\xa0" + _der(len(t3in)) + t3in))
          + b"\xa0" + _der(len(t3in)) + t3in)
    oidsp = b"\x06\x06\x2b\x06\x01\x05\x05\x02"
    body = oidsp + tok + t3
    return b"\x60" + _der(len(body)) + body


def is_v2(nt):
    """NTLMv2 responses are 24+ bytes (proof+blob); v1 is exactly 24."""
    return len(nt) > 24


def format_v2(user, domain, nt, challenge):
    """hashcat -m 5600 line (john: --format=netntlmv2 same syntax)."""
    return "%s::%s:%s:%s:%s" % (
        user, domain, challenge.hex(), nt[:16].hex(), nt[16:].hex())


def format_v1(user, domain, lm, nt, challenge):
    """hashcat -m 5500 / john netntlmv3 line."""
    return "%s::%s:%s:%s:%s" % (user, domain, lm.hex(), nt.hex(),
                                challenge.hex())


def split_v1_des(nt, challenge):
    """NetNTLMv1 -> DES known-plaintext problems (evilmog/ntlmv1-multi).

    NT response = DES(k1,C)||DES(k2,C)||DES(k3,C); k1/k2 hold 7 NT-hash
    bytes each (2^56 DES each), k3 holds the last 2 (2^16, free).
    Returns (hashcat_14000_lines, ct3_hex, cracksh_line).
    """
    if len(nt) != 24:
        return [], None, None
    ch = challenge.hex()
    ct1, ct2, ct3 = nt[0:8].hex(), nt[8:16].hex(), nt[16:24].hex()
    return (["%s:%s" % (ct1, ch), "%s:%s" % (ct2, ch)],
            ct3,
            "NTHASH:%s:%s" % (nt.hex(), ch))
