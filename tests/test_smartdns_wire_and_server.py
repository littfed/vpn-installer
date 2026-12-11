import struct
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.dns_wire import (
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_ANY,
    QTYPE_OPT,
    RCODE_FORMERR,
    RCODE_REFUSED,
    TokenBucketRRL,
    build_a_query,
    build_a_response,
    build_empty_noerror_response,
    build_rcode_response,
    extract_max_udp_payload,
    is_ip_allowed,
    parse_dns_query,
    parse_ipv4_answers,
    truncate_udp_response,
)


def test_parse_and_build_a_and_empty_aaaa_and_any_refused():
    q = build_a_query("gemini.google.com", qid=0x4242, qtype=QTYPE_A)
    parsed = parse_dns_query(q)
    assert parsed.qid == 0x4242
    assert parsed.qname == "gemini.google.com"
    assert parsed.qtype == QTYPE_A

    resp_a = build_a_response(q, "162.35.51.215", ttl=60)
    assert parse_ipv4_answers(resp_a) == ["162.35.51.215"]

    q_aaaa = build_a_query("gemini.google.com", qid=0x4243, qtype=QTYPE_AAAA)
    resp_aaaa = build_empty_noerror_response(q_aaaa)
    ancount = struct.unpack(">H", resp_aaaa[6:8])[0]
    rcode = struct.unpack(">H", resp_aaaa[2:4])[0] & 0x0F
    assert ancount == 0
    assert rcode == 0

    q_any = build_a_query("gemini.google.com", qid=0x4244, qtype=QTYPE_ANY)
    resp_any = build_rcode_response(q_any, RCODE_REFUSED)
    assert (struct.unpack(">H", resp_any[2:4])[0] & 0x0F) == RCODE_REFUSED


def test_udp_truncation_sets_tc_bit():
    q = build_a_query("example.com", qid=0x1111)
    assert extract_max_udp_payload(q) == 512
    oversized = bytearray(build_a_response(q, "1.2.3.4", ttl=60)) + b"\x00" * 600
    truncated = truncate_udp_response(bytes(oversized), max_size=512)
    assert len(truncated) <= 512
    flags = struct.unpack(">H", truncated[2:4])[0]
    assert (flags & 0x0200) != 0  # TC bit set

    # Small max_size that cannot fit header + question falls back to 12-byte header (qdcount=0)
    tiny = truncate_udp_response(bytes(oversized), max_size=12)
    assert len(tiny) == 12
    assert struct.unpack(">HHHHHH", tiny)[2] == 0
    assert (struct.unpack(">H", tiny[2:4])[0] & 0x0200) != 0

    # Packets already within max_size are returned unchanged
    small_resp = build_a_response(q, "1.2.3.4", ttl=60)
    assert truncate_udp_response(small_resp, max_size=512) == small_resp


def test_rrl_token_bucket_and_cidr_allowlist():
    now = 100.0
    rrl = TokenBucketRRL(rps=2.0, burst=2, clock=lambda: now)
    assert rrl.allow("1.2.3.4") is True
    assert rrl.allow("1.2.3.4") is True
    assert rrl.allow("1.2.3.4") is False
    now += 1.0
    assert rrl.allow("1.2.3.4") is True

    assert is_ip_allowed("10.0.0.5", []) is True
    assert is_ip_allowed("10.0.0.5", ["10.0.0.0/8"]) is True
    assert is_ip_allowed("1.2.3.4", ["10.0.0.0/8"]) is False


def test_edns0_opt_max_udp_payload_extraction():
    base_q = bytearray(build_a_query("example.org", qid=0x5555))
    # Set arcount = 1
    struct.pack_into(">H", base_q, 10, 1)
    # Append OPT RR: root (0x00), type=41, class=1232, ttl=0, rdlen=0
    opt_rr = b"\x00" + struct.pack(">HHIH", QTYPE_OPT, 1232, 0, 0)
    pkt_1232 = bytes(base_q) + opt_rr
    assert extract_max_udp_payload(pkt_1232) == 1232
    assert parse_dns_query(pkt_1232).max_udp_payload == 1232

    # Clamp upper bound at 4096
    opt_huge = b"\x00" + struct.pack(">HHIH", QTYPE_OPT, 9000, 0, 0)
    assert extract_max_udp_payload(bytes(base_q) + opt_huge) == 4096

    # Clamp lower bound at 512
    opt_small = b"\x00" + struct.pack(">HHIH", QTYPE_OPT, 256, 0, 0)
    assert extract_max_udp_payload(bytes(base_q) + opt_small) == 512


def test_malformed_packets_and_compression_edge_cases():
    # Too short
    with pytest.raises(ValueError):
        parse_dns_query(b"\x00" * 11)

    # Zero questions
    no_q = struct.pack(">HHHHHH", 0x1234, 0x0100, 0, 0, 0, 0)
    with pytest.raises(ValueError):
        parse_dns_query(no_q)

    # Compression pointer loop at offset 12 pointing to offset 12
    loop_pkt = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(loop_pkt)

    # Out-of-bounds compression pointer
    oob_ptr = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\xff" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(oob_ptr)

    # Reserved label type bits (0x40 / 0x80)
    reserved_lbl = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x41a\x00" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(reserved_lbl)

    # Unterminated qname (missing \x00)
    unterminated = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x03foo"
    with pytest.raises(ValueError):
        parse_dns_query(unterminated)

    # Malformed packet fallback in build_rcode_response
    resp_err = build_rcode_response(loop_pkt, RCODE_FORMERR)
    assert len(resp_err) == 12
    assert (struct.unpack(">H", resp_err[2:4])[0] & 0x0F) == RCODE_FORMERR
    assert build_rcode_response(b"\x00\x01", RCODE_FORMERR) == b""


def test_parse_ipv4_answers_and_cidr_edge_cases():
    assert parse_ipv4_answers(b"\x00" * 5) == []

    q = build_a_query("example.com", qid=0x2222)
    refused = build_rcode_response(q, RCODE_REFUSED)
    assert parse_ipv4_answers(refused) == []

    # Negative TTL gets clamped to 0 cleanly
    resp_zero_ttl = build_a_response(q, "8.8.8.8", ttl=-10)
    assert parse_ipv4_answers(resp_zero_ttl) == ["8.8.8.8"]

    # Truncated answer section should not crash
    assert parse_ipv4_answers(resp_zero_ttl[:-2]) == []

    # Invalid client IP / invalid CIDR / IPv4-mapped IPv6 handling
    assert is_ip_allowed("not-an-ip", ["10.0.0.0/8"]) is False
    assert is_ip_allowed("10.0.0.1", ["invalid-cidr", "10.0.0.0/8"]) is True
    assert is_ip_allowed("::ffff:10.0.0.5", ["10.0.0.0/8"]) is True
    assert is_ip_allowed("::ffff:1.2.3.4", ["10.0.0.0/8"]) is False
    assert is_ip_allowed("2001:db8::1", ["2001:db8::/32"]) is True
