import os
import sys
import tempfile
import struct
import pytest

# Ensure scripts dir is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))

import importlib
doh_inspector = importlib.import_module("doh-inspector")


def test_build_dns_query():
    """Verify build_dns_query produces valid RFC 1035 wireformat bytes."""
    pkt = doh_inspector.build_dns_query("google.com", qtype=1, qid=0xABCD)
    assert len(pkt) == 12 + 1 + 6 + 1 + 3 + 1 + 4  # Header (12) + \x06google\x03com\x00 (12) + QTYPE (2) + QCLASS (2) = 28
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", pkt[:12])
    assert qid == 0xABCD
    assert flags == 0x0100  # Standard query with RD=1
    assert qdcount == 1
    assert ancount == 0
    # Check domain name encoding
    assert pkt[12:19] == b"\x06google"
    assert pkt[19:23] == b"\x03com"
    assert pkt[23] == 0
    # Check QTYPE=1 (A), QCLASS=1 (IN)
    qtype, qclass = struct.unpack(">HH", pkt[24:28])
    assert qtype == 1
    assert qclass == 1


def test_parse_dns_response_a_record():
    """Verify parsing a valid DNS A record response."""
    # Build a mock response for google.com -> 142.250.190.46
    query = doh_inspector.build_dns_query("google.com", qtype=1, qid=0x1234)
    # Change flags to response (0x8180: QR=1, RD=1, RA=1, RCODE=0), ANCOUNT=1
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    # Question part from query[12:]
    question = query[12:]
    # Answer part: pointer to name at offset 12 (\xc0\x0c), TYPE=1, CLASS=1, TTL=300, RDLEN=4, IP=142.250.190.46
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([142, 250, 190, 46])
    mock_resp = header + question + answer

    parsed = doh_inspector.parse_dns_response(mock_resp)
    assert parsed["rcode"] == "NOERROR"
    assert len(parsed["answers"]) == 1
    assert parsed["answers"][0]["type"] == "A"
    assert parsed["answers"][0]["ip"] == "142.250.190.46"
    assert parsed["answers"][0]["ttl"] == 300
    assert parsed["has_ecs"] is False


def test_parse_dns_response_nxdomain():
    """Verify parsing NXDOMAIN response."""
    query = doh_inspector.build_dns_query("nonexistent.domain", qtype=1, qid=0x9999)
    # RCODE=3 (NXDOMAIN) -> flags = 0x8183
    header = struct.pack(">HHHHHH", 0x9999, 0x8183, 1, 0, 0, 0)
    mock_resp = header + query[12:]

    parsed = doh_inspector.parse_dns_response(mock_resp)
    assert parsed["rcode"] == "NXDOMAIN"
    assert len(parsed["answers"]) == 0


def test_parse_dns_response_with_ecs():
    """Verify parsing an OPT RR containing EDNS Client Subnet (Option 8)."""
    query = doh_inspector.build_dns_query("test.com", qtype=1, qid=0x1111)
    # Header with ARCOUNT=1
    header = struct.pack(">HHHHHH", 0x1111, 0x8180, 1, 0, 0, 1)
    question = query[12:]
    # OPT RR: Root name (0x00), Type 41, Payload 4096, ExtRCODE 0, RDLEN=8
    # OPT Data: Option Code 8 (ECS), Length 4, Value: 0x00, 0x01, 0x18, 0x00
    opt_data = struct.pack(">HH", 8, 4) + bytes([0x00, 0x01, 0x18, 0x00])
    opt_rr = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, len(opt_data)) + opt_data
    mock_resp = header + question + opt_rr

    parsed = doh_inspector.parse_dns_response(mock_resp)
    assert parsed["has_ecs"] is True
    assert "Code 8" in parsed["ecs_data"]


def test_classify_verdict_match():
    """Verify MATCH verdict when IP matches canonical."""
    resp = {"rcode": "NOERROR", "answers": [{"type": "A", "ip": "1.2.3.4"}]}
    verdict, details, _ = doh_inspector.classify_verdict("example.com", "Clean", resp, ["1.2.3.4"])
    assert verdict == "MATCH"


def test_classify_verdict_ad_blocked():
    """Verify AD-BLOCKED verdict when tracker resolves to 0.0.0.0 or NXDOMAIN."""
    resp1 = {"rcode": "NOERROR", "answers": [{"type": "A", "ip": "0.0.0.0"}]}
    verdict1, _, _ = doh_inspector.classify_verdict("doubleclick.net", "Ads", resp1, ["142.250.190.46"])
    assert verdict1 == "AD-BLOCKED"

    resp2 = {"rcode": "NXDOMAIN", "answers": []}
    verdict2, _, _ = doh_inspector.classify_verdict("doubleclick.net", "Ads", resp2, ["142.250.190.46"])
    assert verdict2 == "AD-BLOCKED"


def test_classify_verdict_censored():
    """Verify CENSORED verdict when non-ad domain is sinkholed to 0.0.0.0."""
    resp = {"rcode": "NOERROR", "answers": [{"type": "A", "ip": "0.0.0.0"}]}
    verdict, _, _ = doh_inspector.classify_verdict("instagram.com", "Blocked", resp, ["57.144.112.34"])
    assert verdict == "CENSORED"


def test_classify_verdict_timeout():
    """Verify TIMEOUT verdict when error occurs."""
    resp = {"rcode": "TIMEOUT", "error": "Connection timed out", "answers": []}
    verdict, _, _ = doh_inspector.classify_verdict("gemini.google.com", "AI", resp, ["142.250.190.46"])
    assert verdict == "TIMEOUT/BLOCKED"


def test_report_generation():
    """Verify Markdown and HTML report generation creates valid non-empty files."""
    mock_results = [{
        "endpoint": "https://test.doh/dns-query",
        "protocol_audit": {
            "host": "test.doh",
            "resolved_ips": ["1.2.3.4"],
            "http1": True,
            "http2": True,
            "http3": False,
            "post_rfc8484": True,
            "json_doh": False,
            "avg_rtt_ms": 25.5,
            "status": "ONLINE"
        },
        "domains": [{
            "domain": "gemini.google.com",
            "category": "AI",
            "resolved_ips": ["194.110.174.251"],
            "canonical_ips": ["142.250.190.46"],
            "verdict": "SMART-DNS: PROXY",
            "details": "IP 194.110.174.251 in Romania (Oleksandr Radchenko)"
        }]
    }]

    with tempfile.TemporaryDirectory() as tmpdir:
        md_path = os.path.join(tmpdir, "test_report.md")
        html_path = os.path.join(tmpdir, "test_report.html")

        doh_inspector.generate_markdown_report(mock_results, md_path)
        doh_inspector.generate_html_report(mock_results, html_path)

        assert os.path.exists(md_path)
        assert os.path.exists(html_path)

        with open(md_path, "r", encoding="utf-8") as f:
            md_content = f.read()
            assert "DoH Inspector" in md_content
            assert "gemini.google.com" in md_content
            assert "SMART-DNS: PROXY" in md_content

        with open(html_path, "r", encoding="utf-8") as f:
            html_content = f.read()
            assert "<!DOCTYPE html>" in html_content
            assert "test.doh" in html_content
            assert "badge-proxy" in html_content
