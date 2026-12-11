import socket
import struct
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.dns_wire import (
    QCLASS_IN,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_ANY,
    QTYPE_OPT,
    RCODE_FORMERR,
    RCODE_REFUSED,
    TokenBucketRRL,
    _decode_qname,
    _encode_qname,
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


def test_rrl_bounded_eviction_under_spoofed_ip_flood():
    now = 1000.0
    rrl = TokenBucketRRL(rps=1.0, burst=1, clock=lambda: now, max_entries=5)
    # Seed 5 IPs and exhaust 10.0.0.0
    for i in range(5):
        assert rrl.allow(f"10.0.0.{i}") is True
    assert len(rrl._buckets) == 5

    # Touch 10.0.0.0 so it moves to the MRU end (and fails due to 0 tokens left)
    assert rrl.allow("10.0.0.0") is False

    # Flood 20 additional unique IPs within <60s; size must remain strictly <= 5
    for i in range(5, 25):
        now += 0.1
        assert rrl.allow(f"10.0.0.{i}") is True
        assert len(rrl._buckets) <= 5

    assert len(rrl._buckets) == 5
    # Verify LRU eviction kept only the 5 most recently seen IPs
    assert list(rrl._buckets.keys()) == [f"10.0.0.{i}" for i in range(20, 25)]

    # Advance >60s and insert one new IP; expired entries are evicted from the head
    now += 61.0
    assert rrl.allow("192.0.2.1") is True
    assert list(rrl._buckets.keys()) == ["192.0.2.1"]


def test_edns0_opt_max_udp_payload_extraction():
    base_q = bytearray(build_a_query("example.org", qid=0x5555))
    struct.pack_into(">H", base_q, 10, 1)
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

    # Truncated OPT RDATA falls back to 512 instead of trusting truncated OPT header
    opt_truncated_rdata = b"\x00" + struct.pack(">HHIH", QTYPE_OPT, 1232, 0, 10) + b"\x00\x01"
    assert extract_max_udp_payload(bytes(base_q) + opt_truncated_rdata) == 512


def test_encode_qname_and_compressed_question_rejection():
    # Empty interior labels and oversized labels / total QNAME > 255
    with pytest.raises(ValueError):
        _encode_qname("foo..bar")
    with pytest.raises(ValueError):
        _encode_qname("a" * 64 + ".com")
    # 4 labels of 62 chars each -> 4 * 63 + 1 = 253 (valid), + ".aa" (+3 = 256 > 255)
    long_domain = ".".join(["a" * 62] * 4 + ["aa"])
    with pytest.raises(ValueError):
        _encode_qname(long_domain)

    # Compression pointer in Question #1 is disallowed in parse_dns_query
    compressed_q1 = (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + b"\x03foo\xc0\x0c"
        + struct.pack(">HH", 1, 1)
    )
    with pytest.raises(ValueError, match="Compression pointer not allowed"):
        parse_dns_query(compressed_q1)

    # Pointer pointing into the 12-byte header (< 12) is rejected even when compression allowed
    ptr_into_hdr = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x04"
    with pytest.raises(ValueError, match="out of bounds"):
        _decode_qname(ptr_into_hdr, 12, allow_compression=True)
    with pytest.raises(ValueError, match="Negative DNS offset"):
        _decode_qname(ptr_into_hdr, -1)


def test_malformed_packets_and_compression_edge_cases():
    with pytest.raises(ValueError):
        parse_dns_query(b"\x00" * 11)

    no_q = struct.pack(">HHHHHH", 0x1234, 0x0100, 0, 0, 0, 0)
    with pytest.raises(ValueError):
        parse_dns_query(no_q)

    loop_pkt = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(loop_pkt)

    oob_ptr = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\xff" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(oob_ptr)

    reserved_lbl = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x41a\x00" + struct.pack(">HH", 1, 1)
    with pytest.raises(ValueError):
        parse_dns_query(reserved_lbl)

    unterminated = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x03foo"
    with pytest.raises(ValueError):
        parse_dns_query(unterminated)

    # Malformed packet fallback in build_rcode_response preserves OPCODE
    loop_with_opcode = struct.pack(">HHHHHH", 0x1234, 0x2800, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    resp_err = build_rcode_response(loop_with_opcode, RCODE_FORMERR)
    assert len(resp_err) == 12
    resp_flags = struct.unpack(">H", resp_err[2:4])[0]
    assert (resp_flags & 0x0F) == RCODE_FORMERR
    assert (resp_flags & 0x7800) == 0x2800
    assert build_rcode_response(b"\x00\x01", RCODE_FORMERR) == b""


def test_parse_ipv4_answers_cname_multiple_a_and_cidr_edge_cases():
    assert parse_ipv4_answers(b"\x00" * 5) == []

    q = build_a_query("www.example.com", qid=0x2222)
    refused = build_rcode_response(q, RCODE_REFUSED)
    assert parse_ipv4_answers(refused) == []

    # Preserve OPCODE and clamp TTL to [0, 0x7FFFFFFF]
    q_opcode = bytearray(q)
    struct.pack_into(">H", q_opcode, 2, 0x1100)  # OPCODE=2 (0x1000) + RD=1 (0x0100)
    resp_clamped = build_a_response(bytes(q_opcode), "8.8.8.8", ttl=0xFFFFFFFF)
    assert (struct.unpack(">H", resp_clamped[2:4])[0] & 0x7800) == 0x1000
    ttl_val = struct.unpack(">I", resp_clamped[-10:-6])[0]
    assert ttl_val == 0x7FFFFFFF

    resp_zero_ttl = build_a_response(q, "8.8.8.8", ttl=-10)
    assert parse_ipv4_answers(resp_zero_ttl) == ["8.8.8.8"]
    assert parse_ipv4_answers(resp_zero_ttl[:-2]) == []

    # CNAME + multiple A records (using compression pointers)
    cname_target = _encode_qname("cdn.example.net")
    cname_offset = len(q) + 12  # offset where cdn.example.net starts in CNAME RDATA
    cname_rr = struct.pack(">HHHIH", 0xC00C, 5, QCLASS_IN, 60, len(cname_target)) + cname_target
    a_ptr = 0xC000 | cname_offset
    a_rr_1 = struct.pack(">HHHIH", a_ptr, QTYPE_A, QCLASS_IN, 60, 4) + socket.inet_pton(socket.AF_INET, "203.0.113.10")
    a_rr_2 = struct.pack(">HHHIH", a_ptr, QTYPE_A, QCLASS_IN, 60, 4) + socket.inet_pton(socket.AF_INET, "203.0.113.11")
    multi_resp = bytearray(struct.pack(">HHHHHH", 0x2222, 0x8180, 1, 3, 0, 0))
    multi_resp.extend(q[12:])
    multi_resp.extend(cname_rr)
    multi_resp.extend(a_rr_1)
    multi_resp.extend(a_rr_2)
    assert parse_ipv4_answers(bytes(multi_resp)) == ["203.0.113.10", "203.0.113.11"]

    # Invalid IPv4 string rejected strictly by inet_pton
    with pytest.raises(OSError):
        build_a_response(q, "1.2")

    # Invalid client IP / invalid CIDR / IPv4-mapped IPv6 handling
    assert is_ip_allowed("not-an-ip", ["10.0.0.0/8"]) is False
    assert is_ip_allowed("10.0.0.1", ["invalid-cidr", "10.0.0.0/8"]) is True
    assert is_ip_allowed("::ffff:10.0.0.5", ["10.0.0.0/8"]) is True
    assert is_ip_allowed("::ffff:1.2.3.4", ["10.0.0.0/8"]) is False
    assert is_ip_allowed("2001:db8::1", ["2001:db8::/32"]) is True


def _load_smartdns_server_module():
    import importlib.util

    srv_path = REPO_ROOT / "scripts" / "smartdns-server.py"
    spec = importlib.util.spec_from_file_location("smartdns_server", srv_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _setup_smartdns_vpn_dir(tmp_path: Path):
    import json
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic

    cfg = build_default_providers_config()
    save_json_atomic(tmp_path / "smartdns-providers.json", cfg)
    save_json_atomic(
        tmp_path / "smartdns-state.json",
        {
            "updated_at": "2026-12-11T12:00:00+00:00",
            "categories": {
                "gemini": {"active_ip": "162.35.51.215", "status": "healthy"},
                "antigravity": {"active_ip": "162.35.51.217", "status": "stale"},
            },
        },
    )
    (tmp_path / "users.json").write_text(
        json.dumps(
            {
                "users": [
                    {"name": "alice", "status": "active", "sub_token": "tok_active_123"},
                    {"name": "bob", "status": "suspended", "sub_token": "tok_revoked_456"},
                ]
            }
        ),
        encoding="utf-8",
    )


def test_resolver_overrides_domestic_general_cache_and_tokens(tmp_path):
    import asyncio
    from vpn_core.smartdns_store import save_json_atomic

    srv = _load_smartdns_server_module()
    _setup_smartdns_vpn_dir(tmp_path)

    forwarded = []

    async def fake_forwarder(query_pkt: bytes, upstream: tuple) -> bytes:
        parsed = parse_dns_query(query_pkt)
        forwarded.append((parsed.qname, parsed.qtype, upstream))
        if upstream[0] == "77.88.8.8":
            return build_a_response(query_pkt, "77.88.55.66", ttl=120)
        return build_a_response(query_pkt, "93.184.216.34", ttl=120)

    resolver = srv.SmartDNSResolver(tmp_path, forwarder=fake_forwarder)

    async def scenario():
        # Override A -> active_ip
        resp_gem = await resolver.resolve_packet(build_a_query("gemini.google.com", qid=0x1001))
        assert parse_ipv4_answers(resp_gem) == ["162.35.51.215"]

        # Override AAAA -> empty NOERROR (avoid IPv6 bypass)
        resp_aaaa = await resolver.resolve_packet(build_a_query("gemini.google.com", qid=0x1002, qtype=QTYPE_AAAA))
        assert struct.unpack(">H", resp_aaaa[6:8])[0] == 0
        assert (struct.unpack(">H", resp_aaaa[2:4])[0] & 0x0F) == 0

        # Override HTTPS (type 65) -> empty NOERROR (avoid Apple SVCB ipv4hint bypass)
        resp_https = await resolver.resolve_packet(build_a_query("gemini.google.com", qid=0x1006, qtype=65))
        assert struct.unpack(">H", resp_https[6:8])[0] == 0
        assert (struct.unpack(">H", resp_https[2:4])[0] & 0x0F) == 0

        # ANY -> REFUSED
        resp_any = await resolver.resolve_packet(build_a_query("gemini.google.com", qid=0x1003, qtype=QTYPE_ANY))
        assert (struct.unpack(">H", resp_any[2:4])[0] & 0x0F) == RCODE_REFUSED

        # Domestic .ru -> 77.88.8.8
        resp_ru = await resolver.resolve_packet(build_a_query("sberbank.ru", qid=0x1004))
        assert parse_ipv4_answers(resp_ru) == ["77.88.55.66"]
        assert forwarded[-1] == ("sberbank.ru", QTYPE_A, ("77.88.8.8", 53))

        # General -> 1.1.1.1, then cached on repeat with matching new QID
        resp_gen1 = await resolver.resolve_packet(build_a_query("example.com", qid=0x1005))
        assert parse_ipv4_answers(resp_gen1) == ["93.184.216.34"]
        count_before = len(forwarded)
        resp_gen2 = await resolver.resolve_packet(build_a_query("example.com", qid=0x9999))
        assert struct.unpack(">H", resp_gen2[:2])[0] == 0x9999
        assert parse_ipv4_answers(resp_gen2) == ["93.184.216.34"]
        assert len(forwarded) == count_before

        # Non-overridden Google OAuth goes to general upstream, NOT SNI IP
        resp_oauth = await resolver.resolve_packet(build_a_query("oauth2.googleapis.com", qid=0x1007))
        assert parse_ipv4_answers(resp_oauth) == ["93.184.216.34"]

    asyncio.run(scenario())

    # Token validation
    assert resolver.is_token_valid("tok_active_123") is True
    assert resolver.is_token_valid("tok_revoked_456") is False
    assert resolver.is_token_valid("unknown") is False

    # Hot-reload state file change (ensure cache/state refresh works)
    save_json_atomic(
        tmp_path / "smartdns-state.json",
        {
            "updated_at": "2026-12-11T12:05:00+00:00",
            "categories": {"gemini": {"active_ip": "162.35.51.216", "status": "healthy"}},
        },
    )
    resp_updated = asyncio.run(resolver.resolve_packet(build_a_query("gemini.google.com", qid=0x2001)))
    assert parse_ipv4_answers(resp_updated) == ["162.35.51.216"]


def test_doh_http_and_plain_udp_tcp_loopback_servers(tmp_path):
    import asyncio
    import base64
    import urllib.error
    import urllib.request

    srv = _load_smartdns_server_module()
    _setup_smartdns_vpn_dir(tmp_path)

    async def fake_forwarder(query_pkt: bytes, upstream: tuple) -> bytes:
        return build_a_response(query_pkt, "93.184.216.34", ttl=60)

    resolver = srv.SmartDNSResolver(tmp_path, forwarder=fake_forwarder)

    async def run_test():
        udp_transport, _ = await srv.start_udp_server(resolver, "127.0.0.1", 0)
        tcp_server = await srv.start_tcp_server(resolver, "127.0.0.1", 0)
        doh_server = await srv.start_doh_http_server(resolver, "127.0.0.1", 0)

        udp_port = udp_transport.get_extra_info("sockname")[1]
        tcp_port = tcp_server.sockets[0].getsockname()[1]
        doh_port = doh_server.sockets[0].getsockname()[1]

        try:
            # 1. Plain UDP loopback
            q_udp = build_a_query("gemini.google.com", qid=0x3001)
            def _udp_call():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(3.0)
                try:
                    s.sendto(q_udp, ("127.0.0.1", udp_port))
                    data, _ = s.recvfrom(4096)
                    return data
                finally:
                    s.close()

            resp_udp = await asyncio.to_thread(_udp_call)
            assert parse_ipv4_answers(resp_udp) == ["162.35.51.215"]

            # 2. Plain TCP loopback
            q_tcp = build_a_query("daily-cloudcode-pa.googleapis.com", qid=0x3002)
            reader, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
            writer.write(struct.pack(">H", len(q_tcp)) + q_tcp)
            await writer.drain()
            rlen = struct.unpack(">H", await reader.readexactly(2))[0]
            resp_tcp = await reader.readexactly(rlen)
            writer.close()
            await writer.wait_closed()
            assert parse_ipv4_answers(resp_tcp) == ["162.35.51.217"]

            # 3. DoH GET + POST + 403 invalid token
            b64 = base64.urlsafe_b64encode(q_udp).decode("ascii").rstrip("=")

            def _http_call(url: str, method: str = "GET", body: bytes = None, headers: dict = None):
                req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=3.0) as r:
                        return r.status, r.headers.get("Content-Type", ""), r.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.headers.get("Content-Type", ""), e.read()

            st_get, ct_get, data_get = await asyncio.to_thread(
                _http_call,
                f"http://127.0.0.1:{doh_port}/dns-query/tok_active_123?dns={b64}",
                "GET",
                None,
                {"Accept": "application/dns-message"},
            )
            assert st_get == 200
            assert "application/dns-message" in ct_get
            assert parse_ipv4_answers(data_get) == ["162.35.51.215"]

            st_post, _, data_post = await asyncio.to_thread(
                _http_call,
                f"http://127.0.0.1:{doh_port}/dns-query/tok_active_123",
                "POST",
                q_tcp,
                {"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            )
            assert st_post == 200
            assert parse_ipv4_answers(data_post) == ["162.35.51.217"]

            st_bad, _, _ = await asyncio.to_thread(
                _http_call,
                f"http://127.0.0.1:{doh_port}/dns-query/tok_revoked_456?dns={b64}",
                "GET",
            )
            assert st_bad == 403
        finally:
            udp_transport.close()
            tcp_server.close()
            await tcp_server.wait_closed()
            doh_server.close()
            await doh_server.wait_closed()

    asyncio.run(run_test())


def test_dot_tls_server_loopback(tmp_path):
    import asyncio
    import shutil
    import ssl
    import subprocess

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        pytest.skip("openssl binary required for ephemeral cert test")

    cert_file = tmp_path / "fullchain.pem"
    key_file = tmp_path / "privkey.pem"
    subprocess.run(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )

    srv = _load_smartdns_server_module()
    _setup_smartdns_vpn_dir(tmp_path)

    async def fake_forwarder(query_pkt: bytes, upstream: tuple) -> bytes:
        return build_a_response(query_pkt, "93.184.216.34", ttl=60)

    resolver = srv.SmartDNSResolver(tmp_path, forwarder=fake_forwarder)

    async def run_test():
        dot_server, _ = await srv.start_dot_server(resolver, "127.0.0.1", 0, cert_file, key_file)
        dot_port = dot_server.sockets[0].getsockname()[1]
        try:
            client_ctx = ssl.create_default_context(cafile=str(cert_file))
            q = build_a_query("gemini.google.com", qid=0x4444)
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", dot_port, ssl=client_ctx, server_hostname="127.0.0.1"
            )
            writer.write(struct.pack(">H", len(q)) + q)
            await writer.drain()
            rlen = struct.unpack(">H", await reader.readexactly(2))[0]
            resp = await reader.readexactly(rlen)
            writer.close()
            await writer.wait_closed()
            assert parse_ipv4_answers(resp) == ["162.35.51.215"]
        finally:
            dot_server.close()
            await dot_server.wait_closed()

    asyncio.run(run_test())


def test_resolver_upstream_servfail_fallback_and_plain_cidr_rrl(tmp_path):
    import asyncio
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic
    from vpn_core.dns_wire import RCODE_SERVFAIL

    srv = _load_smartdns_server_module()
    _setup_smartdns_vpn_dir(tmp_path)
    cfg = build_default_providers_config()
    cfg["security"]["allowlist_cidrs"] = ["127.0.0.0/8"]
    cfg["security"]["rrl_rps"] = 1
    cfg["security"]["rrl_burst"] = 1
    save_json_atomic(tmp_path / "smartdns-providers.json", cfg)

    calls = []

    async def flaky_forwarder(query_pkt: bytes, upstream: tuple) -> bytes:
        calls.append(upstream)
        if upstream == ("1.1.1.1", 53):
            return build_rcode_response(query_pkt, RCODE_SERVFAIL)
        return build_a_response(query_pkt, "9.9.9.9", ttl=60)

    clock_val = [10.0]
    resolver = srv.SmartDNSResolver(tmp_path, forwarder=flaky_forwarder, clock=lambda: clock_val[0])

    resp = asyncio.run(resolver.resolve_packet(build_a_query("fallback.example", qid=0x5555)))
    assert calls == [("1.1.1.1", 53), ("9.9.9.9", 53)]
    assert parse_ipv4_answers(resp) == ["9.9.9.9"]

    assert resolver.check_plain_client_access("8.8.8.8") == (False, False)
    assert resolver.check_plain_client_access("127.0.0.1") == (True, True)
    assert resolver.check_plain_client_access("127.0.0.1") == (True, False)
    clock_val[0] += 1.0
    assert resolver.check_plain_client_access("127.0.0.1") == (True, True)
