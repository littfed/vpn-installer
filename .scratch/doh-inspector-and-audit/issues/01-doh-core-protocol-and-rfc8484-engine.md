# Issue 01: Core DoH Wireformat Engine & Protocol Probing

Status: resolved
Type: task

## Summary
Implement binary DNS wireformat encoding and decoding in pure Python along with protocol probing: RFC 8484 GET (`?dns=...`), RFC 8484 POST (`Content-Type: application/dns-message`), JSON DoH (`/resolve?name=...&type=...`), and HTTP version detection (HTTP/1.1, HTTP/2, HTTP/3) using system curl / urllib fallback.

## Answer
Implemented in `scripts/doh-inspector.py`:
- `build_dns_query()`: RFC 1035 packet builder with ID, RD=1, QDCOUNT=1, QNAME labels, QTYPE, and QCLASS=1.
- `parse_dns_response()`: Decodes header flags (RCODE, QDCOUNT, ANCOUNT, ARCOUNT), A records, AAAA records, CNAME, TXT, and OPT pseudo-RR (Code 8 ECS).
- `execute_doh_curl()` & `execute_doh_urllib()`: Transports supporting GET (RFC 8484 base64), POST (`application/dns-message`), and JSON `/resolve` API with curl HTTP/2 and fallback to urllib.
- Verified with unit tests in `tests/test_doh_inspector.py`.

## Requirements
1. **Binary DNS Packet Builder & Parser:**
   - Pack standard DNS query header (`ID`, `RD=1`, `QDCOUNT=1`) and Question (QNAME labels + `QTYPE` + `QCLASS=1`).
   - Parse DNS response header (`RCODE`: `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `FORMERR`), count sections (`ANCOUNT`, `NSCOUNT`, `ARCOUNT`).
   - Extract A records (IPv4), AAAA records (IPv6), and CNAME chains. Handle DNS compression pointers (`0xC0`).
2. **DoH Protocol Transports:**
   - RFC 8484 GET with URL-safe base64 padding stripped.
   - RFC 8484 POST with binary payload.
   - JSON DoH (`/resolve` or Cloudflare/Google style schema).
3. **HTTP Protocol Probing:**
   - Test support for HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) using curl with appropriate `--http1.1`, `--http2`, `--http3` flags.
   - Measure round-trip time (RTT in ms).
4. **Resilience & Fallback:**
   - If curl is absent or lacks HTTP/3, gracefully fall back to standard Python `urllib.request` over TLS with `_create_unverified_context()` optional flag.
