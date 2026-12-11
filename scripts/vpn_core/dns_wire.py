"""Pure-Python RFC 1035 DNS wire parser/builder, RRL limiter, and CIDR checks."""

import ipaddress
import socket
import struct
import time
from dataclasses import dataclass
from typing import Callable, Dict, List

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_OPT = 41
QTYPE_ANY = 255
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_REFUSED = 5


@dataclass
class DNSQuery:
    qid: int
    flags: int
    qname: str
    qtype: int
    qclass: int
    question_end: int
    max_udp_payload: int


def _encode_qname(domain: str) -> bytes:
    clean = domain.strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for part in clean.split("."):
        b = part.encode("idna")
        if len(b) > 63:
            raise ValueError(f"DNS label too long: {part}")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_qname(packet: bytes, offset: int) -> tuple:
    labels: List[str] = []
    pos = offset
    seen = set()
    jumped = False
    end_pos = offset
    while pos < len(packet):
        if pos in seen:
            raise ValueError("DNS compression loop")
        seen.add(pos)
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            return ".".join(labels).lower(), end_pos
        label_type = length & 0xC0
        if label_type == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= len(packet):
                raise ValueError("DNS pointer out of bounds")
            if not jumped:
                end_pos = pos + 2
            jumped = True
            pos = ptr
        elif label_type != 0x00:
            raise ValueError(f"Reserved DNS label type: {label_type:#x}")
        else:
            pos += 1
            if pos + length > len(packet):
                raise ValueError("Truncated DNS label")
            labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
            pos += length
    raise ValueError("Unterminated DNS name")


def build_a_query(domain: str, qid: int = 0x1234, qtype: int = QTYPE_A) -> bytes:
    header = struct.pack(">HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + _encode_qname(domain) + struct.pack(">HH", qtype, QCLASS_IN)


def extract_max_udp_payload(packet: bytes) -> int:
    if len(packet) < 12:
        return 512
    qdcount, ancount, nscount, arcount = struct.unpack(">HHHH", packet[4:12])
    if arcount == 0:
        return 512
    pos = 12
    try:
        for _ in range(qdcount):
            _, pos = _decode_qname(packet, pos)
            if pos + 4 > len(packet):
                return 512
            pos += 4
        for _ in range(ancount + nscount):
            _, pos = _decode_qname(packet, pos)
            if pos + 10 > len(packet):
                return 512
            _, _, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10 + rdlen
        for _ in range(arcount):
            _, pos = _decode_qname(packet, pos)
            if pos + 10 > len(packet):
                return 512
            atype, aclass, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10 + rdlen
            if atype == QTYPE_OPT:
                return max(512, min(4096, aclass))
    except Exception:
        return 512
    return 512


def parse_dns_query(packet: bytes) -> DNSQuery:
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    qid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet has no question")
    qname, pos = _decode_qname(packet, 12)
    if pos + 4 > len(packet):
        raise ValueError("Truncated question section")
    qtype, qclass = struct.unpack(">HH", packet[pos : pos + 4])
    return DNSQuery(
        qid=qid,
        flags=flags,
        qname=qname,
        qtype=qtype,
        qclass=qclass,
        question_end=pos + 4,
        max_udp_payload=extract_max_udp_payload(packet),
    )


def _response_header(query_packet: bytes, rcode: int, ancount: int) -> bytes:
    qid, req_flags = struct.unpack(">HH", query_packet[:4])
    rd = req_flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080 | (rcode & 0x0F)
    return struct.pack(">HHHHHH", qid, resp_flags, 1, ancount, 0, 0)


def build_a_response(query_packet: bytes, ipv4: str, ttl: int = 60) -> bytes:
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    header = _response_header(query_packet, RCODE_NOERROR, ancount=1)
    rdata = socket.inet_aton(ipv4)
    safe_ttl = max(0, int(ttl))
    answer = struct.pack(">HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, safe_ttl, 4) + rdata
    return header + question + answer


def build_empty_noerror_response(query_packet: bytes) -> bytes:
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    return _response_header(query_packet, RCODE_NOERROR, ancount=0) + question


def build_rcode_response(query_packet: bytes, rcode: int) -> bytes:
    if len(query_packet) < 12:
        return b""
    try:
        parsed = parse_dns_query(query_packet)
        question = query_packet[12 : parsed.question_end]
        return _response_header(query_packet, rcode, ancount=0) + question
    except Exception:
        qid = struct.unpack(">H", query_packet[:2])[0]
        return struct.pack(">HHHHHH", qid, 0x8000 | (rcode & 0x0F), 0, 0, 0, 0)


def parse_ipv4_answers(packet: bytes) -> List[str]:
    if len(packet) < 12:
        return []
    _, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", packet[:12])
    if (flags & 0x0F) != 0:
        return []
    pos = 12
    try:
        for _ in range(qdcount):
            _, pos = _decode_qname(packet, pos)
            if pos + 4 > len(packet):
                return []
            pos += 4
        ips: List[str] = []
        for _ in range(ancount):
            if pos >= len(packet):
                break
            _, pos = _decode_qname(packet, pos)
            if pos + 10 > len(packet):
                break
            atype, _, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(packet):
                break
            if atype == QTYPE_A and rdlen == 4:
                ips.append(socket.inet_ntoa(packet[pos : pos + 4]))
            pos += rdlen
        return ips
    except (ValueError, struct.error):
        return []


def truncate_udp_response(packet: bytes, max_size: int = 512) -> bytes:
    if len(packet) <= max_size or len(packet) < 12:
        return packet
    qid, flags = struct.unpack(">HH", packet[:4])
    flags |= 0x0200  # TC=1
    try:
        parsed = parse_dns_query(packet)
        q_bytes = packet[12 : parsed.question_end]
        hdr = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0)
        if len(hdr) + len(q_bytes) <= max_size:
            return hdr + q_bytes
    except Exception:
        pass
    return struct.pack(">HHHHHH", qid, flags, 0, 0, 0, 0)[:max_size]


class TokenBucketRRL:
    """Per-source-IP token-bucket Response Rate Limiter for plain UDP/TCP DNS."""

    def __init__(self, rps: float = 30.0, burst: int = 60, clock: Callable[[], float] = time.monotonic):
        self.rps = max(0.1, float(rps))
        self.burst = max(1, int(burst))
        self._clock = clock
        self._buckets: Dict[str, tuple] = {}

    def allow(self, client_ip: str) -> bool:
        now = self._clock()
        tokens, last = self._buckets.get(client_ip, (float(self.burst), now))
        elapsed = max(0.0, now - last)
        tokens = min(float(self.burst), tokens + elapsed * self.rps)
        if tokens < 1.0:
            self._buckets[client_ip] = (tokens, now)
            return False
        self._buckets[client_ip] = (tokens - 1.0, now)
        if len(self._buckets) > 10000:
            cutoff = now - 60.0
            stale = [k for k, (_, ts) in self._buckets.items() if ts < cutoff]
            for k in stale:
                del self._buckets[k]
        return True


def is_ip_allowed(client_ip: str, allowlist_cidrs: List[str]) -> bool:
    if not allowlist_cidrs:
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    mapped_v4 = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) else None
    for raw in allowlist_cidrs:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            if addr in net or (
                mapped_v4 is not None
                and isinstance(net, ipaddress.IPv4Network)
                and mapped_v4 in net
            ):
                return True
        except ValueError:
            continue
    return False
