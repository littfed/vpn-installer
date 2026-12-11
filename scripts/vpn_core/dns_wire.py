"""Pure-Python RFC 1035 DNS wire parser/builder, RRL limiter, and CIDR checks."""

from collections import OrderedDict
import ipaddress
import socket
import struct
import time
from dataclasses import dataclass
from typing import Callable, List, Sequence, Tuple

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
    """Parsed fields from the header, first question, and EDNS0 OPT record of a DNS query."""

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
        if not part:
            raise ValueError(f"Empty DNS label in domain: {domain}")
        b = part.encode("idna")
        if len(b) > 63:
            raise ValueError(f"DNS label too long: {part}")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    if len(out) > 255:
        raise ValueError(f"DNS name exceeds 255 octets: {len(out)}")
    return bytes(out)


def _decode_qname(packet: bytes, offset: int, allow_compression: bool = True) -> Tuple[str, int]:
    if offset < 0:
        raise ValueError("Negative DNS offset")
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
            if not allow_compression:
                raise ValueError("Compression pointer not allowed in question")
            if pos + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr < 12 or ptr >= len(packet):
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
    """Build a standard recursive DNS query packet for the given domain and qtype."""
    header = struct.pack(">HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + _encode_qname(domain) + struct.pack(">HH", qtype, QCLASS_IN)


def extract_max_udp_payload(packet: bytes) -> int:
    """Extract the client's EDNS0 OPT UDP payload size, clamped to [512, 4096]."""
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
            pos += 10
            if pos + rdlen > len(packet):
                return 512
            pos += rdlen
        for _ in range(arcount):
            _, pos = _decode_qname(packet, pos)
            if pos + 10 > len(packet):
                return 512
            atype, aclass, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(packet):
                return 512
            pos += rdlen
            if atype == QTYPE_OPT:
                return max(512, min(4096, aclass))
    except (ValueError, struct.error):
        return 512
    return 512


def parse_dns_query(packet: bytes) -> DNSQuery:
    """Parse a raw DNS query packet and return a DNSQuery instance."""
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    qid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet has no question")
    qname, pos = _decode_qname(packet, 12, allow_compression=False)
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
    opcode = req_flags & 0x7800
    rd = req_flags & 0x0100
    resp_flags = 0x8000 | opcode | rd | 0x0080 | (rcode & 0x0F)
    return struct.pack(">HHHHHH", qid, resp_flags, 1, ancount, 0, 0)


def build_a_response(query_packet: bytes, ipv4: str, ttl: int = 60) -> bytes:
    """Build a single-A-record NOERROR DNS response echoing the query's first question."""
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    header = _response_header(query_packet, RCODE_NOERROR, ancount=1)
    rdata = socket.inet_pton(socket.AF_INET, ipv4)
    safe_ttl = max(0, min(0x7FFFFFFF, int(ttl)))
    answer = struct.pack(">HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, safe_ttl, 4) + rdata
    return header + question + answer


def build_empty_noerror_response(query_packet: bytes) -> bytes:
    """Build a NOERROR DNS response with zero answers (NODATA)."""
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    return _response_header(query_packet, RCODE_NOERROR, ancount=0) + question


def build_rcode_response(query_packet: bytes, rcode: int) -> bytes:
    """Build an error DNS response with the specified RCODE, tolerating malformed questions."""
    if len(query_packet) < 12:
        return b""
    try:
        parsed = parse_dns_query(query_packet)
        question = query_packet[12 : parsed.question_end]
        return _response_header(query_packet, rcode, ancount=0) + question
    except (ValueError, struct.error):
        qid, req_flags = struct.unpack(">HH", query_packet[:4])
        opcode = req_flags & 0x7800
        return struct.pack(">HHHHHH", qid, 0x8000 | opcode | (rcode & 0x0F), 0, 0, 0, 0)


def parse_ipv4_answers(packet: bytes) -> List[str]:
    """Extract all IPv4 A record addresses from a NOERROR DNS response packet."""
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
                ips.append(socket.inet_ntop(socket.AF_INET, packet[pos : pos + 4]))
            pos += rdlen
        return ips
    except (ValueError, struct.error):
        return []


def truncate_udp_response(packet: bytes, max_size: int = 512) -> bytes:
    """Truncate an oversized DNS response to fit within max_size and set the TC bit."""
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
    except (ValueError, struct.error):
        pass
    return struct.pack(">HHHHHH", qid, flags, 0, 0, 0, 0)[:max_size]


class TokenBucketRRL:
    """Per-source-IP token-bucket Response Rate Limiter for plain UDP/TCP DNS."""

    def __init__(
        self,
        rps: float = 30.0,
        burst: int = 60,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = 10000,
    ):
        self.rps = max(0.1, float(rps))
        self.burst = max(1, int(burst))
        self._clock = clock
        self.max_entries = max(1, int(max_entries))
        self._buckets: OrderedDict[str, Tuple[float, float]] = OrderedDict()

    def allow(self, client_ip: str) -> bool:
        """Consume one token for client_ip if available; return True if allowed."""
        now = self._clock()
        tokens, last = self._buckets.get(client_ip, (float(self.burst), now))
        elapsed = max(0.0, now - last)
        tokens = min(float(self.burst), tokens + elapsed * self.rps)
        if tokens < 1.0:
            self._buckets[client_ip] = (tokens, now)
            self._buckets.move_to_end(client_ip)
            allowed = False
        else:
            self._buckets[client_ip] = (tokens - 1.0, now)
            self._buckets.move_to_end(client_ip)
            allowed = True

        cutoff = now - 60.0
        while self._buckets:
            _, (_, oldest_ts) = next(iter(self._buckets.items()))
            if oldest_ts >= cutoff:
                break
            self._buckets.popitem(last=False)
        while len(self._buckets) > self.max_entries:
            self._buckets.popitem(last=False)
        return allowed


def is_ip_allowed(client_ip: str, allowlist_cidrs: Sequence[str]) -> bool:
    """Return True if client_ip matches any CIDR in allowlist_cidrs (or if allowlist is empty)."""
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
