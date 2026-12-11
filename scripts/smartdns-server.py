#!/usr/bin/env python3
"""Asyncio SmartDNS Server: DoH (nginx proxy), DoT (TLS 853), and RRL plain UDP/TCP 53."""

import argparse
import asyncio
import base64
import hmac
import logging
import os
import re
import signal
import socket
import ssl
import struct
import sys
import time
import urllib.parse
from collections import OrderedDict
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Sequence, Tuple, Union

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from vpn_core.dns_wire import (
    QCLASS_IN,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_ANY,
    RCODE_FORMERR,
    RCODE_REFUSED,
    RCODE_SERVFAIL,
    TokenBucketRRL,
    _decode_qname,
    build_a_response,
    build_empty_noerror_response,
    build_rcode_response,
    is_ip_allowed,
    parse_dns_query,
    truncate_udp_response,
)
from vpn_core.smartdns_store import (
    build_default_providers_config,
    build_domain_category_index,
    is_domestic_domain,
    load_json_safe,
    lookup_domain_override,
)

QTYPE_SVCB = 64
QTYPE_HTTPS = 65

LOG = logging.getLogger("smartdns-server")

ForwarderFn = Callable[[bytes, Tuple[str, int]], Awaitable[bytes]]


def _file_sig(path: Path) -> Optional[Tuple[int, int]]:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _extract_min_ttl(packet: bytes, default_ttl: int = 60) -> int:
    """Extract minimum RR TTL from answer section, clamped to [15, 300] seconds."""
    if len(packet) < 12:
        return default_ttl
    try:
        _, _, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", packet[:12])
        if ancount == 0:
            return 30
        pos = 12
        for _ in range(qdcount):
            _, pos = _decode_qname(packet, pos)
            pos += 4
        min_ttl: Optional[int] = None
        for _ in range(ancount):
            if pos >= len(packet):
                break
            _, pos = _decode_qname(packet, pos)
            if pos + 10 > len(packet):
                break
            _, _, ttl, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10 + rdlen
            if min_ttl is None or ttl < min_ttl:
                min_ttl = ttl
        if min_ttl is None:
            return default_ttl
        return max(15, min(300, int(min_ttl)))
    except Exception:
        return default_ttl


def _patch_response_header_for_query(resp_packet: bytes, query_packet: bytes) -> bytes:
    """Patch response QID and RD bit to match the current client query."""
    if len(resp_packet) < 12 or len(query_packet) < 4:
        return resp_packet
    qid, req_flags = struct.unpack(">HH", query_packet[:4])
    _, resp_flags = struct.unpack(">HH", resp_packet[:4])
    patched_flags = (resp_flags & ~0x0100) | (req_flags & 0x0100)
    return struct.pack(">HH", qid, patched_flags) + resp_packet[4:]


async def _default_udp_forwarder(query_packet: bytes, upstream: Tuple[str, int], timeout: float = 3.0) -> bytes:
    """Forward raw DNS wire query to upstream UDP (fallback TCP if TC=1)."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

        def connection_lost(self, exc: Optional[Exception]) -> None:
            if exc and not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=upstream)
    try:
        transport.sendto(query_packet)
        resp = await asyncio.wait_for(fut, timeout=timeout)
    finally:
        transport.close()

    if len(resp) >= 12 and (struct.unpack(">H", resp[2:4])[0] & 0x0200):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(upstream[0], upstream[1]), timeout=timeout)
        try:
            writer.write(struct.pack(">H", len(query_packet)) + query_packet)
            await writer.drain()
            len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            rlen = struct.unpack(">H", len_bytes)[0]
            if rlen >= 12:
                resp = await asyncio.wait_for(reader.readexactly(rlen), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    return resp


class SmartDNSResolver:
    """Stateful SmartDNS resolver with mtime-reloaded config/users, RRL, CIDR, and cache."""

    def __init__(
        self,
        vpn_dir: Union[str, Path],
        domestic_upstream: Tuple[str, int] = ("77.88.8.8", 53),
        general_upstreams: Sequence[Tuple[str, int]] = (("1.1.1.1", 53), ("9.9.9.9", 53)),
        forwarder: Optional[ForwarderFn] = None,
        cache_max_entries: int = 10000,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.vpn_dir = Path(vpn_dir)
        self.domestic_upstream = domestic_upstream
        self.general_upstreams = tuple(general_upstreams)
        self._forwarder: ForwarderFn = forwarder or _default_udp_forwarder
        self.cache_max_entries = max(100, int(cache_max_entries))
        self._clock = clock

        self._providers_path = self.vpn_dir / "smartdns-providers.json"
        self._state_path = self.vpn_dir / "smartdns-state.json"
        self._users_path = self.vpn_dir / "users.json"

        self._sig_providers: Any = object()
        self._sig_state: Any = object()
        self._sig_users: Any = object()

        self._providers_cfg: Dict[str, Any] = build_default_providers_config()
        self._domain_index: Dict[str, str] = {}
        self._state: Dict[str, Any] = {"categories": {}}
        self._active_tokens: set = set()
        self._allowlist_cidrs: list = []
        self._allow_unauth_doh: bool = False
        self._rrl = TokenBucketRRL(rps=30.0, burst=60, clock=self._clock)
        self._cache: OrderedDict = OrderedDict()

        self._maybe_reload(force=True)

    def _maybe_reload(self, force: bool = False) -> None:
        sig_p = _file_sig(self._providers_path)
        if force or sig_p != self._sig_providers:
            self._sig_providers = sig_p
            self._providers_cfg = load_json_safe(
                self._providers_path, default=build_default_providers_config()
            )
            self._domain_index = build_domain_category_index(self._providers_cfg)
            sec = self._providers_cfg.get("security") or {}
            self._allowlist_cidrs = list(sec.get("allowlist_cidrs") or [])
            self._allow_unauth_doh = bool(sec.get("allow_unauthenticated_doh", False))
            rps = float(sec.get("rrl_rps", 30.0))
            burst = int(sec.get("rrl_burst", 60))
            if abs(self._rrl.rps - rps) > 1e-6 or self._rrl.burst != burst:
                self._rrl = TokenBucketRRL(rps=rps, burst=burst, clock=self._clock)
            self._cache.clear()

        sig_s = _file_sig(self._state_path)
        if force or sig_s != self._sig_state:
            self._sig_state = sig_s
            self._state = load_json_safe(self._state_path, default={"categories": {}})

        sig_u = _file_sig(self._users_path)
        if force or sig_u != self._sig_users:
            self._sig_users = sig_u
            users_data = load_json_safe(self._users_path, default={"users": []})
            tokens = set()
            for u in users_data.get("users") or []:
                if isinstance(u, dict) and u.get("status", "active") == "active":
                    tok = u.get("sub_token")
                    if isinstance(tok, str) and tok:
                        tokens.add(tok)
            self._active_tokens = tokens

    def is_token_valid(self, token: str) -> bool:
        """Check DoH path token against active users in users.json."""
        self._maybe_reload()
        if self._allow_unauth_doh:
            return True
        if not token or not isinstance(token, str):
            return False
        return any(hmac.compare_digest(token, t) for t in self._active_tokens)

    def check_plain_client_access(self, client_ip: str) -> Tuple[bool, bool]:
        """Return (cidr_allowed, rrl_allowed) for plain UDP/TCP 53 clients."""
        self._maybe_reload()
        if not is_ip_allowed(client_ip, self._allowlist_cidrs):
            return False, False
        if not self._rrl.allow(client_ip):
            return True, False
        return True, True

    async def resolve_packet(self, query_packet: bytes, client_ip: str = "127.0.0.1") -> Optional[bytes]:
        """Resolve an RFC 1035 DNS wire query packet asynchronously."""
        self._maybe_reload()
        if len(query_packet) < 12:
            return None
        try:
            parsed = parse_dns_query(query_packet)
        except ValueError:
            return build_rcode_response(query_packet, RCODE_FORMERR)

        # Reject response packets (QR=1), non-standard OPCODEs, non-IN class, and ANY amplification
        if (parsed.flags & 0x8000) != 0 or (parsed.flags & 0x7800) != 0:
            return build_rcode_response(query_packet, RCODE_REFUSED)
        if parsed.qclass != QCLASS_IN or parsed.qtype == QTYPE_ANY:
            return build_rcode_response(query_packet, RCODE_REFUSED)

        active_ip, _ = lookup_domain_override(parsed.qname, self._domain_index, self._state)
        if active_ip:
            if parsed.qtype == QTYPE_A:
                return build_a_response(query_packet, active_ip, ttl=60)
            # Suppress AAAA and HTTPS/SVCB records for overridden domains to prevent direct-IP bypass
            if parsed.qtype in (QTYPE_AAAA, QTYPE_SVCB, QTYPE_HTTPS):
                return build_empty_noerror_response(query_packet)

        cache_key = (parsed.qname, parsed.qtype)
        now = self._clock()
        cached = self._cache.get(cache_key)
        if cached is not None:
            cached_pkt, expires_at = cached
            q_slice = query_packet[12 : parsed.question_end]
            if expires_at > now and cached_pkt[12 : 12 + len(q_slice)] == q_slice:
                self._cache.move_to_end(cache_key)
                return _patch_response_header_for_query(cached_pkt, query_packet)
            if expires_at <= now:
                del self._cache[cache_key]

        upstreams = (
            (self.domestic_upstream,)
            if is_domestic_domain(parsed.qname)
            else self.general_upstreams
        )
        fallback_resp: Optional[bytes] = None
        for upstream in upstreams:
            try:
                resp = await self._forwarder(query_packet, upstream)
                if len(resp) >= 12:
                    rcode = struct.unpack(">H", resp[2:4])[0] & 0x0F
                    if rcode in (RCODE_SERVFAIL, RCODE_REFUSED):
                        fallback_resp = resp
                        continue
                    ttl = _extract_min_ttl(resp)
                    self._cache[cache_key] = (resp, now + ttl)
                    self._cache.move_to_end(cache_key)
                    while len(self._cache) > self.cache_max_entries:
                        self._cache.popitem(last=False)
                    return _patch_response_header_for_query(resp, query_packet)
            except Exception as exc:
                LOG.debug("Upstream %s failed for %s: %s", upstream, parsed.qname, exc)

        if fallback_resp is not None:
            return _patch_response_header_for_query(fallback_resp, query_packet)
        return build_rcode_response(query_packet, RCODE_SERVFAIL)


# ==============================================================================
# Server Transports: Plain UDP/TCP 53, DoT 853, DoH HTTP/1.1 8053
# ==============================================================================


class _UDPDNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, resolver: SmartDNSResolver):
        self.resolver = resolver
        self.transport: Optional[asyncio.DatagramTransport] = None
        self._tasks: set = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        client_ip = addr[0]
        cidr_ok, rrl_ok = self.resolver.check_plain_client_access(client_ip)
        if not cidr_ok or not rrl_ok:
            # Drop silently on RRL / unauthorized IP to avoid UDP DNS amplification
            return
        task = asyncio.create_task(self._reply(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _reply(self, data: bytes, addr: Tuple[str, int]) -> None:
        try:
            max_udp = 512
            try:
                max_udp = parse_dns_query(data).max_udp_payload
            except ValueError:
                pass
            resp = await self.resolver.resolve_packet(data, client_ip=addr[0])
            if resp and self.transport and not self.transport.is_closing():
                self.transport.sendto(truncate_udp_response(resp, max_size=max_udp), addr)
        except Exception as exc:
            LOG.debug("UDP handler error from %s: %s", addr, exc)


async def start_udp_server(
    resolver: SmartDNSResolver,
    host: str = "127.0.0.1",
    port: int = 53,
) -> Tuple[asyncio.DatagramTransport, _UDPDNSProtocol]:
    loop = asyncio.get_running_loop()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return await loop.create_datagram_endpoint(
        lambda: _UDPDNSProtocol(resolver),
        local_addr=(host, port),
        family=family,
    )


async def _handle_stream_dns_conn(
    resolver: SmartDNSResolver,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    is_plain_dns: bool,
) -> None:
    peer = writer.get_extra_info("peername")
    client_ip = peer[0] if isinstance(peer, tuple) and peer else "127.0.0.1"
    try:
        while True:
            try:
                len_hdr = await asyncio.wait_for(reader.readexactly(2), timeout=15.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                break
            qlen = struct.unpack(">H", len_hdr)[0]
            if qlen < 12 or qlen > 65535:
                break
            try:
                query_pkt = await asyncio.wait_for(reader.readexactly(qlen), timeout=10.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                break

            if is_plain_dns:
                cidr_ok, rrl_ok = resolver.check_plain_client_access(client_ip)
                if not cidr_ok or not rrl_ok:
                    resp = build_rcode_response(query_pkt, RCODE_REFUSED)
                    writer.write(struct.pack(">H", len(resp)) + resp)
                    await writer.drain()
                    break

            resp = await resolver.resolve_packet(query_pkt, client_ip=client_ip)
            if not resp:
                break
            writer.write(struct.pack(">H", len(resp)) + resp)
            await writer.drain()
    except Exception as exc:
        LOG.debug("Stream DNS error (%s): %s", client_ip, exc)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def start_tcp_server(
    resolver: SmartDNSResolver,
    host: str = "127.0.0.1",
    port: int = 53,
) -> asyncio.AbstractServer:
    return await asyncio.start_server(
        lambda r, w: _handle_stream_dns_conn(resolver, r, w, is_plain_dns=True),
        host=host,
        port=port,
    )


class DoTCertReloader:
    """Reload TLS cert chain into SSLContext on cert/key file change or SIGHUP."""

    def __init__(self, cert_path: Union[str, Path], key_path: Union[str, Path]):
        self.cert_path = Path(cert_path)
        self.key_path = Path(key_path)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._last_sig: Tuple[Any, Any] = (None, None)
        self.reload(force=True)

    def reload(self, force: bool = False) -> bool:
        sig = (_file_sig(self.cert_path), _file_sig(self.key_path))
        if not force and sig == self._last_sig:
            return False
        if sig[0] is None or sig[1] is None:
            return False
        self.ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self._last_sig = sig
        return True


async def start_dot_server(
    resolver: SmartDNSResolver,
    host: str = "0.0.0.0",
    port: int = 853,
    cert_path: Union[str, Path] = "",
    key_path: Union[str, Path] = "",
) -> Tuple[asyncio.AbstractServer, DoTCertReloader]:
    reloader = DoTCertReloader(cert_path, key_path)

    async def _on_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        reloader.reload(force=False)
        await _handle_stream_dns_conn(resolver, reader, writer, is_plain_dns=False)

    server = await asyncio.start_server(
        _on_conn,
        host=host,
        port=port,
        ssl=reloader.ctx,
    )
    return server, reloader


_DOH_ROUTE_RE = re.compile(r"^/dns-query/([A-Za-z0-9_-]+)$")


async def _send_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    content_type: str,
    body: bytes,
    extra_headers: Optional[Dict[str, str]] = None,
) -> None:
    lines = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    hdr = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    writer.write(hdr + body)
    await writer.drain()


async def _handle_doh_http_conn(
    resolver: SmartDNSResolver,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    peer = writer.get_extra_info("peername")
    client_ip = peer[0] if isinstance(peer, tuple) and peer else "127.0.0.1"
    try:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            return

        if len(raw_head) > 16384:
            await _send_http_response(writer, 431, "Request Header Fields Too Large", "text/plain", b"Headers too large\n")
            return

        head_lines = raw_head.decode("latin-1").split("\r\n")
        req_parts = head_lines[0].split()
        if len(req_parts) < 2:
            await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Bad Request\n")
            return

        method = req_parts[0].upper()
        target = req_parts[1]
        parsed_url = urllib.parse.urlsplit(target)
        path = parsed_url.path

        headers: Dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        fwd_ip = headers.get("x-real-ip") or client_ip

        if path == "/healthz":
            await _send_http_response(writer, 200, "OK", "application/json", b'{"status":"ok"}\n')
            return

        m = _DOH_ROUTE_RE.match(path)
        if not m:
            await _send_http_response(writer, 404, "Not Found", "text/plain", b"Not Found\n")
            return

        token = m.group(1)
        if not resolver.is_token_valid(token):
            await _send_http_response(writer, 403, "Forbidden", "text/plain", b"Forbidden\n")
            return

        dns_pkt: Optional[bytes] = None
        if method == "GET":
            qs = urllib.parse.parse_qs(parsed_url.query)
            raw_b64 = (qs.get("dns") or [""])[0]
            if not raw_b64:
                await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Missing dns parameter\n")
                return
            pad = "=" * ((4 - len(raw_b64) % 4) % 4)
            try:
                dns_pkt = base64.urlsafe_b64decode(raw_b64 + pad)
            except Exception:
                await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Invalid dns base64\n")
                return
        elif method == "POST":
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype and ctype != "application/dns-message":
                await _send_http_response(writer, 415, "Unsupported Media Type", "text/plain", b"Unsupported Media Type\n")
                return
            try:
                clen = int(headers.get("content-length", "0"))
            except ValueError:
                await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Invalid Content-Length\n")
                return
            if clen < 12 or clen > 65535:
                await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Invalid DNS payload length\n")
                return
            try:
                dns_pkt = await asyncio.wait_for(reader.readexactly(clen), timeout=10.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Truncated body\n")
                return
        else:
            await _send_http_response(writer, 405, "Method Not Allowed", "text/plain", b"Method Not Allowed\n")
            return

        resp_pkt = await resolver.resolve_packet(dns_pkt, client_ip=fwd_ip)
        if not resp_pkt:
            await _send_http_response(writer, 400, "Bad Request", "text/plain", b"Malformed DNS packet\n")
            return

        await _send_http_response(
            writer,
            200,
            "OK",
            "application/dns-message",
            resp_pkt,
            extra_headers={"Cache-Control": "max-age=60"},
        )
    except Exception as exc:
        LOG.debug("DoH HTTP error (%s): %s", client_ip, exc)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def start_doh_http_server(
    resolver: SmartDNSResolver,
    host: str = "127.0.0.1",
    port: int = 8053,
) -> asyncio.AbstractServer:
    return await asyncio.start_server(
        lambda r, w: _handle_doh_http_conn(resolver, r, w),
        host=host,
        port=port,
    )


async def run_servers(args: argparse.Namespace) -> None:
    resolver = SmartDNSResolver(args.vpn_dir)
    udp_transport, _ = await start_udp_server(resolver, args.dns_host, args.dns_port)
    tcp_server = await start_tcp_server(resolver, args.dns_host, args.dns_port)
    doh_server = await start_doh_http_server(resolver, args.doh_host, args.doh_port)
    LOG.info("Plain DNS listening on %s:%s (UDP/TCP)", args.dns_host, args.dns_port)
    LOG.info("DoH HTTP backend listening on %s:%s", args.doh_host, args.doh_port)

    dot_server = None
    dot_reloader: Optional[DoTCertReloader] = None
    if args.cert and args.key and Path(args.cert).is_file() and Path(args.key).is_file():
        dot_server, dot_reloader = await start_dot_server(
            resolver, args.dot_host, args.dot_port, args.cert, args.key
        )
        LOG.info("DoT TLS listening on %s:%s", args.dot_host, args.dot_port)
    else:
        LOG.warning("DoT disabled: cert/key not found (%s, %s)", args.cert, args.key)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _on_stop() -> None:
        stop_event.set()

    def _on_sighup() -> None:
        resolver._maybe_reload(force=True)
        if dot_reloader is not None:
            dot_reloader.reload(force=True)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _on_stop)
        except NotImplementedError:
            pass
    if hasattr(signal, "SIGHUP"):
        try:
            loop.add_signal_handler(signal.SIGHUP, _on_sighup)
        except NotImplementedError:
            pass

    await stop_event.wait()
    udp_transport.close()
    tcp_server.close()
    doh_server.close()
    if dot_server is not None:
        dot_server.close()
    await tcp_server.wait_closed()
    await doh_server.wait_closed()
    if dot_server is not None:
        await dot_server.wait_closed()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Unified Self-Hosted SmartDNS Server (DoH/DoT/DNS)")
    parser.add_argument("--vpn-dir", default=os.environ.get("VPN_DIR", "/opt/vpn-installer"))
    parser.add_argument("--dns-host", default="127.0.0.1")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--doh-host", default="127.0.0.1")
    parser.add_argument("--doh-port", type=int, default=8053)
    parser.add_argument("--dot-host", default="0.0.0.0")
    parser.add_argument("--dot-port", type=int, default=853)
    parser.add_argument("--cert", default="/etc/letsencrypt/live/zzz.littfed.ru/fullchain.pem")
    parser.add_argument("--key", default="/etc/letsencrypt/live/zzz.littfed.ru/privkey.pem")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_servers(args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
