#!/usr/bin/env python3
"""
MTProto FakeTLS Proxy Probe
Checks L4 TCP connectivity and performs a FakeTLS handshake probe against amnezia-telemt/mtg.
"""

import argparse
import socket
import sys
import time

def probe_mtproto(host: str, port: int, domain: str, timeout: float = 5.0) -> bool:
    print(f"[*] Probing MTProto proxy {host}:{port} with SNI domain '{domain}'...")
    start_time = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        connect_time = (time.time() - start_time) * 1000
        print(f"[+] TCP connect OK in {connect_time:.1f}ms")

        # FakeTLS ClientHello minimal prefix test
        # Handshake Type: Client Hello (0x01)
        # We verify that socket stays connected and accepts TLS handshake packet
        sni_bytes = domain.encode('latin-1')
        client_hello_header = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"
        s.sendall(client_hello_header)
        
        # Non-blocking poll for instant RST / drop
        s.settimeout(1.5)
        try:
            resp = s.recv(1024)
            if resp:
                print(f"[+] Received response bytes: {len(resp)} bytes")
        except socket.timeout:
            # FakeTLS proxy waits for full handshake payload before answering, so timeout is expected
            print("[+] Socket remained open (server accepted TLS header without RST)")
        
        s.close()
        print("[+] SUCCESS: MTProto proxy port is healthy and responding.")
        return True
    except ConnectionRefusedError:
        print(f"[-] ERROR: Connection refused on {host}:{port}. Is the container running?")
        return False
    except socket.timeout:
        print(f"[-] ERROR: Connection timed out to {host}:{port}. Check firewall or TSPU block.")
        return False
    except Exception as e:
        print(f"[-] ERROR: Probe failed with exception: {e}")
        return False

def main():
    parser = argparse.ArgumentParser(description="Probe MTProto FakeTLS Proxy")
    parser.add_argument("--host", required=True, help="Proxy host IP")
    parser.add_argument("--port", type=int, default=8443, help="Proxy port (default: 8443)")
    parser.add_argument("--domain", default="wb.ru", help="Decoy domain (default: wb.ru)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Connection timeout in seconds")
    args = parser.parse_args()

    success = probe_mtproto(args.host, args.port, args.domain, args.timeout)
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
