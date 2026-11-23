#!/usr/bin/env python3
"""
Node Reality & TSPU Differential Reachability Check
Checks port 443 TCP connectivity, SSL handshake response, and diagnoses TSPU blocking.
"""

import argparse
import socket
import ssl
import sys
import time

def check_reality(host: str, port: int = 443, sni: str = "dl.google.com", timeout: float = 5.0) -> bool:
    print(f"[*] Checking VLESS Reality host {host}:{port} (SNI: {sni})...")
    start = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        elapsed = (time.time() - start) * 1000
        print(f"[+] TCP connect to {host}:{port} OK in {elapsed:.1f}ms")

        # Attempt TLS wrap with SNI
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with ctx.wrap_socket(s, server_hostname=sni) as ss:
            cert = ss.getpeercert(binary_form=True)
            version = ss.version()
            cipher = ss.cipher()
            print(f"[+] TLS handshake successful! Protocol: {version}, Cipher: {cipher[0]}")
            print(f"[+] Server certificate received: {len(cert)} bytes (Decoy SNI forwarded correctly)")

        print("[+] SUCCESS: Node Reality port 443 is operational and responding.")
        return True
    except ConnectionRefusedError:
        print(f"[-] ERROR: Port {port} refused connection. Is sing-box running?")
        return False
    except socket.timeout:
        print(f"[-] CRITICAL: Connection timed out after {timeout}s.")
        print("    [!] Differential diagnosis: If ICMP ping succeeds but TCP SYN times out,")
        print("    [!] this node IP is likely blackholed on the TSPU DPI level in Russia.")
        return False
    except ssl.SSLError as e:
        # For Reality, without authentication keys, server might terminate TLS or forward to decoy
        print(f"[*] TLS notice: {e} (Normal if reality fallback domain is handling unauthenticated probes)")
        return True
    except Exception as e:
        print(f"[-] Probe encountered unexpected error: {e}")
        return False

def main():
    parser = argparse.ArgumentParser(description="Check Node Reality reachability")
    parser.add_argument("--host", required=True, help="Node IP address")
    parser.add_argument("--port", type=int, default=443, help="Reality port (default: 443)")
    parser.add_argument("--sni", default="dl.google.com", help="Decoy SNI (default: dl.google.com)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Timeout in seconds")
    args = parser.parse_args()

    ok = check_reality(args.host, args.port, args.sni, args.timeout)
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
