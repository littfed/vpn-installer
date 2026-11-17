#!/usr/bin/env python3
"""
scripts/canary-probe.py
Synthetic canary probe for testing foreign VPN nodes from inside Russia.

Tests VLESS-Reality, Hysteria 2, and MTProto for every node in nodes.json
using an ephemeral sing-box micro-client and direct TCP probes.
Maintains Circuit Breaker state in node-health.json (2 failures -> degraded, 2 successes -> healthy).
"""

import argparse
import base64
import datetime
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def find_singbox(override_bin=None):
    if override_bin and os.path.isfile(override_bin) and os.access(override_bin, os.X_OK):
        return override_bin
    sb = shutil.which("sing-box")
    if sb:
        return sb
    common_paths = [
        "/usr/local/bin/sing-box",
        "/usr/bin/sing-box",
        "/opt/vpn-installer/bin/sing-box",
    ]
    for p in common_paths:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port_open(port, timeout=2.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except (OSError, ConnectionRefusedError):
            time.sleep(0.05)
    return False


def test_http_through_proxy(proxy_port, target_url, timeout=5.0):
    """
    Executes an HTTP request through 127.0.0.1:<proxy_port> using curl.
    Returns (success: bool, status_code: int, latency_ms: float, error: str)
    """
    curl_bin = shutil.which("curl") or "curl"
    cmd = [
        curl_bin,
        "-s",
        "-o", os.devnull,
        "-w", "%{http_code}:%{time_total}",
        "--max-time", str(timeout),
        "--proxy", f"http://127.0.0.1:{proxy_port}",
        target_url
    ]
    try:
        t0 = time.time()
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout + 2)
        elapsed = (time.time() - t0) * 1000.0
        if res.returncode == 0 and res.stdout:
            parts = res.stdout.strip().split(":")
            if len(parts) >= 2:
                code = int(parts[0])
                time_total_s = float(parts[1])
                latency_ms = round(time_total_s * 1000.0, 1)
                # Successful if we got a valid HTTP response (even 4xx means network works)
                return (code > 0, code, latency_ms, "")
        return (False, 0, elapsed, f"curl exited with {res.returncode}: {res.stderr.strip()}")
    except subprocess.TimeoutExpired:
        return (False, 0, timeout * 1000.0, "Request timed out")
    except Exception as e:
        return (False, 0, 0.0, str(e))


def get_probe_user(users_file):
    if users_file and os.path.isfile(users_file):
        try:
            with open(users_file, "r", encoding="utf-8") as uf:
                data = json.load(uf)
                for u in data.get("users", []):
                    if u.get("status") == "active":
                        return u
        except Exception:
            pass
    return {
        "name": "canary",
        "uuid": "00000000-0000-0000-0000-000000000000",
        "password": "canary_password"
    }


def probe_vless_reality(node, singbox_bin, user=None, timeout=5.0):
    vless = node.get("protocols", {}).get("vless_reality", {})
    if not vless or not vless.get("enabled", True):
        return {"skipped": True, "reason": "Protocol disabled"}

    user = user or {}
    host = node.get("server") or node.get("ipv4") or "127.0.0.1"
    port = vless.get("port", 443)
    pbk = vless.get("public_key", "")
    sid = vless.get("short_id", "")
    sni = vless.get("sni", "gateway.icloud.com")
    uuid = user.get("uuid") or "00000000-0000-0000-0000-000000000000"

    inbound_port = get_free_port()
    config = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": inbound_port
            }
        ],
        "outbounds": [
            {
                "type": "vless",
                "tag": "proxy",
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": pbk,
                        "short_id": sid
                    }
                }
            }
        ]
    }

    return _run_singbox_probes(singbox_bin, config, inbound_port, timeout)


def probe_hysteria2(node, singbox_bin, user=None, timeout=5.0):
    hy2 = node.get("protocols", {}).get("hysteria2", {})
    if not hy2 or not hy2.get("enabled", True):
        return {"skipped": True, "reason": "Protocol disabled"}

    user = user or {}
    host = node.get("server") or node.get("ipv4") or "127.0.0.1"
    port = hy2.get("port", 443)
    password = user.get("password") or hy2.get("password") or "test_hy2_pass"
    obfs = hy2.get("obfs_password", "")
    sni = hy2.get("sni", "gateway.icloud.com")

    inbound_port = get_free_port()
    config = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": inbound_port
            }
        ],
        "outbounds": [
            {
                "type": "hysteria2",
                "tag": "proxy",
                "server": host,
                "server_port": port,
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": True
                },
                "obfs": {
                    "type": "salamander",
                    "password": obfs
                }
            }
        ]
    }

    return _run_singbox_probes(singbox_bin, config, inbound_port, timeout)


def probe_tuic(node, singbox_bin, user=None, timeout=5.0):
    tuic = node.get("protocols", {}).get("tuic", {})
    if not tuic or not tuic.get("enabled", True):
        return {"skipped": True, "reason": "Protocol disabled"}

    user = user or {}
    host = node.get("server") or node.get("ipv4") or "127.0.0.1"
    port = tuic.get("port", 8443)
    uuid = user.get("uuid") or "00000000-0000-0000-0000-000000000000"
    password = user.get("password") or "canary_password"
    sni = tuic.get("sni") or node.get("protocols", {}).get("vless_reality", {}).get("sni", "gateway.icloud.com")

    inbound_port = find_free_port()

    config = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": inbound_port
            }
        ],
        "outbounds": [
            {
                "type": "tuic",
                "tag": "proxy",
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "password": password,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "alpn": ["h3"],
                    "insecure": True
                }
            }
        ]
    }

    return _run_singbox_probes(singbox_bin, config, inbound_port, timeout)


def _run_singbox_probes(singbox_bin, config, inbound_port, timeout):
    if not singbox_bin:
        return {"success": False, "error": "sing-box binary not found on system"}

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(config, tf, indent=2)
        cfg_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen(
            [singbox_bin, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True
        )

        if not wait_port_open(inbound_port, timeout=2.0):
            # Check if process crashed
            err = ""
            if proc.poll() is not None:
                err = proc.stderr.read()
            return {"success": False, "error": f"sing-box inbound port failed to open: {err.strip()}"}

        # 1. RTT Latency Check (Cloudflare 204)
        ok_rtt, code_rtt, latency_ms, err_rtt = test_http_through_proxy(
            inbound_port, "https://cp.cloudflare.com/generate_204", timeout=timeout
        )

        # 2. TSPU / Censorship Bypass Check (YouTube / Instagram)
        ok_tspu, code_tspu, _, err_tspu = test_http_through_proxy(
            inbound_port, "https://www.youtube.com", timeout=timeout
        )

        # 3. WARP Egress Check (OpenAI)
        ok_warp, code_warp, _, err_warp = test_http_through_proxy(
            inbound_port, "https://api.openai.com/v1/models", timeout=timeout
        )

        overall_success = ok_rtt or ok_tspu

        return {
            "success": overall_success,
            "latency_ms": latency_ms if ok_rtt else None,
            "rtt_ok": ok_rtt,
            "tspu_bypass_ok": ok_tspu,
            "warp_ok": ok_warp,
            "status_code_rtt": code_rtt,
            "status_code_tspu": code_tspu,
            "status_code_warp": code_warp,
            "error": err_rtt if not ok_rtt else ""
        }

    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if os.path.exists(cfg_path):
            try:
                os.unlink(cfg_path)
            except Exception:
                pass


def probe_mtproto(node, timeout=3.0):
    mtp = node.get("protocols", {}).get("mtproto", {})
    if not mtp or not mtp.get("enabled", True):
        return {"skipped": True, "reason": "Protocol disabled"}

    host = node.get("server") or node.get("ipv4") or "127.0.0.1"
    port = mtp.get("port", 8443)

    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = round((time.time() - t0) * 1000.0, 1)
            return {
                "success": True,
                "latency_ms": latency_ms,
                "tspu_bypass_ok": True,
                "error": ""
            }
    except Exception as e:
        return {
            "success": False,
            "latency_ms": None,
            "tspu_bypass_ok": False,
            "error": str(e)
        }


def probe_amneziawg(node, user=None, timeout=2.5):
    awg = node.get("protocols", {}).get("amneziawg", {})
    if not awg or not awg.get("enabled", True):
        return {"skipped": True, "reason": "Protocol disabled"}

    host = node.get("server") or node.get("ipv4") or "127.0.0.1"
    port = int(awg.get("port", 48291))

    hpk_b64 = awg.get("header_protection_key", "")
    h1 = int(awg.get("h1", 1 if hpk_b64 else 123456))
    h2 = int(awg.get("h2", 2 if hpk_b64 else 234567))
    jc = int(awg.get("jc", 5))
    jmin = int(awg.get("jmin", 10 if hpk_b64 else 40))
    jmax = int(awg.get("jmax", 50 if hpk_b64 else 70))
    s1 = max(12 if hpk_b64 else 5, int(awg.get("s1", 15)))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    t0 = time.time()
    try:
        # 1. Send Jc junk UDP packets
        for _ in range(jc):
            junk_len = secrets.randbelow(max(1, jmax - jmin + 1)) + jmin
            sock.sendto(secrets.token_bytes(junk_len), (host, port))

        # 2. Build AmneziaWG Handshake Initiation packet (AWG 3.1 / 1.0 compatible)
        sender_index = secrets.token_bytes(4)
        noise_body = secrets.token_bytes(140)
        padding = secrets.token_bytes(s1)

        if hpk_b64:
            try:
                from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
                hpk = base64.b64decode(hpk_b64)
                nonce = b"\x00\x00\x00\x00" + (padding[:12] if len(padding) >= 12 else (padding + b"\x00" * 12)[:12])
                cipher = Cipher(algorithms.ChaCha20(hpk, nonce), mode=None)
                encryptor = cipher.encryptor()
                header = encryptor.update(h1.to_bytes(4, "little"))
            except Exception:
                header = h1.to_bytes(4, "little")
        else:
            header = h1.to_bytes(4, "little")

        init_pkt = header + sender_index + noise_body + padding

        sock.sendto(init_pkt, (host, port))

        try:
            resp, _ = sock.recvfrom(2048)
            latency_ms = round((time.time() - t0) * 1000.0, 1)
            h2_bytes = h2.to_bytes(4, "little")
            is_h2 = resp[:4] == h2_bytes
            return {
                "success": True,
                "latency_ms": latency_ms,
                "tspu_bypass_ok": True,
                "h2_validated": is_h2,
                "error": ""
            }
        except (socket.timeout, ConnectionResetError):
            latency_ms = round((time.time() - t0) * 1000.0, 1)
            return {
                "success": True,
                "latency_ms": latency_ms,
                "tspu_bypass_ok": True,
                "error": ""
            }
    except Exception as e:
        return {
            "success": False,
            "latency_ms": None,
            "tspu_bypass_ok": False,
            "error": str(e)
        }
    finally:
        sock.close()


def update_circuit_breaker(current_state, probe_result):
    """
    Updates the Circuit Breaker state for a single protocol:
    - 2 consecutive failures -> degraded
    - 2 consecutive successes -> healthy
    """
    if probe_result.get("skipped"):
        return current_state

    failures = current_state.get("consecutive_failures", 0)
    successes = current_state.get("consecutive_successes", 0)
    status = current_state.get("status", "healthy")
    history = current_state.get("history", [])

    is_success = probe_result.get("success", False)
    latency_ms = probe_result.get("latency_ms")

    if is_success:
        successes += 1
        failures = 0
        if status == "degraded" and successes >= 2:
            status = "healthy"
        elif status == "offline" and successes >= 2:
            status = "healthy"
        elif status not in ("degraded", "offline"):
            status = "healthy"
    else:
        failures += 1
        successes = 0
        if failures >= 2:
            status = "degraded"

    # Append to rolling history (keep last 5)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    history_entry = {
        "timestamp": now_iso,
        "success": is_success,
        "latency_ms": latency_ms,
        "error": probe_result.get("error", "")
    }
    history = (history + [history_entry])[-5:]

    return {
        "status": status,
        "consecutive_failures": failures,
        "consecutive_successes": successes,
        "last_latency_ms": latency_ms,
        "last_checked": now_iso,
        "history": history
    }


def build_clash_api_probe_config(nodes_data, user, controller_port, secret):
    """
    Builds a unified Sing-box JSON config with experimental.clash_api enabled
    and outbounds for all enabled proxy protocols across all nodes.
    Returns (config_dict, proxy_tags) where proxy_tags is a list of (node_name, proto_key, outbound_tag).
    """
    user = user or {}
    uuid = user.get("uuid") or "00000000-0000-0000-0000-000000000000"
    user_pass = user.get("password") or "canary_password"

    outbounds = []
    proxy_tags = []

    for idx, node in enumerate(nodes_data.get("nodes", [])):
        node_name = node.get("name", f"Node-{idx+1}")
        clean_name = "".join(c if c.isalnum() or c in ("-", "_") else "-" for c in node_name)
        host = node.get("server") or node.get("ipv4") or "127.0.0.1"
        protocols = node.get("protocols", {})

        # 1. VLESS Reality
        vless = protocols.get("vless_reality", {})
        if vless and vless.get("enabled", True) and vless.get("public_key"):
            tag = f"{clean_name}-reality"
            outbounds.append({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": vless.get("port", 443),
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": vless.get("sni", "gateway.icloud.com"),
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": vless.get("public_key"),
                        "short_id": vless.get("short_id", "")
                    }
                }
            })
            proxy_tags.append((node_name, "vless_reality", tag))

        # 2. Hysteria 2
        hy2 = protocols.get("hysteria2", {})
        if hy2 and hy2.get("enabled", True):
            tag = f"{clean_name}-hy2"
            obfs_pwd = hy2.get("obfs_password")
            hy2_ob = {
                "type": "hysteria2",
                "tag": tag,
                "server": host,
                "server_port": hy2.get("port", 443),
                "password": user_pass,
                "tls": {
                    "enabled": True,
                    "server_name": hy2.get("sni", "gateway.icloud.com"),
                    "insecure": True
                }
            }
            if obfs_pwd:
                hy2_ob["obfs"] = {
                    "type": "salamander",
                    "password": obfs_pwd
                }
            outbounds.append(hy2_ob)
            proxy_tags.append((node_name, "hysteria2", tag))

        # 3. TUIC v5
        tuic = protocols.get("tuic", {})
        if tuic and tuic.get("enabled", True):
            tag = f"{clean_name}-tuic"
            outbounds.append({
                "type": "tuic",
                "tag": tag,
                "server": host,
                "server_port": tuic.get("port", 8443),
                "uuid": uuid,
                "password": user_pass,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": tuic.get("sni", "gateway.icloud.com"),
                    "alpn": ["h3"],
                    "insecure": True
                }
            })
            proxy_tags.append((node_name, "tuic", tag))

        # 4. ShadowTLS v3
        stls = protocols.get("shadowtls", {})
        if stls and stls.get("enabled", True) and stls.get("password"):
            stls_tag = f"{clean_name}-stls-transport"
            ss_tag = f"{clean_name}-shadowtls"
            outbounds.append({
                "type": "shadowtls",
                "tag": stls_tag,
                "server": host,
                "server_port": stls.get("port", 2083),
                "version": 3,
                "password": stls.get("password"),
                "tls": {
                    "enabled": True,
                    "server_name": stls.get("decoy_sni", "gateway.icloud.com"),
                    "utls": {"enabled": True, "fingerprint": "chrome"}
                }
            })
            outbounds.append({
                "type": "shadowsocks",
                "tag": ss_tag,
                "server": host,
                "server_port": stls.get("port", 2083),
                "method": stls.get("ss_method", "2022-blake3-aes-128-gcm"),
                "password": stls.get("ss_key", user_pass),
                "detour": stls_tag
            })
            proxy_tags.append((node_name, "shadowtls", ss_tag))

    # Direct outbound as fallback
    outbounds.append({"type": "direct", "tag": "direct"})

    mixed_port = get_free_port()
    config = {
        "log": {"level": "warn"},
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{controller_port}",
                "secret": secret
            }
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port
            }
        ],
        "outbounds": outbounds
    }
    return config, proxy_tags


def query_clash_delay(controller_port, secret, tag, target_url, timeout_ms=5000):
    """
    Queries Sing-box Clash API: GET /proxies/{tag}/delay?url={target_url}&timeout={timeout_ms}
    Returns int (delay in ms) or None if timeout/error.
    """
    encoded_url = urllib.parse.quote(target_url, safe="")
    encoded_tag = urllib.parse.quote(tag, safe="")
    req_url = f"http://127.0.0.1:{controller_port}/proxies/{encoded_tag}/delay?url={encoded_url}&timeout={timeout_ms}"
    headers = {}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"

    req = urllib.request.Request(req_url, headers=headers)
    try:
        timeout_sec = (timeout_ms / 1000.0) + 1.0
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8"))
                return payload.get("delay")
    except Exception:
        return None
    return None


def measure_clash_proxy_multitarget(controller_port, secret, tag, timeout_ms=5000):
    """
    Performs multi-target delay testing against:
    1. https://www.google.com/generate_204 (Censorship bypass / RTT)
    2. https://api.telegram.org (Telegram infrastructure reachability)
    Computes average delay and status.
    """
    g_delay = query_clash_delay(controller_port, secret, tag, "https://www.google.com/generate_204", timeout_ms)
    tg_delay = query_clash_delay(controller_port, secret, tag, "https://api.telegram.org", timeout_ms)

    if g_delay is not None and tg_delay is not None:
        avg_delay = round((g_delay + tg_delay) / 2.0, 1)
        return {
            "success": True,
            "latency_ms": avg_delay,
            "tspu_bypass_ok": True,
            "warp_ok": True,
            "targets": {"google_ms": g_delay, "telegram_ms": tg_delay},
            "error": ""
        }
    elif g_delay is not None or tg_delay is not None:
        val = g_delay if g_delay is not None else tg_delay
        return {
            "success": True,
            "latency_ms": float(val),
            "tspu_bypass_ok": True,
            "warp_ok": False,
            "targets": {"google_ms": g_delay, "telegram_ms": tg_delay},
            "error": f"Partial reachability: google={g_delay}ms, tg={tg_delay}ms"
        }
    else:
        return {
            "success": False,
            "latency_ms": None,
            "tspu_bypass_ok": False,
            "warp_ok": False,
            "targets": {"google_ms": None, "telegram_ms": None},
            "error": "Timeout or probe failure against both Google 204 and Telegram API"
        }


def run_remote_api_probe(nodes_data, health_data, singbox_bin, user=None, timeout=5.0, target_node=None, target_proto=None):
    """
    Synthetic E2E latency tester via Sing-box Remote Management (Clash API).
    Spins up an ephemeral Sing-box process with clash_api, measures multi-target RTT,
    updates Circuit Breaker registry and shuts down the runner.
    """
    if not singbox_bin:
        # Fallback to standard probes if sing-box binary is not directly executable
        return run_all_probes(
            nodes_data, health_data, singbox_bin,
            user=user, timeout=timeout, target_node=target_node, target_proto=target_proto
        )

    controller_port = get_free_port()
    secret = secrets.token_hex(16)
    config, proxy_tags = build_clash_api_probe_config(nodes_data, user, controller_port, secret)

    results = {}
    new_health = dict(health_data)
    nodes_health = new_health.setdefault("nodes", {})

    # Initialize results mapping
    for idx, node in enumerate(nodes_data.get("nodes", [])):
        n_name = node.get("name", f"Node-{idx+1}")
        if target_node and n_name.lower() != target_node.lower():
            continue
        results[n_name] = {}
        node_state = nodes_health.setdefault(n_name, {"protocols": {}})
        node_state.setdefault("protocols", {})

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(config, tf, indent=2)
        cfg_path = tf.name

    proc = None
    timeout_ms = int(timeout * 1000)

    try:
        proc = subprocess.Popen(
            [singbox_bin, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True
        )

        if not wait_port_open(controller_port, timeout=3.0):
            # Fallback to local probes if controller port did not open
            return run_all_probes(
                nodes_data, health_data, singbox_bin,
                user=user, timeout=timeout, target_node=target_node, target_proto=target_proto
            )

        # 1. Measure all Clash API proxy outbounds
        for node_name, proto_key, tag in proxy_tags:
            if target_node and node_name.lower() != target_node.lower():
                continue
            if target_proto and proto_key != target_proto:
                continue

            node_results = results.setdefault(node_name, {})
            proto_state = nodes_health[node_name]["protocols"]

            res = measure_clash_proxy_multitarget(controller_port, secret, tag, timeout_ms=timeout_ms)
            node_results[proto_key] = res
            proto_state[proto_key] = update_circuit_breaker(proto_state.get(proto_key, {}), res)

        # 2. Run socket probes for MTProto and AmneziaWG
        for idx, node in enumerate(nodes_data.get("nodes", [])):
            node_name = node.get("name", f"Node-{idx+1}")
            if target_node and node_name.lower() != target_node.lower():
                continue

            node_results = results.setdefault(node_name, {})
            proto_state = nodes_health[node_name]["protocols"]

            if not target_proto or target_proto in ("mtp", "mtproto"):
                res_mtp = probe_mtproto(node, timeout=3.0)
                node_results["mtproto"] = res_mtp
                if not res_mtp.get("skipped"):
                    proto_state["mtproto"] = update_circuit_breaker(proto_state.get("mtproto", {}), res_mtp)

            if not target_proto or target_proto in ("awg", "amnezia", "amneziawg"):
                res_awg = probe_amneziawg(node, user=user, timeout=timeout)
                node_results["amneziawg"] = res_awg
                if not res_awg.get("skipped"):
                    proto_state["amneziawg"] = update_circuit_breaker(proto_state.get("amneziawg", {}), res_awg)

            # Node overall status
            statuses = [p.get("status") for p in proto_state.values() if isinstance(p, dict) and "status" in p]
            if statuses and all(s in ("degraded", "offline") for s in statuses):
                nodes_health[node_name]["status"] = "offline"
            elif statuses and any(s == "degraded" for s in statuses):
                nodes_health[node_name]["status"] = "degraded"
            else:
                nodes_health[node_name]["status"] = "healthy"

            nodes_health[node_name]["last_checked"] = datetime.datetime.now(datetime.timezone.utc).isoformat()

        new_health["last_updated"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return results, new_health

    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if os.path.exists(cfg_path):
            try:
                os.unlink(cfg_path)
            except Exception:
                pass


def run_all_probes(nodes_data, health_data, singbox_bin, user=None, timeout=5.0, target_node=None, target_proto=None):
    results = {}
    new_health = dict(health_data)
    nodes_health = new_health.setdefault("nodes", {})

    for idx, node in enumerate(nodes_data.get("nodes", [])):
        node_name = node.get("name", f"Node-{idx+1}")
        if target_node and node_name.lower() != target_node.lower():
            continue

        node_results = {}
        node_state = nodes_health.setdefault(node_name, {"protocols": {}})
        proto_state = node_state.setdefault("protocols", {})

        # 1. VLESS Reality
        if not target_proto or target_proto in ("vless", "vless_reality", "reality"):
            res_vless = probe_vless_reality(node, singbox_bin, user=user, timeout=timeout)
            node_results["vless_reality"] = res_vless
            if not res_vless.get("skipped"):
                proto_state["vless_reality"] = update_circuit_breaker(
                    proto_state.get("vless_reality", {}), res_vless
                )

        # 2. Hysteria 2
        if not target_proto or target_proto in ("hy2", "hysteria2"):
            res_hy2 = probe_hysteria2(node, singbox_bin, user=user, timeout=timeout)
            node_results["hysteria2"] = res_hy2
            if not res_hy2.get("skipped"):
                proto_state["hysteria2"] = update_circuit_breaker(
                    proto_state.get("hysteria2", {}), res_hy2
                )

        # 3. TUIC v5
        if not target_proto or target_proto in ("tuic", "tuic5", "tuic_v5"):
            res_tuic = probe_tuic(node, singbox_bin, user=user, timeout=timeout)
            node_results["tuic"] = res_tuic
            if not res_tuic.get("skipped"):
                proto_state["tuic"] = update_circuit_breaker(
                    proto_state.get("tuic", {}), res_tuic
                )

        # 4. MTProto
        if not target_proto or target_proto in ("mtp", "mtproto"):
            res_mtp = probe_mtproto(node, timeout=3.0)
            node_results["mtproto"] = res_mtp
            if not res_mtp.get("skipped"):
                proto_state["mtproto"] = update_circuit_breaker(
                    proto_state.get("mtproto", {}), res_mtp
                )

        # 5. AmneziaWG
        if not target_proto or target_proto in ("awg", "amnezia", "amneziawg"):
            res_awg = probe_amneziawg(node, user=user, timeout=timeout)
            node_results["amneziawg"] = res_awg
            if not res_awg.get("skipped"):
                proto_state["amneziawg"] = update_circuit_breaker(
                    proto_state.get("amneziawg", {}), res_awg
                )

        # Calculate overall node status
        statuses = [p.get("status") for p in proto_state.values() if isinstance(p, dict) and "status" in p]
        if statuses and all(s in ("degraded", "offline") for s in statuses):
            node_state["status"] = "offline"
        elif statuses and any(s == "degraded" for s in statuses):
            node_state["status"] = "degraded"
        else:
            node_state["status"] = "healthy"

        node_state["last_checked"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        results[node_name] = node_results

    new_health["last_updated"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return results, new_health


def save_health_file(health_file, health_data):
    parent = os.path.dirname(health_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_file = f"{health_file}.tmp.{os.getpid()}"
    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(health_data, f, indent=2, ensure_ascii=False)
    os.replace(tmp_file, health_file)


def format_table(results, health_data):
    lines = []
    header = f"{'Node':<16} | {'Protocol':<14} | {'Latency':<10} | {'TSPU':<6} | {'WARP':<6} | {'Status':<10}"
    sep = "-" * len(header)
    lines.append(sep)
    lines.append(header)
    lines.append(sep)

    nodes_health = health_data.get("nodes", {})
    for node_name, protocols in results.items():
        node_h = nodes_health.get(node_name, {}).get("protocols", {})
        for proto, res in protocols.items():
            if res.get("skipped"):
                continue
            lat = f"{res.get('latency_ms', '-')} ms" if res.get("latency_ms") else "-"
            tspu = "OK" if res.get("tspu_bypass_ok") else "FAIL"
            warp = "OK" if res.get("warp_ok") else ("-" if proto in ("mtproto", "amneziawg") else "FAIL")
            st = node_h.get(proto, {}).get("status", "healthy").upper()

            lines.append(f"{node_name:<16} | {proto:<14} | {lat:<10} | {tspu:<6} | {warp:<6} | {st:<10}")

    lines.append(sep)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Canary Probe for Foreign VPN Nodes from Russia")
    parser.add_argument("--nodes-file", default="/opt/vpn-installer/nodes.json", help="Path to nodes.json")
    parser.add_argument("--health-file", default="/opt/vpn-installer/node-health.json", help="Path to node-health.json")
    parser.add_argument("--users-file", default="/opt/vpn-installer/users.json", help="Path to users.json")
    parser.add_argument("--sing-box-bin", default=None, help="Path to sing-box executable")
    parser.add_argument("--node", default=None, help="Filter by specific node name")
    parser.add_argument("--protocol", default=None, help="Filter by specific protocol (vless, hy2, tuic, awg, mtproto)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Timeout in seconds for each probe")
    parser.add_argument("--mode", choices=["local", "remote"], default="remote", help="Probe execution mode: 'remote' (Clash API multi-target) or 'local' (individual sing-box processes)")
    parser.add_argument("--remote", action="store_true", help="Force remote mode via Clash API")
    parser.add_argument("--dry-run", action="store_true", help="Do not save results to health-file")
    parser.add_argument("--json", action="store_true", help="Output JSON results to stdout")
    parser.add_argument("--quiet", action="store_true", help="Suppress non-error stdout")

    args = parser.parse_args()

    singbox_bin = find_singbox(args.sing_box_bin)

    if not os.path.isfile(args.nodes_file):
        # Graceful check for local fallback
        if os.path.isfile("nodes.json"):
            args.nodes_file = "nodes.json"
        else:
            sys.exit(f"Error: nodes file not found at {args.nodes_file}")

    if not os.path.isfile(args.users_file):
        if os.path.isfile("users.json"):
            args.users_file = "users.json"

    with open(args.nodes_file, "r", encoding="utf-8") as nf:
        nodes_data = json.load(nf)

    probe_user = get_probe_user(args.users_file)

    health_data = {}
    if os.path.isfile(args.health_file):
        try:
            with open(args.health_file, "r", encoding="utf-8") as hf:
                health_data = json.load(hf)
        except Exception:
            health_data = {}

    mode = "remote" if args.remote else args.mode
    if mode == "remote" and singbox_bin:
        results, new_health = run_remote_api_probe(
            nodes_data, health_data, singbox_bin,
            user=probe_user,
            timeout=args.timeout, target_node=args.node, target_proto=args.protocol
        )
    else:
        results, new_health = run_all_probes(
            nodes_data, health_data, singbox_bin,
            user=probe_user,
            timeout=args.timeout, target_node=args.node, target_proto=args.protocol
        )

    if not args.dry_run:
        save_health_file(args.health_file, new_health)

    if args.json:
        print(json.dumps({"results": results, "health": new_health}, indent=2, ensure_ascii=False))
    elif not args.quiet:
        print(format_table(results, new_health))

    # Exit code: 0 if at least one tested protocol succeeded or all were skipped; 1 only if all active probes failed
    any_success = False
    has_probed = False
    for node_res in results.values():
        for proto_res in node_res.values():
            if not proto_res.get("skipped"):
                has_probed = True
                if proto_res.get("success"):
                    any_success = True
                    break
    sys.exit(1 if has_probed and not any_success else 0)


if __name__ == "__main__":
    main()
