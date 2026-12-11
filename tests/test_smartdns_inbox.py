import json
import os
import stat
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.smartdns_inbox import (
    collect_excluded_hosts,
    ensure_inbox_auth_token,
    parse_candidates_from_text,
    verify_inbox_token,
)


def test_parse_candidates_from_noisy_forum_text_and_exclusions(tmp_path):
    (tmp_path / "manifest.json").write_text(
        json.dumps({"server": {"domain": "zzz.littfed.ru", "ipv4": "82.146.63.67"}}),
        encoding="utf-8",
    )
    (tmp_path / "nodes.json").write_text(
        json.dumps({"nodes": [{"name": "Node-7", "server": "87.121.217.78"}]}),
        encoding="utf-8",
    )

    excl_ips, excl_hosts = collect_excluded_hosts(tmp_path)
    assert "82.146.63.67" in excl_ips
    assert "87.121.217.78" in excl_ips
    assert "zzz.littfed.ru" in excl_hosts

    sample_post = """
    Народ, обновил список DNS для Gemini:
    - DoH основной: https://dns.malw.link/dns-query, и еще (https://free.pereval.top/dns-query)
    - Еще DoH resolve: <a href="https://alt.example.net/resolve">link</a>
    - Наш локальный (пропускать): https://zzz.littfed.ru/dns-query/secret123 и 82.146.63.67 и нода 87.121.217.78
    - DoT адрес: tls://dot.example.org и повтор dot.example.org:853, а также tls://dot2.example.org:8853
    - Обычные DNS: 153.80.200.170, [143.20.64.55:53], udp://31.58.216.201:53
    - Мусор и паблики: 127.0.0.1, 192.168.1.1, 10.0.0.5, 1.1.1.1, 8.8.8.8, 77.88.8.8
    - Страницы со списками: https://4pda.to/forum/index.php?showtopic=1117490&st=2600
      и raw лист: https://raw.githubusercontent.com/org/repo/main/dns.txt.
    """

    parsed = parse_candidates_from_text(
        sample_post, excluded_ips=excl_ips, excluded_hosts=excl_hosts
    )
    cands = [(c["type"], c["endpoint"]) for c in parsed["candidates"]]

    assert ("doh", "https://dns.malw.link/dns-query") in cands
    assert ("doh", "https://free.pereval.top/dns-query") in cands
    assert ("doh", "https://alt.example.net/resolve") in cands
    assert ("dot", "dot.example.org:853") in cands
    assert cands.count(("dot", "dot.example.org:853")) == 1
    assert ("dot", "dot2.example.org:8853") in cands
    assert ("udp", "153.80.200.170:53") in cands
    assert ("udp", "143.20.64.55:53") in cands
    assert ("udp", "31.58.216.201:53") in cands

    # Excluded self / private / standard public IPs must never appear
    endpoints_str = " ".join(ep for _, ep in cands)
    for forbidden in ("zzz.littfed.ru", "82.146.63.67", "87.121.217.78", "127.0.0.1", "192.168.1.1", "10.0.0.5", "1.1.1.1", "8.8.8.8", "77.88.8.8"):
        assert forbidden not in endpoints_str

    assert parsed["crawl_urls"] == [
        "https://4pda.to/forum/index.php?showtopic=1117490&st=2600",
        "https://raw.githubusercontent.com/org/repo/main/dns.txt",
    ]


def test_inbox_auth_token_generation_mode_and_verification(tmp_path):
    assert verify_inbox_token(tmp_path, "anything") is False

    tok1 = ensure_inbox_auth_token(tmp_path)
    assert len(tok1) == 64
    auth_file = tmp_path / "smartdns-inbox-auth.json"
    assert auth_file.is_file()
    mode = stat.S_IMODE(os.stat(auth_file).st_mode)
    assert mode == 0o600

    tok2 = ensure_inbox_auth_token(tmp_path)
    assert tok1 == tok2
    assert verify_inbox_token(tmp_path, tok1) is True
    assert verify_inbox_token(tmp_path, "wrong-token") is False
    assert verify_inbox_token(tmp_path, "") is False


def test_ssrf_guard_blocks_private_and_redirect_targets(tmp_path):
    from vpn_core.smartdns_inbox import crawl_open_url, is_public_crawl_host

    assert is_public_crawl_host("127.0.0.1") is False
    assert is_public_crawl_host("169.254.169.254") is False
    assert is_public_crawl_host("10.0.0.5") is False
    assert is_public_crawl_host("internal.local", resolver=lambda h, p, **kw: [(2, 1, 6, "", ("192.168.1.10", 80))]) is False
    assert is_public_crawl_host("public.example", resolver=lambda h, p, **kw: [(2, 1, 6, "", ("93.184.216.34", 80))]) is True

    res_priv = crawl_open_url("http://127.0.0.1:8080/list")
    assert res_priv["status"] == "unparsed"
    assert res_priv["reason"] == "ssrf_blocked"

    res_scheme = crawl_open_url("ftp://example.com/dns.txt")
    assert res_scheme["status"] == "unparsed"
    assert res_scheme["reason"] == "ssrf_blocked"

    # Simulated HTTP redirect to private IP
    import urllib.error

    class _MockRedirectOpener:
        def open(self, req, timeout=8.0):
            raise ValueError("ssrf_blocked:10.0.0.1")

    res_redir = crawl_open_url(
        "https://public.example/list",
        host_validator=lambda h: h == "public.example",
        opener=_MockRedirectOpener(),
    )
    assert res_redir["status"] == "unparsed"
    assert res_redir["reason"] == "ssrf_blocked"


def test_crawler_tracks_challenge_empty_and_depth1_extraction(tmp_path):
    import io
    import urllib.error
    from email.message import Message
    from vpn_core.smartdns_inbox import (
        crawl_open_url,
        dismiss_unparsed_url,
        import_inbox_text,
        load_candidates_state,
    )

    # 1. Mock 403 Cloudflare challenge
    hdrs_403 = Message()
    hdrs_403["Cf-Mitigated"] = "challenge"

    class _ChallengeOpener:
        def open(self, req, timeout=8.0):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs_403, io.BytesIO(b"cf challenge"))

    res_cf = crawl_open_url(
        "https://4pda.to/forum/index.php?showtopic=1117490&st=2600",
        host_validator=lambda h: True,
        opener=_ChallengeOpener(),
    )
    assert res_cf["status"] == "unparsed"
    assert res_cf["reason"] == "challenge_skipped"
    assert res_cf["http_status"] == 403

    # 2. Mock 200 OK zero-candidate JS page
    class _Resp:
        def __init__(self, body: bytes, ctype: str = "text/html; charset=utf-8", status: int = 200):
            self.status = status
            self.headers = Message()
            self.headers["Content-Type"] = ctype
            self._bio = io.BytesIO(body)

        def read(self, n: int = -1):
            return self._bio.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _EmptyOpener:
        def open(self, req, timeout=8.0):
            return _Resp(b"<html><body>Please enable JS</body></html>")

    res_empty = crawl_open_url(
        "https://spa.example.org/dns",
        host_validator=lambda h: True,
        opener=_EmptyOpener(),
    )
    assert res_empty["status"] == "unparsed"
    assert res_empty["reason"] == "no_candidates_found"

    # 3. Mock 200 OK open list with candidate + nested link (depth 1 -> nested not crawled)
    def fake_crawler(url: str):
        if "4pda.to" in url:
            return {"status": "unparsed", "reason": "challenge_skipped", "http_status": 403, "detail": "CF", "candidates": []}
        return {
            "status": "ok",
            "candidates": [{"type": "doh", "endpoint": "https://good.smartdns.net/dns-query"}],
        }

    def fake_query(provider, domain):
        if domain == "example.com":
            return (["93.184.216.34"], None, 20.0)
        return (["162.35.51.215"], None, 25.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 80.0, "error": None}

    summary = import_inbox_text(
        tmp_path,
        raw_text="https://4pda.to/forum/index.php?showtopic=1117490\nhttps://openlist.example/dns.txt",
        watch=True,
        crawl=True,
        query_fn=fake_query,
        probe_fn=fake_probe,
        crawler_fn=fake_crawler,
    )
    assert summary["promoted_count"] == 1
    assert len(summary["unparsed_urls"]) == 1
    assert summary["unparsed_urls"][0]["url"] == "https://4pda.to/forum/index.php?showtopic=1117490"

    st = load_candidates_state(tmp_path)
    assert "https://openlist.example/dns.txt" in [w["url"] for w in st["watch_urls"]]
    assert dismiss_unparsed_url(st, "https://4pda.to/forum/index.php?showtopic=1117490") is True
    assert st["unparsed_urls"] == []


def test_anti_poisoning_wildcard_hijack_and_lifecycle_transitions(tmp_path):
    from vpn_core.smartdns_inbox import (
        import_inbox_text,
        load_candidates_state,
        refresh_watch_urls,
        update_inbox_lifecycle_from_health,
    )
    from vpn_core.smartdns_store import build_default_providers_config, load_json_safe, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())

    def fake_query(provider, domain):
        ep = provider["endpoint"]
        if "hijack" in ep:
            return (["143.20.64.55"], None, 15.0)  # identical for example.com AND gemini!
        if "dead" in ep:
            return ([], "timed out", 4000.0)
        if domain == "example.com":
            return (["93.184.216.34"], None, 20.0)
        return (["162.35.51.215"], None, 30.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 90.0, "error": None}

    text = "\n".join(
        [
            "https://hijack.example/dns-query",
            "https://dead.example/dns-query",
            "https://winner.example/dns-query",
        ]
    )
    res = import_inbox_text(
        tmp_path,
        raw_text=text,
        crawl=False,
        query_fn=fake_query,
        probe_fn=fake_probe,
    )
    assert res["rejected_count"] == 1
    assert res["quarantine_count"] == 1
    assert res["promoted_count"] == 1

    st = load_candidates_state(tmp_path)
    assert st["candidates"]["doh:https://hijack.example/dns-query"]["stage"] == "rejected"
    assert st["candidates"]["doh:https://hijack.example/dns-query"]["last_error"] == "wildcard_hijack"
    assert st["candidates"]["doh:https://dead.example/dns-query"]["stage"] == "quarantine"
    assert st["candidates"]["doh:https://winner.example/dns-query"]["stage"] == "promoted"

    cfg = load_json_safe(tmp_path / "smartdns-providers.json")
    inbox_provs = [p for p in cfg["providers"] if p.get("source") == "inbox"]
    assert len(inbox_provs) == 1
    winner_prov = inbox_provs[0]
    assert winner_prov["endpoint"] == "https://winner.example/dns-query"
    assert winner_prov["priority"] == 50
    assert winner_prov["enabled"] is True
    pid = winner_prov["id"]

    # Simulate 3 consecutive failures -> quarantined & disabled
    for _ in range(3):
        update_inbox_lifecycle_from_health(
            tmp_path, {pid: {"healthy": False, "last_error": "timed out"}}
        )
    st_3 = load_candidates_state(tmp_path)
    cfg_3 = load_json_safe(tmp_path / "smartdns-providers.json")
    assert st_3["candidates"]["doh:https://winner.example/dns-query"]["stage"] == "quarantine"
    assert next(p for p in cfg_3["providers"] if p["id"] == pid)["enabled"] is False

    # 9 more failures (total 12) -> pruned and removed from smartdns-providers.json
    for _ in range(9):
        update_inbox_lifecycle_from_health(
            tmp_path, {pid: {"healthy": False, "last_error": "timed out"}}
        )
    st_12 = load_candidates_state(tmp_path)
    cfg_12 = load_json_safe(tmp_path / "smartdns-providers.json")
    assert st_12["candidates"]["doh:https://winner.example/dns-query"]["stage"] == "pruned"
    assert not any(p["id"] == pid for p in cfg_12["providers"])

    # Watch URL cooldown + repeated challenge demotion to unparsed_urls
    st_watch = load_candidates_state(tmp_path)
    st_watch["watch_urls"] = [
        {"url": "https://watch-fresh.example/dns", "last_crawled_at": 1000.0, "fail_streak": 0},
        {"url": "https://watch-blocked.example/dns", "last_crawled_at": 0.0, "fail_streak": 2},
    ]
    from vpn_core.smartdns_inbox import save_candidates_state

    save_candidates_state(tmp_path, st_watch)
    crawled = []

    def watch_crawl(url: str):
        crawled.append(url)
        return {"status": "unparsed", "reason": "challenge_skipped", "http_status": 403, "detail": "CF", "candidates": []}

    refresh_watch_urls(tmp_path, now_ts=4000.0, min_interval_sec=3600.0, query_fn=fake_query, probe_fn=fake_probe, crawler_fn=watch_crawl)
    assert crawled == ["https://watch-blocked.example/dns"]
    st_after = load_candidates_state(tmp_path)
    assert any(u["url"] == "https://watch-blocked.example/dns" for u in st_after["unparsed_urls"])
    assert not any(w["url"] == "https://watch-blocked.example/dns" for w in st_after["watch_urls"])


def test_validator_cli_import_clear_unparsed_and_run_check_lifecycle(tmp_path, capsys):
    import importlib.util
    from unittest.mock import patch
    from vpn_core.smartdns_inbox import load_candidates_state
    from vpn_core.smartdns_store import build_default_providers_config, load_json_safe, save_json_atomic

    spec = importlib.util.spec_from_file_location("smartdns_validator", REPO_ROOT / "scripts" / "smartdns-validator.py")
    val = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(val)

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())
    inp_file = tmp_path / "forum_paste.txt"
    inp_file.write_text(
        "Check https://community-dns.example/dns-query and https://4pda.to/forum/index.php?showtopic=1117490",
        encoding="utf-8",
    )

    def fake_query(prov, dom):
        if dom == "example.com":
            return (["93.184.216.34"], None, 15.0)
        return (["162.35.51.215"], None, 25.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 60.0, "error": None}

    def fake_crawl(url, **kwargs):
        return {"status": "unparsed", "reason": "challenge_skipped", "http_status": 403, "detail": "CF", "candidates": []}

    with patch.object(val, "query_provider", side_effect=fake_query), patch.object(
        val, "probe_category", side_effect=fake_probe
    ), patch("vpn_core.smartdns_inbox.crawl_open_url", side_effect=fake_crawl):
        rc = val.main(["--vpn-dir", str(tmp_path), "--import", "--file", str(inp_file), "--json"])
        assert rc == 0

    out = json.loads(capsys.readouterr().out)
    assert out["import"]["promoted_count"] == 1
    assert out["import"]["unparsed_urls"][0]["url"] == "https://4pda.to/forum/index.php?showtopic=1117490"

    # Verify --clear-unparsed
    rc_clr = val.main(["--vpn-dir", str(tmp_path), "--clear-unparsed", "https://4pda.to/forum/index.php?showtopic=1117490", "--json"])
    assert rc_clr == 0
    clr_out = json.loads(capsys.readouterr().out)
    assert clr_out["cleared"] is True
    assert load_candidates_state(tmp_path)["unparsed_urls"] == []

    # Verify run_check updates inbox provider fail_streak and disables after 3 failures
    cfg = load_json_safe(tmp_path / "smartdns-providers.json")
    inbox_prov = next(p for p in cfg["providers"] if p.get("source") == "inbox")
    with patch.object(val, "query_provider", return_value=([], "timed out", 5000.0)), patch.object(
        val, "probe_tls_port", return_value=(False, 5000.0)
    ):
        for _ in range(3):
            val.run_check(tmp_path)

    cfg_after = load_json_safe(tmp_path / "smartdns-providers.json")
    inbox_after = next(p for p in cfg_after["providers"] if p["id"] == inbox_prov["id"])
    assert inbox_after["enabled"] is False


def test_sub_server_smartdns_inbox_admin_get_post_and_dismiss(tmp_path):
    import importlib.util
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request
    from http.server import ThreadingHTTPServer
    from unittest.mock import patch
    from vpn_core.smartdns_inbox import ensure_inbox_auth_token, load_candidates_state
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())
    (tmp_path / "manifest.json").write_text(
        json.dumps({"server": {"domain": "zzz.littfed.ru", "ipv4": "82.146.63.67"}}),
        encoding="utf-8",
    )
    admin_tok = ensure_inbox_auth_token(tmp_path)

    sub_path = REPO_ROOT / "scripts" / "sub-server.py"
    spec = importlib.util.spec_from_file_location("sub_server", sub_path)
    sub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sub)

    server = ThreadingHTTPServer(("127.0.0.1", 0), sub.SubscriptionHandler)
    server.vpn_dir = str(tmp_path)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect())

    def _req(path: str, method: str = "GET", data: bytes = None, extra_headers=None):
        hdrs = {"Host": "zzz.littfed.ru"}
        if extra_headers:
            hdrs.update(extra_headers)
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
        try:
            with opener.open(r, timeout=5.0) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")

    try:
        st_bad, _, _ = _req("/sub/smartdns-inbox/wrong_token")
        assert st_bad == 404

        st_get, _, html_get = _req(f"/sub/smartdns-inbox/{admin_tok}")
        assert st_get == 200
        assert '<form method="POST"' in html_get
        assert 'enctype="multipart/form-data"' in html_get
        assert "SmartDNS Inbox" in html_get

        # Oversized POST (>10MB) -> 413
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", f"/sub/smartdns-inbox/{admin_tok}")
        conn.putheader("Host", "zzz.littfed.ru")
        conn.putheader("Content-Type", "application/x-www-form-urlencoded")
        conn.putheader("Content-Length", str(10 * 1024 * 1024 + 64))
        conn.endheaders()
        resp_big = conn.getresponse()
        assert resp_big.status == 413
        conn.close()

        def fake_query(prov, dom):
            if dom == "example.com":
                return (["93.184.216.34"], None, 15.0)
            return (["162.35.51.215"], None, 25.0)

        def fake_probe(slug, ip, probe_domain=""):
            return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 55.0, "error": None}

        def fake_crawl(url, **kwargs):
            return {"status": "unparsed", "reason": "challenge_skipped", "http_status": 403, "detail": "CF", "candidates": []}

        form_body = urllib.parse.urlencode(
            {
                "action": "import",
                "raw_text": "https://web-good.example/dns-query\nhttps://4pda.to/forum/index.php?showtopic=1117490&st=2600",
                "source_url": "",
            }
        ).encode("utf-8")

        import time as _time

        def _wait_bg_job():
            for _ in range(100):
                job = getattr(server, "_inbox_job", None)
                if job and not job.get("running"):
                    return
                _time.sleep(0.05)
            raise AssertionError("Background inbox job did not finish in time")

        with patch.object(sub, "_smartdns_query_fn", side_effect=fake_query), patch.object(
            sub, "_smartdns_probe_fn", side_effect=fake_probe
        ), patch("vpn_core.smartdns_inbox.crawl_open_url", side_effect=fake_crawl):
            st_post, hdr_post, _ = _req(
                f"/sub/smartdns-inbox/{admin_tok}",
                method="POST",
                data=form_body,
                extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_post == 303
            assert hdr_post.get("Location") == f"/sub/smartdns-inbox/{admin_tok}"
            _wait_bg_job()

        st_after_post, _, html_post = _req(f"/sub/smartdns-inbox/{admin_tok}")
        assert st_after_post == 200
        assert "https://web-good.example/dns-query" in html_post
        assert "https://4pda.to/forum/index.php?showtopic=1117490&amp;st=2600" in html_post
        assert "Ссылки для ручной проверки" in html_post

        # Dismiss unparsed URL -> 303 redirect and URL removed
        dismiss_body = urllib.parse.urlencode(
            {
                "action": "dismiss_url",
                "url": "https://4pda.to/forum/index.php?showtopic=1117490&st=2600",
            }
        ).encode("utf-8")
        st_dis, hdr_dis, _ = _req(
            f"/sub/smartdns-inbox/{admin_tok}",
            method="POST",
            data=dismiss_body,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_dis == 303
        assert hdr_dis.get("Location") == f"/sub/smartdns-inbox/{admin_tok}"
        assert load_candidates_state(tmp_path)["unparsed_urls"] == []

        # Multipart upload (large HTML file > 256 KB + w3.org/js/4pda noise filtered out)
        boundary = "----TestBoundary777"
        large_html = (
            '<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml">'
            '<script src="https://cdn.example/app.js">198.51.100.77</script>'
            '<a href="https://4pda.to/forum/index.php?showuser=12345">prof</a>'
            '<svg xmlns="http://www.w3.org/2000/svg"></svg>'
            + ("<div>noise</div>" * 25000)
            + '<a href="https://html-upload.example/dns-query">doh</a></html>'
        )
        mp_body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="action"\r\n\r\nimport\r\n'
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="html_file"; filename="page.html"\r\n'
            "Content-Type: text/html\r\n\r\n"
            f"{large_html}\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        with patch.object(sub, "_smartdns_query_fn", side_effect=fake_query), patch.object(
            sub, "_smartdns_probe_fn", side_effect=fake_probe
        ), patch("vpn_core.smartdns_inbox.crawl_open_url", side_effect=fake_crawl):
            st_mp, _, _ = _req(
                f"/sub/smartdns-inbox/{admin_tok}",
                method="POST",
                data=mp_body,
                extra_headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            )
            assert st_mp == 303
            _wait_bg_job()

        st_mp_get, _, html_mp = _req(f"/sub/smartdns-inbox/{admin_tok}")
        assert st_mp_get == 200
        assert "https://html-upload.example/dns-query" in html_mp
        assert "w3.org" not in html_mp
        assert "app.js" not in html_mp
        assert "showuser=12345" not in html_mp
        assert "198.51.100.77" not in html_mp
    finally:
        server.shutdown()
        server.server_close()


def test_vpn_cli_smartdns_inbox_commands(tmp_path):
    import subprocess
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())
    (tmp_path / "manifest.json").write_text(
        json.dumps({"server": {"domain": "zzz.littfed.ru", "ipv4": "82.146.63.67"}}),
        encoding="utf-8",
    )
    (tmp_path / "smartdns-state.json").write_text(
        json.dumps({"updated_at": "2026-12-11T14:00:00+00:00", "providers": {}, "categories": {}}),
        encoding="utf-8",
    )
    env = {"VPN_DIR": str(tmp_path), "PATH": "/usr/local/bin:/usr/bin:/bin"}

    res_url = subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "vpn"), "smartdns", "inbox-url"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "https://zzz.littfed.ru/sub/smartdns-inbox/" in res_url.stdout
    assert (tmp_path / "smartdns-inbox-auth.json").is_file()

    res_imp = subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "vpn"), "smartdns", "import", "--no-crawl"],
        input="Check https://4pda.to/forum/index.php?showtopic=1117490&st=2600\n",
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Unparsed / Blocked URLs" in res_imp.stdout
    assert "https://4pda.to/forum/index.php?showtopic=1117490&st=2600" in res_imp.stdout

    res_st = subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "vpn"), "smartdns", "status"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Inbox Candidates:" in res_st.stdout
    assert "Unparsed URLs (1):" in res_st.stdout

    res_clr = subprocess.run(
        [
            "bash",
            str(REPO_ROOT / "bin" / "vpn"),
            "smartdns",
            "inbox-clear-url",
            "https://4pda.to/forum/index.php?showtopic=1117490&st=2600",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Cleared:" in res_clr.stdout


def test_two_stage_pending_queue_dedup_and_batched_processing(tmp_path):
    from vpn_core.smartdns_inbox import (
        enqueue_inbox_text,
        load_candidates_state,
        process_inbox_batch,
    )
    from vpn_core.smartdns_store import build_default_providers_config, load_json_safe, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())

    # Paste 15 unique DoH endpoints + 2 crawl URLs + duplicates (zero network calls!)
    lines = [f"https://dns{i}.example/dns-query" for i in range(15)]
    lines.append("https://dns0.example/dns-query")  # duplicate in same input
    lines.append("https://openlist.example/list.txt")
    lines.append("https://blocked.example/4pda")
    enq1 = enqueue_inbox_text(tmp_path, raw_text="\n".join(lines), crawl=True)
    assert enq1["added_candidates"] == 15
    assert enq1["added_crawl_urls"] == 2
    assert enq1["pending_total"] == 15
    assert enq1["crawl_pending_total"] == 2

    # Second paste with overlap -> existing ones skipped cleanly as duplicates
    enq2 = enqueue_inbox_text(
        tmp_path,
        raw_text="https://dns0.example/dns-query\nhttps://dns15.example/dns-query\nhttps://openlist.example/list.txt",
        crawl=True,
    )
    assert enq2["added_candidates"] == 1
    assert enq2["duplicate_candidates"] == 1
    assert enq2["added_crawl_urls"] == 0
    assert enq2["duplicate_crawl_urls"] == 1
    assert enq2["pending_total"] == 16

    # Process batch 1: max 10 candidates, max 1 crawl URL
    def fake_crawl(url: str):
        if "openlist" in url:
            return {"status": "ok", "candidates": [{"type": "udp", "endpoint": "153.80.200.171:53"}]}
        return {"status": "unparsed", "reason": "challenge_skipped", "http_status": 403, "detail": "CF", "candidates": []}

    def fake_query(prov, dom):
        if dom == "example.com":
            return (["93.184.216.34"], None, 15.0)
        return (["162.35.51.215"], None, 25.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 50.0, "error": None}

    b1 = process_inbox_batch(
        tmp_path,
        max_candidates=10,
        max_crawl_urls=1,
        query_fn=fake_query,
        probe_fn=fake_probe,
        crawler_fn=fake_crawl,
    )
    assert b1["crawled_done"] == 1
    assert b1["candidates_checked"] == 10
    assert b1["promoted_count"] == 10
    # 16 initial + 1 extracted from openlist - 10 checked = 7 remaining pending!
    assert b1["remaining_pending"] == 7
    assert b1["remaining_crawl"] == 1

    # Process batch 2: remaining 7 candidates + remaining 1 crawl URL
    b2 = process_inbox_batch(
        tmp_path,
        max_candidates=10,
        max_crawl_urls=3,
        query_fn=fake_query,
        probe_fn=fake_probe,
        crawler_fn=fake_crawl,
    )
    assert b2["crawled_done"] == 1
    assert b2["candidates_checked"] == 7
    assert b2["remaining_pending"] == 0
    assert b2["remaining_crawl"] == 0
    st = load_candidates_state(tmp_path)
    assert len(st["unparsed_urls"]) == 1
    assert st["unparsed_urls"][0]["url"] == "https://blocked.example/4pda"

    cfg = load_json_safe(tmp_path / "smartdns-providers.json")
    assert len([p for p in cfg["providers"] if p.get("source") == "inbox"]) == 17


def test_validator_queue_only_process_batch_and_run_check_draining(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("smartdns_validator", REPO_ROOT / "scripts" / "smartdns-validator.py")
    val = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(val)
    from vpn_core.smartdns_inbox import load_candidates_state
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())

    def fake_query(prov, dom):
        if dom == "example.com":
            return (["93.184.216.34"], None, 10.0)
        return (["162.35.51.215"], None, 20.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "NL", "arr9x": True, "assets_ok": True, "latency_ms": 40.0, "error": None}

    monkeypatch.setattr(val, "query_provider", fake_query)
    monkeypatch.setattr(val, "probe_category", fake_probe)

    inp_file = tmp_path / "bulk.txt"
    inp_file.write_text(
        "\n".join(f"https://q{i}.example/dns-query" for i in range(14)),
        encoding="utf-8",
    )

    rc_q = val.main(["--vpn-dir", str(tmp_path), "--import", "--queue-only", "--file", str(inp_file), "--json"])
    assert rc_q == 0
    st1 = load_candidates_state(tmp_path)
    assert sum(1 for c in st1["candidates"].values() if c.get("stage") == "pending") == 14

    rc_b = val.main(["--vpn-dir", str(tmp_path), "--process-batch", "--batch-size", "10", "--json"])
    assert rc_b == 0
    st2 = load_candidates_state(tmp_path)
    assert sum(1 for c in st2["candidates"].values() if c.get("stage") == "pending") == 4

    # Periodic run_check should drain remaining 4 pending candidates
    val.run_check(tmp_path)
    st3 = load_candidates_state(tmp_path)
    assert sum(1 for c in st3["candidates"].values() if c.get("stage") == "pending") == 0


def test_sub_server_two_stage_enqueue_and_process_batch_button(tmp_path, monkeypatch):
    import http.client
    import threading
    import time
    import urllib.parse

    import importlib.util

    spec = importlib.util.spec_from_file_location("sub_server_twostage", REPO_ROOT / "scripts" / "sub-server.py")
    sub_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sub_mod)
    from vpn_core.smartdns_inbox import ensure_inbox_auth_token, load_candidates_state
    from vpn_core.smartdns_store import build_default_providers_config, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())
    admin_tok = ensure_inbox_auth_token(tmp_path)

    def fake_query(prov, dom):
        if dom == "example.com":
            return (["93.184.216.34"], None, 10.0)
        return (["162.35.51.215"], None, 20.0)

    def fake_probe(slug, ip, probe_domain=""):
        return {"ok": True, "country": "NL", "arr9x": True, "latency_ms": 40.0, "error": None}

    monkeypatch.setattr(sub_mod, "_smartdns_query_fn", fake_query)
    monkeypatch.setattr(sub_mod, "_smartdns_probe_fn", fake_probe)

    srv = sub_mod.SubServer(("127.0.0.1", 0), sub_mod.SubscriptionHandler, str(tmp_path))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        def _req(path, method="GET", body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", errors="replace")
            hdrs = dict(resp.getheaders())
            conn.close()
            return resp.status, hdrs, data

        bulk = "\n".join(f"https://web{i}.example/dns-query" for i in range(13))
        post_body = urllib.parse.urlencode({"action": "import", "raw_text": bulk}).encode("utf-8")
        st_post, _, _ = _req(
            f"/sub/smartdns-inbox/{admin_tok}",
            method="POST",
            body=post_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_post == 303

        # Immediately enqueued without waiting for all 13 to finish
        cstate_immed = load_candidates_state(tmp_path)
        assert len(cstate_immed["candidates"]) == 13

        deadline = time.time() + 5.0
        while srv._inbox_job.get("running") and time.time() < deadline:
            time.sleep(0.05)

        _, _, html_mid = _req(f"/sub/smartdns-inbox/{admin_tok}")
        assert 'name="action" value="process_batch"' in html_mid

        cstate_mid = load_candidates_state(tmp_path)
        assert sum(1 for c in cstate_mid["candidates"].values() if c.get("stage") == "pending") == 3

        # Trigger next batch via UI button
        batch_body = urllib.parse.urlencode({"action": "process_batch"}).encode("utf-8")
        st_b, _, _ = _req(
            f"/sub/smartdns-inbox/{admin_tok}",
            method="POST",
            body=batch_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_b == 303
        deadline = time.time() + 5.0
        while srv._inbox_job.get("running") and time.time() < deadline:
            time.sleep(0.05)

        cstate_done = load_candidates_state(tmp_path)
        assert sum(1 for c in cstate_done["candidates"].values() if c.get("stage") == "pending") == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_qualify_requires_gemini_and_demotes_antigravity_only_promoted(tmp_path):
    from vpn_core.smartdns_inbox import (
        import_inbox_text,
        load_candidates_state,
        save_candidates_state,
        sync_promoted_to_providers,
        update_inbox_lifecycle_from_health,
    )
    from vpn_core.smartdns_store import build_default_providers_config, load_json_safe, save_json_atomic

    save_json_atomic(tmp_path / "smartdns-providers.json", build_default_providers_config())

    def fake_query(provider, domain):
        if domain == "example.com":
            return (["93.184.216.34"], None, 10.0)
        if "adguard" in provider["endpoint"]:
            return (["142.250.74.42"], None, 10.0)
        return (["162.35.51.215"], None, 25.0)

    def fake_probe(slug, ip, probe_domain=""):
        if ip == "142.250.74.42":
            if slug == "gemini":
                return {"ok": False, "country": "", "arr9x": False, "latency_ms": 20.0, "error": "unsupported_country"}
            return {"ok": True, "country": "", "arr9x": False, "latency_ms": 15.0, "error": None}
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 90.0, "error": None}

    res = import_inbox_text(
        tmp_path,
        raw_text="https://dns.adguard-dns.com/dns-query\nhttps://smart.example/dns-query",
        crawl=False,
        query_fn=fake_query,
        probe_fn=fake_probe,
    )
    assert res["promoted_count"] == 1
    assert res["quarantine_count"] == 1

    st = load_candidates_state(tmp_path)
    assert st["candidates"]["doh:https://dns.adguard-dns.com/dns-query"]["stage"] == "quarantine"
    assert st["candidates"]["doh:https://smart.example/dns-query"]["stage"] == "promoted"

    # Legacy promoted entry lacking 'gemini' in categories_ok is excluded by sync and demoted on health update
    st["candidates"]["doh:https://legacy-antigravity.example/dns-query"] = {
        "key": "doh:https://legacy-antigravity.example/dns-query",
        "provider_id": "inbox-doh-legacy",
        "type": "doh",
        "endpoint": "https://legacy-antigravity.example/dns-query",
        "stage": "promoted",
        "fail_streak": 0,
        "success_count": 1,
        "categories_ok": ["antigravity"],
    }
    save_candidates_state(tmp_path, st)

    cfg_synced = sync_promoted_to_providers(build_default_providers_config(), st)
    assert not any(p["endpoint"] == "https://legacy-antigravity.example/dns-query" for p in cfg_synced["providers"])

    update_inbox_lifecycle_from_health(
        tmp_path,
        {"inbox-doh-legacy": {"healthy": True, "latency_ms": 12.0}},
    )
    st_after = load_candidates_state(tmp_path)
    assert st_after["candidates"]["doh:https://legacy-antigravity.example/dns-query"]["stage"] == "quarantine"
    cfg_after = load_json_safe(tmp_path / "smartdns-providers.json")
    assert not any(p["endpoint"] == "https://legacy-antigravity.example/dns-query" and p.get("enabled") for p in cfg_after["providers"])





