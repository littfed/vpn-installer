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
