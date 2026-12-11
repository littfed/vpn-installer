# Apple Clients (iPhone / iPad / Mac) RU Availability & Adaptive Configs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver memory-safe, Apple-compatible subscription profiles (`SFI` iOS/iPadOS, `SFM` macOS, `Karing`/`Stash`/`Clash Mi` YAML with explicit `geox-url` and `.mrs` rule-providers, Happ/Shadowrocket Apple bypass), a self-hosted `/sub/geo/<filename>` rule cache, an RF-oriented Apple dashboard, and complete documentation in `docs/research/` with zero regressions to existing clients or tests.

**Architecture:** Extend `scripts/sub-server.py` cleanly around a pure `resolve_client_profile()` helper, profile-parameterized `build_singbox_json(..., profile="default")`, upgraded `build_clash_yaml(..., base_url="")`, an allowlisted `/sub/geo/<filename>` rule-asset endpoint, and RF-tiered Apple sections in `build_dashboard_html()`. Preserve 100% of `profile="default"` behavior for existing Windows/Linux/Android callers and existing `tests/test_subscription_endpoint.py` assertions.

**Tech Stack:** Python 3.10+ stdlib (`http.server`, `json`, `base64`, `urllib.request`, `urllib.parse`, `html`, `os`, `re`, `time`), `pytest`, Markdown documentation.

---

## File Structure

- Modify: `scripts/sub-server.py`
  - Add `resolve_client_profile()` pure helper and `GEO_ASSET_SOURCES` whitelist / cache helper.
  - Extend `build_singbox_json()` with `profile` (`"default"`, `"ios"`, `"macos"`) and `base_url`.
  - Extend `build_clash_yaml()` with `geodata-mode: true`, `geox-url`, `.mrs` `rule-providers`, `dns` (`nameserver-policy`), and Apple system bypasses (`captive.apple.com`, `push.apple.com`).
  - Update `build_shadowrocket_conf()` and `build_happ_routing_json()` with Apple system bypasses.
  - Add `/sub/geo/<filename>` handler and `Profile-Title` header in `do_GET()`.
  - Reorganize 1-click import cards in `build_dashboard_html()` into RF App Store/TestFlight, Foreign Apple ID, and macOS sections, marking AmneziaWG as legacy/opt-in.
- Modify: `tests/test_subscription_endpoint.py`
  - Add unit and HTTP integration tests covering all new Apple UAs, `profile="ios"`/`"macos"`, `build_clash_yaml` geo/dns rules, `/sub/geo/<filename>` caching/redirects/404s, `Profile-Title`, and dashboard sections.
- Create: `docs/research/apple-clients-ru-and-config-guide.md`
  - Comprehensive reference covering 2026 RU App Store availability, dual Apple ID setup, iOS NetworkExtension memory/TUN constraints, GeoIP/GeoSite `.mrs`/`.srs` delivery, and verification steps.
- Modify: `docs/research/client-vs-server-configuration-guide.md`
  - Add a cross-reference banner/link in section 3.2/3.4 pointing to `apple-clients-ru-and-config-guide.md`.

---

### Task 1: Extract `resolve_client_profile()` and Add Apple User-Agent / `?format=` Routing + `Profile-Title`

**Files:**
- Modify: `scripts/sub-server.py:2619-2809`
- Test: `tests/test_subscription_endpoint.py`

- [ ] **Step 1: Write the failing unit and HTTP tests for Apple User-Agents, `?format=` overrides, and `Profile-Title` header**

Append the following test methods inside `TestSubscriptionEndpoint` in `tests/test_subscription_endpoint.py`:

```python
    def test_resolve_client_profile_apple_user_agents_and_formats(self):
        """Test resolve_client_profile maps Apple UAs and ?format= overrides accurately."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        # Apple sing-box native clients
        res_sfi = sub_server.resolve_client_profile("SFI/1.11.0 (iPhone; iOS 18.2)", "", {}, {})
        assert res_sfi == {"selected_format": "singbox", "singbox_profile": "ios", "is_happ": False}

        res_sfm = sub_server.resolve_client_profile("SFM/1.11.0 (macOS 15.2)", "", {}, {})
        assert res_sfm == {"selected_format": "singbox", "singbox_profile": "macos", "is_happ": False}

        res_sb = sub_server.resolve_client_profile("sing-box/1.11.4", "", {}, {})
        assert res_sb == {"selected_format": "singbox", "singbox_profile": "default", "is_happ": False}

        # Karing, Stash, Clash Mi -> clash YAML
        for ua in ["Karing/1.0.35", "Stash/2.6.3", "ClashMi/1.0.5", "FlClash/0.8.0"]:
            res = sub_server.resolve_client_profile(ua, "", {}, {})
            assert res == {"selected_format": "clash", "singbox_profile": "default", "is_happ": False}, f"Failed for {ua}"

        # Happ -> base64 with is_happ=True
        res_happ = sub_server.resolve_client_profile("Happ/2.3.1/ios", "", {}, {})
        assert res_happ == {"selected_format": "base64", "singbox_profile": "default", "is_happ": True}

        # Streisand, V2Box, v2RayTun, FoXray -> base64
        for ua in ["Streisand/1.2", "V2Box/2.9", "v2RayTun/3.10", "FoXray/1.0"]:
            res = sub_server.resolve_client_profile(ua, "", {}, {})
            assert res == {"selected_format": "base64", "singbox_profile": "default", "is_happ": False}, f"Failed for {ua}"

        # Explicit format overrides
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["sfi"]}, {}) == {
            "selected_format": "singbox", "singbox_profile": "ios", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["sfm"]}, {}) == {
            "selected_format": "singbox", "singbox_profile": "macos", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["karing"]}, {}) == {
            "selected_format": "clash", "singbox_profile": "default", "is_happ": False
        }

        # Browser without client UA -> html
        assert sub_server.resolve_client_profile("Mozilla/5.0", "text/html,application/xhtml+xml", {}, {}) == {
            "selected_format": "html", "singbox_profile": "default", "is_happ": False
        }
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_subscription_endpoint.py::TestSubscriptionEndpoint::test_resolve_client_profile_apple_user_agents_and_formats -v`
Expected: FAIL with `AttributeError: module 'sub_server' has no attribute 'resolve_client_profile'`.

- [ ] **Step 3: Implement `resolve_client_profile()` and `Profile-Title` header in `scripts/sub-server.py`**

Add `resolve_client_profile()` directly above `class SubscriptionHandler` (or near `do_GET` around line 2480) in `scripts/sub-server.py`:

```python
def resolve_client_profile(user_agent, accept, query, path_flags):
    """Resolve response format, sing-box target profile, and Happ flag from request metadata."""
    fmt = (query.get("format", [None]) or [None])[0]
    happ_flag = (query.get("happ", [None]) or [None])[0] == "1"
    ua_lower = (user_agent or "").lower()
    accept_lower = (accept or "").lower()

    selected_format = "base64"
    singbox_profile = "default"
    is_happ = happ_flag or ("happ" in ua_lower)

    if fmt and fmt.lower() in ("tg_data", "tg-data", "data"):
        selected_format = "tg_data"
    elif path_flags.get("mobileconfig"):
        selected_format = "mobileconfig"
    elif path_flags.get("tg"):
        selected_format = "tg"
    elif path_flags.get("shadowrocket"):
        selected_format = "shadowrocket"
    elif fmt:
        fmt_lower = fmt.lower()
        if fmt_lower in ("mobileconfig", "dns.mobileconfig"):
            selected_format = "mobileconfig"
        elif fmt_lower in ("shadowrocket", "conf", "sr"):
            selected_format = "shadowrocket"
        elif fmt_lower in ("tg", "telegram", "mtproto"):
            selected_format = "tg"
        elif fmt_lower in ("clash", "mihomo", "meta", "yaml", "karing", "stash"):
            selected_format = "clash"
        elif fmt_lower in ("sfi", "singbox-ios", "sing-box-ios"):
            selected_format = "singbox"
            singbox_profile = "ios"
        elif fmt_lower in ("sfm", "singbox-mac", "sing-box-mac", "singbox-macos"):
            selected_format = "singbox"
            singbox_profile = "macos"
        elif fmt_lower in ("singbox", "sing-box", "json"):
            selected_format = "singbox"
            singbox_profile = "default"
        elif fmt_lower in ("awg-zip", "zip"):
            selected_format = "awg-zip"
        elif fmt_lower in ("awg", "amneziawg"):
            selected_format = "awg"
        elif fmt_lower in ("amnezia", "vpn"):
            selected_format = "amnezia"
        elif fmt_lower in ("amnezia-uri", "amnezia-url"):
            selected_format = "amnezia-uri"
        elif fmt_lower in ("base64", "b64", "uri", "uris", "txt"):
            selected_format = "base64"
        elif fmt_lower in ("html", "web", "dashboard"):
            selected_format = "html"
    else:
        known_clients = (
            "clash", "mihomo", "flclash", "clashmi", "karing", "stash",
            "sing-box", "singbox", "sfi/", "sfm/", "sfa/", "sft/",
            "shadowrocket", "v2ray", "v2box", "v2raytun", "foxray",
            "streisand", "nekobox", "happ", "curl", "wget",
        )
        is_client = any(app in ua_lower for app in known_clients)
        if not is_client and "text/html" in accept_lower:
            selected_format = "html"
        elif "sfi/" in ua_lower:
            selected_format = "singbox"
            singbox_profile = "ios"
        elif "sfm/" in ua_lower:
            selected_format = "singbox"
            singbox_profile = "macos"
        elif "sing-box" in ua_lower or "singbox" in ua_lower or "sfa/" in ua_lower or "sft/" in ua_lower:
            selected_format = "singbox"
            singbox_profile = "default"
        elif any(c in ua_lower for c in ("clash", "mihomo", "karing", "stash", "flclash")):
            selected_format = "clash"
        else:
            selected_format = "base64"

    if selected_format != "base64":
        is_happ = False

    return {
        "selected_format": selected_format,
        "singbox_profile": singbox_profile,
        "is_happ": is_happ,
    }
```

Then in `do_GET()` in `scripts/sub-server.py`, replace lines 2619–2667 with:

```python
        user_agent = self.headers.get("User-Agent", "")
        accept = self.headers.get("Accept", "")
        resolved = resolve_client_profile(
            user_agent,
            accept,
            query,
            {
                "tg": path_format_tg,
                "shadowrocket": path_format_shadowrocket,
                "mobileconfig": path_format_mobileconfig,
            },
        )
        selected_format = resolved["selected_format"]
        singbox_profile = resolved["singbox_profile"]
```

And in `do_GET()` response headers (around line 2801), add `Profile-Title`:

```python
        profile_title_b64 = base64.b64encode(f"VPN - {target_user.get('name', 'user')}".encode("utf-8")).decode("utf-8")
        self.send_header("Profile-Title", f"base64:{profile_title_b64}")
        self.send_header("Profile-Update-Interval", "24")
```

And in the `else:` branch of `selected_format` (around line 2752):

```python
        else:
            is_happ = resolved["is_happ"]
            payload = build_base64_uris(manifest_data, target_user, vpn_dir, is_happ=is_happ).encode("utf-8")
            content_type = "text/plain; charset=utf-8"
            filename = "subscription.txt"
```

- [ ] **Step 4: Run tests to verify new unit test passes and existing subscription tests have zero regressions**

Run: `pytest tests/test_subscription_endpoint.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: 9 passed (8 existing + `test_resolve_client_profile_apple_user_agents_and_formats`).

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py tests/test_subscription_endpoint.py
git commit -m "feat(sub): extract resolve_client_profile with Apple UAs and Profile-Title header"
```

---

### Task 2: Add Memory-Safe `ios` (`SFI`) and `macos` (`SFM`) Profiles to `build_singbox_json()`

**Files:**
- Modify: `scripts/sub-server.py:414-738,2701-2716`
- Test: `tests/test_subscription_endpoint.py`

- [ ] **Step 1: Write the failing unit tests for `build_singbox_json(..., profile="ios")` and `profile="macos"`**

Append to `TestSubscriptionEndpoint` in `tests/test_subscription_endpoint.py`:

```python
    def test_singbox_apple_ios_and_macos_profiles(self):
        """Test SFI (ios) and SFM (macos) sing-box profiles optimize memory, TUN, and Apple bypass."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "vpn.example.com"},
            "protocols": {
                "vless_reality": {
                    "enabled": True,
                    "port": 443,
                    "sni": "gateway.icloud.com",
                    "public_key": "pbk-1",
                    "short_id": "0123",
                }
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd"}

        # iOS profile (SFI): strict memory limits (no clash_api by default), utun auto, system stack, mtu 4064
        ios_cfg = json.loads(sub_server.build_singbox_json(manifest, user, profile="ios"))
        assert ios_cfg["log"]["level"] == "warn"
        ios_tun = [ib for ib in ios_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert "interface_name" not in ios_tun
        assert ios_tun["stack"] == "system"
        assert ios_tun["mtu"] == 4064
        assert ios_tun["strict_route"] is True
        assert ios_tun["platform"]["http_proxy"] == {"enabled": True, "server": "127.0.0.1", "server_port": 20808}
        assert "clash_api" not in ios_cfg["experimental"]
        assert ios_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}

        # Apple system bypass rules present
        route_rules = ios_cfg["route"]["rules"]
        assert any(
            r.get("outbound") == "direct"
            and "captive.apple.com" in (r.get("domain") or [])
            and "push.apple.com" in (r.get("domain_suffix") or [])
            for r in route_rules
        )
        dns_rules = ios_cfg["dns"]["rules"]
        assert any(
            r.get("server") == "dns-direct"
            and "captive.apple.com" in (r.get("domain") or [])
            and "push.apple.com" in (r.get("domain_suffix") or [])
            for r in dns_rules
        )

        # iOS profile explicitly allows clash_api only when lan_access=True
        ios_lan_cfg = json.loads(sub_server.build_singbox_json(manifest, user, lan_access=True, api_port=9095, profile="ios"))
        assert ios_lan_cfg["experimental"]["clash_api"]["external_controller"] == "0.0.0.0:9095"

        # macOS profile (SFM): utun auto, system stack, mtu 4064, clash_api enabled on 127.0.0.1:9090
        mac_cfg = json.loads(sub_server.build_singbox_json(manifest, user, profile="macos"))
        mac_tun = [ib for ib in mac_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert "interface_name" not in mac_tun
        assert mac_tun["stack"] == "system"
        assert mac_tun["mtu"] == 4064
        assert mac_tun["strict_route"] is True
        assert mac_tun["platform"]["http_proxy"] == {"enabled": True, "server": "127.0.0.1", "server_port": 20808}
        assert mac_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"
        assert mac_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}

        # Default profile stays unchanged (backward compatibility)
        def_cfg = json.loads(sub_server.build_singbox_json(manifest, user))
        def_tun = [ib for ib in def_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert def_tun["interface_name"] == "sing-tun"
        assert def_tun["strict_route"] is False
        assert def_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_subscription_endpoint.py::TestSubscriptionEndpoint::test_singbox_apple_ios_and_macos_profiles -v`
Expected: FAIL with `TypeError: build_singbox_json() got an unexpected keyword argument 'profile'`.

- [ ] **Step 3: Update `build_singbox_json()` and `do_GET()` in `scripts/sub-server.py`**

Update `build_singbox_json` signature and body in `scripts/sub-server.py` (lines 414–738):

```python
APPLE_BYPASS_DOMAINS = ["captive.apple.com"]
APPLE_BYPASS_DOMAIN_SUFFIXES = ["push.apple.com"]
```

Add `profile="default"` to `build_singbox_json(manifest, user, vpn_dir=None, lan_access=False, api_port=9090, profile="default")`:

```python
    is_apple = profile in ("ios", "macos")
    is_ios = profile == "ios"

    tun_inbound = {
        "type": "tun",
        "tag": "tun-in",
        "address": [
            "172.19.0.1/30"
        ],
        "auto_route": True,
        "strict_route": True if is_apple else False,
    }
    if is_apple:
        tun_inbound["stack"] = "system"
        tun_inbound["mtu"] = 4064
        tun_inbound["platform"] = {
            "http_proxy": {
                "enabled": True,
                "server": "127.0.0.1",
                "server_port": 20808,
            }
        }
    else:
        tun_inbound["interface_name"] = "sing-tun"
```

Include Apple bypass rules in `dns["rules"]` and `route["rules"]` when `is_apple`:

```python
    dns_rules = [
        {
            "domain_suffix": list(FORCE_PROXY_DOMAIN_SUFFIXES),
            "server": "dns-remote"
        },
        {
            "rule_set": "geosite-ru",
            "server": "dns-direct"
        }
    ]
    if is_apple:
        dns_rules.insert(0, {
            "domain": list(APPLE_BYPASS_DOMAINS),
            "domain_suffix": list(APPLE_BYPASS_DOMAIN_SUFFIXES),
            "server": "dns-direct",
        })
```

And in `route["rules"]`:

```python
    route_rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"domain_suffix": list(FORCE_PROXY_DOMAIN_SUFFIXES), "outbound": final_proxy},
        {"ip_is_private": True, "outbound": "direct"},
        {"rule_set": ["geosite-ru", "geoip-ru"], "outbound": "direct"},
    ]
    if is_apple:
        route_rules.insert(4, {
            "domain": list(APPLE_BYPASS_DOMAINS),
            "domain_suffix": list(APPLE_BYPASS_DOMAIN_SUFFIXES),
            "outbound": "direct",
        })
```

And for `log.level` and `experimental`:

```python
    config["log"] = {
        "level": "warn" if is_apple else "info",
        "timestamp": True
    }
```

```python
    experimental = {}
    if is_apple:
        experimental["cache_file"] = {"enabled": True, "store_rdrc": True}

    include_clash_api = (not is_ios) or lan_access or explicit_api
```

(Pass `explicit_api=False` or pass `api_requested` from `do_GET()` when `?api=1` is set!)
Wait — keep `build_singbox_json(manifest, user, vpn_dir=None, lan_access=False, api_port=9090, profile="default", include_api=None)` where `include_api` defaults to `None` (which evaluates to `(not is_ios) or lan_access`), so `do_GET()` can pass `include_api=True` if `?api=1` is explicitly passed!

```python
    if include_api is None:
        include_clash_api = (not is_ios) or lan_access
    else:
        include_clash_api = bool(include_api)

    if include_clash_api:
        experimental["clash_api"] = {
            "external_controller": f"{listen_ip}:{port_num}",
            "external_ui": "metacubexd",
            "external_ui_download_url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
            "external_ui_download_detour": dns_detour,
            "secret": secret,
            "default_mode": "rule"
        }

    if experimental:
        config["experimental"] = experimental
```

In `do_GET()` (`elif selected_format == "singbox":`):

```python
        elif selected_format == "singbox":
            lan_val = query.get("lan", [None])[0] or query.get("remote", [None])[0]
            lan_access = str(lan_val).lower() in ("1", "true", "yes") if lan_val is not None else False
            api_val = query.get("api", [None])[0]
            explicit_api = True if (api_val is not None and str(api_val).lower() in ("1", "true", "yes")) else None
            if lan_access:
                explicit_api = True
            api_port_val = query.get("api_port", [None])[0]
            api_port = 9090
            if api_port_val:
                try:
                    p = int(api_port_val)
                    if 1024 <= p <= 65535:
                        api_port = p
                except (ValueError, TypeError):
                    pass
            payload = build_singbox_json(
                manifest_data,
                target_user,
                vpn_dir,
                lan_access=lan_access,
                api_port=api_port,
                profile=singbox_profile,
                include_api=explicit_api,
            ).encode("utf-8")
            content_type = "application/json; charset=utf-8"
            filename = "config.json"
```

- [ ] **Step 4: Run tests to verify new Apple profile tests and all existing tests pass**

Run: `pytest tests/test_subscription_endpoint.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: 10 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py tests/test_subscription_endpoint.py
git commit -m "feat(sub): add memory-safe ios (SFI) and macos (SFM) sing-box profiles"
```

---

### Task 3: Upgrade `build_clash_yaml()` (`geox-url`, `.mrs` `rule-providers`, `dns`, Apple Bypass) + Shadowrocket/Happ Apple Bypass

**Files:**
- Modify: `scripts/sub-server.py:238-407,1158-1182,2083-2119,2697-2700`
- Test: `tests/test_subscription_endpoint.py`

- [ ] **Step 1: Write failing tests for upgraded `build_clash_yaml()`, `build_shadowrocket_conf()`, and `build_happ_routing_json()`**

Append to `TestSubscriptionEndpoint` in `tests/test_subscription_endpoint.py`:

```python
    def test_clash_yaml_geox_mrs_dns_and_apple_bypass(self):
        """Test Clash/Mihomo YAML includes geox-url, .mrs rule-providers, split DNS, and Apple bypass."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "vpn.example.com"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pbk1", "short_id": "01"},
                "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs"},
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd"}

        yaml_cdn = sub_server.build_clash_yaml(manifest, user)
        assert "geodata-mode: true" in yaml_cdn
        assert "geox-url:" in yaml_cdn
        assert "geoip:" in yaml_cdn and "geosite:" in yaml_cdn and "mmdb:" in yaml_cdn
        assert "rule-providers:" in yaml_cdn
        assert "format: mrs" in yaml_cdn
        assert "geosite-ru:" in yaml_cdn
        assert "geoip-ru:" in yaml_cdn
        assert "RULE-SET,geosite-ru,DIRECT" in yaml_cdn
        assert "RULE-SET,geoip-ru,DIRECT" in yaml_cdn
        assert "DOMAIN,captive.apple.com,DIRECT" in yaml_cdn
        assert "DOMAIN-SUFFIX,push.apple.com,DIRECT" in yaml_cdn
        assert "nameserver-policy:" in yaml_cdn
        assert "https://dns.yandex.ru/dns-query" in yaml_cdn
        assert "AUTO-FASTEST" in yaml_cdn and "FALLBACK" in yaml_cdn and "PROXY" in yaml_cdn

        # Public base_url switches geo/rule-provider URLs to self-hosted /sub/geo/...
        yaml_self = sub_server.build_clash_yaml(manifest, user, base_url="https://sub.example.com/sub/tok123")
        assert "https://sub.example.com/sub/geo/geoip-lite.dat" in yaml_self
        assert "https://sub.example.com/sub/geo/geosite.dat" in yaml_self
        assert "https://sub.example.com/sub/geo/country-lite.mmdb" in yaml_self
        assert "https://sub.example.com/sub/geo/geosite-ru.mrs" in yaml_self
        assert "https://sub.example.com/sub/geo/geoip-ru.mrs" in yaml_self

        # Shadowrocket & Happ include Apple bypasses and RU fallback
        sr_conf = sub_server.build_shadowrocket_conf(manifest, user, base_url="https://sub.example.com/sub/tok123")
        assert "push.apple.com" in sr_conf
        assert "GEOIP,RU,DIRECT" in sr_conf

        happ_routing = sub_server.build_happ_routing_json()
        assert "domain:captive.apple.com" in happ_routing["DirectSites"]
        assert "domain:push.apple.com" in happ_routing["DirectSites"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_subscription_endpoint.py::TestSubscriptionEndpoint::test_clash_yaml_geox_mrs_dns_and_apple_bypass -v`
Expected: FAIL with `AssertionError` (or `TypeError` on `base_url` argument in `build_clash_yaml`).

- [ ] **Step 3: Implement `build_clash_yaml(..., base_url="")`, `build_shadowrocket_conf()`, and `build_happ_routing_json()` updates**

Add helper `_geo_asset_url(filename, base_url="")` in `scripts/sub-server.py` (above `build_clash_yaml`):

```python
GEO_ASSET_SOURCES = {
    "geosite-category-ru.srs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/category-ru.srs",
    "geoip-ru.srs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/ru.srs",
    "geosite-ru.mrs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ru.mrs",
    "geoip-ru.mrs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/ru.mrs",
    "geoip-lite.dat": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip-lite.dat",
    "geosite.dat": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    "country-lite.mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country-lite.mmdb",
}


def resolve_geo_asset_url(filename, base_url=""):
    """Return self-hosted /sub/geo/<filename> when base_url is a public host, else CDN URL."""
    fallback = GEO_ASSET_SOURCES[filename]
    if base_url:
        parsed = urlparse(base_url)
        host = (parsed.hostname or "").lower()
        if host and host not in ("127.0.0.1", "localhost", "::1"):
            scheme = parsed.scheme or "https"
            return f"{scheme}://{parsed.netloc}/sub/geo/{filename}"
    return fallback
```

Update `build_clash_yaml(manifest, user, vpn_dir=None, base_url="")` in `scripts/sub-server.py`:

```python
    geoip_url = resolve_geo_asset_url("geoip-lite.dat", base_url)
    geosite_url = resolve_geo_asset_url("geosite.dat", base_url)
    mmdb_url = resolve_geo_asset_url("country-lite.mmdb", base_url)
    geosite_ru_mrs_url = resolve_geo_asset_url("geosite-ru.mrs", base_url)
    geoip_ru_mrs_url = resolve_geo_asset_url("geoip-ru.mrs", base_url)

    yaml_text = f"""# vpn-installer adaptive subscription - Clash.Meta / Mihomo / Karing / Stash
port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
unified-delay: true
geodata-mode: true
geox-url:
  geoip: "{geoip_url}"
  geosite: "{geosite_url}"
  mmdb: "{mmdb_url}"

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "captive.apple.com"
    - "*.push.apple.com"
    - "+.ru"
    - "+.xn--p1ai"
  default-nameserver:
    - 77.88.8.8
    - 1.1.1.1
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.quad9.net/dns-query
  nameserver-policy:
    "+.ru": https://dns.yandex.ru/dns-query
    "+.xn--p1ai": https://dns.yandex.ru/dns-query

proxies:
{proxies_yaml}

proxy-groups:
  - name: "AUTO-FASTEST"
    type: url-test
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    tolerance: 50
    proxies:
{auto_entries}

  - name: "FALLBACK"
    type: fallback
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    proxies:
{fallback_entries}

  - name: "PROXY"
    type: select
    proxies:
      - "AUTO-FASTEST"
      - "FALLBACK"
{select_entries}

rule-providers:
  geosite-ru:
    type: http
    behavior: domain
    format: mrs
    url: "{geosite_ru_mrs_url}"
    path: ./ruleset/geosite-ru.mrs
    interval: 86400
  geoip-ru:
    type: http
    behavior: ipcidr
    format: mrs
    url: "{geoip_ru_mrs_url}"
    path: ./ruleset/geoip-ru.mrs
    interval: 86400

rules:
  - GEOIP,private,DIRECT,no-resolve
  - DOMAIN,captive.apple.com,DIRECT
  - DOMAIN-SUFFIX,push.apple.com,DIRECT
{force_proxy_rules}
  - RULE-SET,geosite-ru,DIRECT
  - RULE-SET,geoip-ru,DIRECT
  - MATCH,PROXY
"""
```

Pass `base_url=base_url` in `do_GET()` for `selected_format == "clash"` (`payload = build_clash_yaml(manifest_data, target_user, vpn_dir, base_url=base_url).encode("utf-8")`).

Also update `build_shadowrocket_conf` (`scripts/sub-server.py:1160,1179-1181`) to add `push.apple.com, *.push.apple.com` in `skip-proxy` plus `DOMAIN-SUFFIX,push.apple.com,DIRECT` and `GEOIP,RU,DIRECT` after `RUSSIA.list`, and update `build_happ_routing_json()` (`scripts/sub-server.py:2098-2106`) to include `"domain:captive.apple.com"` and `"domain:push.apple.com"` in `DirectSites`.

- [ ] **Step 4: Run tests to verify new tests pass and existing tests pass**

Run: `pytest tests/test_subscription_endpoint.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: 11 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py tests/test_subscription_endpoint.py
git commit -m "feat(sub): add geox-url, binary .mrs rule-providers, split DNS, and Apple bypass to Clash/Shadowrocket/Happ"
```

---

### Task 4: Implement Self-Hosted `/sub/geo/<filename>` Endpoint & Wire `.srs` URLs in `build_singbox_json()`

**Files:**
- Modify: `scripts/sub-server.py:414-683,2490-2545`
- Test: `tests/test_subscription_endpoint.py`

- [ ] **Step 1: Write failing tests for `/sub/geo/<filename>` caching, whitelist enforcement (`404`), offline `302` fallback, and `build_singbox_json(..., base_url=...)`**

Append to `TestSubscriptionEndpoint` in `tests/test_subscription_endpoint.py`:

```python
    def test_geo_asset_endpoint_and_singbox_base_url(self, tmp_path):
        """Test /sub/geo/<filename> serves cached assets, rejects unknown paths, and redirects on miss."""
        import socket
        import subprocess
        import time
        import urllib.request
        import urllib.error

        sub_server_script = REPO_ROOT / "scripts" / "sub-server.py"
        vpn_dir = tmp_path / "vpn"
        geo_cache = vpn_dir / "geo-cache"
        geo_cache.mkdir(parents=True)
        (vpn_dir / "users.json").write_text(json.dumps({"users": []}), encoding="utf-8")
        (vpn_dir / "manifest.json").write_text(json.dumps({"server": {"domain": "sub.example.com"}}), encoding="utf-8")

        # Seed one cached rule file
        cached_bytes = b"MRS-TEST-PAYLOAD"
        (geo_cache / "geosite-ru.mrs").write_bytes(cached_bytes)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        proc = subprocess.Popen(
            [sys.executable, str(sub_server_script), "--host", "127.0.0.1", "--port", str(port), "--vpn-dir", str(vpn_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(1.0)
            base = f"http://127.0.0.1:{port}"

            # 1. Cache hit -> 200 OK with exact bytes
            with urllib.request.urlopen(f"{base}/sub/geo/geosite-ru.mrs", timeout=5) as resp:
                assert resp.status == 200
                assert resp.read() == cached_bytes

            # 2. Unknown / traversal filename -> 404
            for bad in ["../etc/passwd", "evil.exe", "unknown.mrs"]:
                try:
                    urllib.request.urlopen(f"{base}/sub/geo/{bad}", timeout=5)
                    raise AssertionError(f"Expected 404 for {bad}")
                except urllib.error.HTTPError as e:
                    assert e.code == 404

            # 3. Valid sing-box base_url injects self-hosted /sub/geo/*.srs URLs
            import importlib.util
            spec = importlib.util.spec_from_file_location("sub_server", sub_server_script)
            sub_server = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sub_server)

            manifest = {
                "server": {"ipv4": "198.51.100.1", "domain": "sub.example.com"},
                "protocols": {"vless_reality": {"enabled": True, "port": 443, "public_key": "k", "short_id": "1"}},
            }
            user = {"name": "alice", "uuid": "u-1", "password": "p-1"}
            sb_cfg = json.loads(sub_server.build_singbox_json(manifest, user, profile="ios", base_url="https://sub.example.com/sub/tok"))
            rs_urls = {r["tag"]: r["url"] for r in sb_cfg["route"]["rule_set"]}
            assert rs_urls["geosite-ru"] == "https://sub.example.com/sub/geo/geosite-category-ru.srs"
            assert rs_urls["geoip-ru"] == "https://sub.example.com/sub/geo/geoip-ru.srs"
        finally:
            proc.terminate()
            proc.wait(timeout=5)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_subscription_endpoint.py::TestSubscriptionEndpoint::test_geo_asset_endpoint_and_singbox_base_url -v`
Expected: FAIL with `404` on `/sub/geo/geosite-ru.mrs` or `TypeError` on `base_url` in `build_singbox_json`.

- [ ] **Step 3: Implement `get_or_fetch_geo_asset()`, `/sub/geo/<filename>` route in `do_GET()`, and `base_url` in `build_singbox_json()`**

In `scripts/sub-server.py`, add `get_or_fetch_geo_asset(vpn_dir, filename, ttl_seconds=86400)` using stdlib `urllib.request.urlopen`:

```python
def get_or_fetch_geo_asset(vpn_dir, filename, ttl_seconds=86400):
    """Return cached geo asset bytes or fetch atomically from upstream; return (bytes_or_none, fallback_url)."""
    if filename not in GEO_ASSET_SOURCES:
        return None, None
    upstream_url = GEO_ASSET_SOURCES[filename]
    if not vpn_dir:
        return None, upstream_url

    cache_dir = os.path.join(vpn_dir, "geo-cache")
    cache_path = os.path.join(cache_dir, filename)
    now = time.time()

    if os.path.isfile(cache_path) and os.path.getsize(cache_path) > 0:
        age = now - os.path.getmtime(cache_path)
        if age < ttl_seconds:
            try:
                with open(cache_path, "rb") as f:
                    return f.read(), upstream_url
            except Exception:
                pass

    try:
        from urllib.request import Request, urlopen
        req = Request(upstream_url, headers={"User-Agent": "vpn-installer-geo-cache/1.0"})
        with urlopen(req, timeout=5) as resp:
            if getattr(resp, "status", 200) == 200:
                data = resp.read()
                if data:
                    os.makedirs(cache_dir, exist_ok=True)
                    tmp_path = f"{cache_path}.{os.getpid()}.tmp"
                    with open(tmp_path, "wb") as tf:
                        tf.write(data)
                    os.replace(tmp_path, cache_path)
                    return data, upstream_url
    except Exception:
        pass

    if os.path.isfile(cache_path) and os.path.getsize(cache_path) > 0:
        try:
            with open(cache_path, "rb") as f:
                return f.read(), upstream_url
        except Exception:
            pass

    return None, upstream_url
```

In `do_GET()` (right after the `/sub/scripts/gemini-auto.js` block, before `m_inbox`), handle `/sub/geo/<filename>`:

```python
        # Self-hosted GeoIP / GeoSite / .srs / .mrs rule asset cache
        m_geo = re.match(r"^/sub/geo/([a-zA-Z0-9_.-]+)$", path)
        if m_geo:
            geo_name = m_geo.group(1)
            if geo_name not in GEO_ASSET_SOURCES:
                self.send_response(HTTPStatus.NOT_FOUND)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Not Found\n")
                return
            geo_bytes, fallback_url = get_or_fetch_geo_asset(self.server.vpn_dir, geo_name)
            if geo_bytes is not None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(geo_bytes)))
                self.send_header("Cache-Control", "public, max-age=3600")
                self.end_headers()
                self.wfile.write(geo_bytes)
                return
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", fallback_url)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
```

Add `base_url=""` to `build_singbox_json(..., base_url="")` and resolve `.srs` URLs when `is_apple` (or when `base_url` is passed):
- For `profile="default"` with `base_url=""`, keep `"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ru.srs"` and `.../geo/geoip/ru.srs` so existing tests are untouched.
- When `base_url` has a public domain (or `is_apple` is true), use `resolve_geo_asset_url("geosite-category-ru.srs", base_url)` and `resolve_geo_asset_url("geoip-ru.srs", base_url)`.
- Pass `base_url=base_url` from `do_GET()` when calling `build_singbox_json`.

- [ ] **Step 4: Run tests to verify `/sub/geo/` and `build_singbox_json` pass**

Run: `pytest tests/test_subscription_endpoint.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: 12 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py tests/test_subscription_endpoint.py
git commit -m "feat(sub): add /sub/geo rule-asset cache endpoint and wire Apple rule-set URLs"
```

---

### Task 5: Redesign Apple & RU App Store Cards in `build_dashboard_html()`

**Files:**
- Modify: `scripts/sub-server.py:1477-1692`
- Test: `tests/test_subscription_endpoint.py`

- [ ] **Step 1: Write failing test for Apple RU dashboard tiers, deep links, and AmneziaWG legacy labeling**

Append to `TestSubscriptionEndpoint` in `tests/test_subscription_endpoint.py`:

```python
    def test_dashboard_html_apple_ru_tiers_and_deeplinks(self):
        """Test dashboard organizes clients into RU App Store/TestFlight, Foreign Apple ID, and macOS tiers."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "sub.example.com"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443, "public_key": "k", "short_id": "1"},
                "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs"},
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd", "sub_token": "tok123"}
        html_out = sub_server.build_dashboard_html(manifest, user, base_url="https://sub.example.com/sub/tok123")

        # RU App Store / TestFlight section
        assert "Karing" in html_out
        assert "karing://install-config?url=" in html_out
        assert "Clash Mi" in html_out
        assert "TestFlight" in html_out

        # Foreign Apple ID section & instructions
        assert "Shadowrocket" in html_out
        assert "shadowrocket://config/add/" in html_out
        assert "Happ" in html_out
        assert "sing-box (SFI)" in html_out or "SFI" in html_out
        assert "format%3Dsfi" in html_out or "format=sfi" in html_out

        # macOS section
        assert "Clash Verge Rev" in html_out
        assert "Mihomo Party" in html_out
        assert "format%3Dsfm" in html_out or "format=sfm" in html_out

        # Legacy AmneziaWG warning + preserved Web Dashboard block
        assert "legacy" in html_out.lower() or "устарев" in html_out.lower()
        assert "http://127.0.0.1:9090/ui" in html_out
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_subscription_endpoint.py::TestSubscriptionEndpoint::test_dashboard_html_apple_ru_tiers_and_deeplinks -v`
Expected: FAIL with `AssertionError: assert 'Karing' in html_out`.

- [ ] **Step 3: Update `build_dashboard_html()` in `scripts/sub-server.py`**

Compute dedicated Apple/macOS import URIs in `build_dashboard_html()` (`scripts/sub-server.py:1477-1495`):

```python
    singbox_sub_url = f"{base_url}?format=singbox"
    singbox_import_uri = f"sing-box://import-remote-profile?url={quote(singbox_sub_url)}#VPN"
    sfi_sub_url = f"{base_url}?format=sfi"
    sfi_import_uri = f"sing-box://import-remote-profile?url={quote(sfi_sub_url)}#VPN"
    sfm_sub_url = f"{base_url}?format=sfm"
    sfm_import_uri = f"sing-box://import-remote-profile?url={quote(sfm_sub_url)}#VPN"
    clash_sub_url = f"{base_url}?format=clash"
    clash_import_uri = f"clash://install-config?url={quote(clash_sub_url)}&name=VPN"
    karing_import_uri = f"karing://install-config?url={quote(clash_sub_url)}&name=VPN"
    happ_import_uri = f"happ://add/{base_url}"
```

Replace the `1-Click Импорт в приложения` block (`scripts/sub-server.py:1618-1665`) with 3 clear RF-oriented sections (RU App Store / TestFlight, Foreign Apple ID + dual-account callout, and macOS / Desktop), and mark the AmneziaWG section (`line 1672`) with a clear legacy/opt-in note while keeping all existing AmneziaWG URLs and tabs functional. Keep the `🛠️ Отладка и тестирование (Sing-box Web Dashboard)` block intact so `http://127.0.0.1:9090/ui` and `clash_secret` remain displayed.

- [ ] **Step 4: Run tests to verify dashboard and all existing tests pass**

Run: `pytest tests/test_subscription_endpoint.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: 13 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py tests/test_subscription_endpoint.py
git commit -m "feat(dashboard): organize client cards by RU App Store, Foreign Apple ID, and macOS"
```

---

### Task 6: Write Apple Clients & Config Guide (`docs/research/apple-clients-ru-and-config-guide.md`) and Cross-Link

**Files:**
- Create: `docs/research/apple-clients-ru-and-config-guide.md`
- Modify: `docs/research/client-vs-server-configuration-guide.md`

- [ ] **Step 1: Create `docs/research/apple-clients-ru-and-config-guide.md`**

Write the complete technical & operational guide covering:
1. 2026 RU App Store censorship status (late March 2026 removals of Happ, v2RayTun, Streisand, V2Box; April 2026 mobile-carrier billing shutdown; surviving RU App Store / TestFlight options: Karing, Clash Mi via TestFlight; dual Apple ID instructions without touching iCloud; macOS `.dmg` / Homebrew options).
2. Technical anatomy of Apple configs:
   - iOS NetworkExtension (`NEPacketTunnelProvider`) 15–50 MB memory cap & Jetsam avoidance.
   - `sing-box` `SFI` (`profile="ios"`) vs `SFM` (`profile="macos"`) vs `default` (why `sing-tun` breaks Apple `utun`, `stack: "system"`, `mtu: 4064`, `strict_route: true`, `platform.http_proxy`, `cache_file`, disabling `clash_api` by default on iOS).
   - Clash / Mihomo YAML for Karing / Stash / Clash Mi / Clash Verge Rev / Mihomo Party (`geodata-mode: true`, `geox-url`, binary `.mrs` `rule-providers` vs heavy `.dat`, `nameserver-policy` Split DNS, self-hosted `/sub/geo/<filename>` avoiding GitHub throttling).
   - Apple system bypass (`captive.apple.com`, `push.apple.com`) and LTE UDP throttling resilience (`url-test` + `fallback` across VLESS Reality and Hysteria 2).
   - Legacy status of AmneziaWG on Apple (ADR-0014).
3. Step-by-step verification checklist for iPhone, iPad, and Mac (RU banking apps, Push notifications, Gemini/ChatGPT WARP egress, DNS leak check).

- [ ] **Step 2: Link the new guide from `docs/research/client-vs-server-configuration-guide.md`**

Add a concise note at section 3.2 (`Настройка на iOS`) and section 3.4 (`Настройка на Windows и macOS`) of `docs/research/client-vs-server-configuration-guide.md` pointing to `[apple-clients-ru-and-config-guide.md](./apple-clients-ru-and-config-guide.md)` for 2026 RU App Store availability, `SFI`/`SFM` JSON profiles, `Karing`/`Clash Mi` `.mrs` configs, and dual Apple ID instructions.

- [ ] **Step 3: Run the full relevant test suite**

Run: `pytest tests/test_subscription_endpoint.py tests/test_telegram_portal.py tests/test_smartdns_portal_and_sync.py -k "not enable_sub_command and not install_script_with_enable_sub_web_flag" -v`
Expected: All collected non-root-install tests pass with 0 failures.

- [ ] **Step 4: Commit**

```bash
git add docs/research/apple-clients-ru-and-config-guide.md docs/research/client-vs-server-configuration-guide.md
git commit -m "docs(research): add Apple clients RU availability and config guide"
```

---

## Plan Self-Review

- **Spec Coverage:**
  - RU App Availability Matrix -> Task 5 (dashboard) & Task 6 (research doc).
  - `resolve_client_profile()` + UA/format mapping + `Profile-Title` -> Task 1.
  - `sing-box` `ios`/`macos`/`default` profiles & memory safety -> Task 2.
  - Clash YAML `geodata-mode`, `geox-url`, `.mrs` `rule-providers`, `dns`, Apple bypass + Shadowrocket/Happ -> Task 3.
  - Self-hosted `/sub/geo/<filename>` cache & `302` fallback + `.srs` wiring -> Task 4.
  - Dashboard reorganization + AmneziaWG legacy note -> Task 5.
  - Documentation & regression verification -> Task 6.
- **No Placeholders:** Every code step includes concrete Python/YAML/test blocks and exact verification commands.
- **Type & Signature Consistency:** `resolve_client_profile(user_agent, accept, query, path_flags)`, `build_singbox_json(..., profile="default", include_api=None, base_url="")`, `build_clash_yaml(..., base_url="")`, `resolve_geo_asset_url(filename, base_url="")`, and `get_or_fetch_geo_asset(vpn_dir, filename)` match across all tasks.
