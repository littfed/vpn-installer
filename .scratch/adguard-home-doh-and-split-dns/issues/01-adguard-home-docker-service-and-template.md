# 01: AdGuard Home Docker Service & Template Configuration

**What to build:** Create the production template `templates/AdGuardHome.yaml.template` and add the `adguardhome` container service to `templates/docker-compose.yml`.

**Blocked by:** none

**Status:** resolved

- [x] Create `templates/AdGuardHome.yaml.template`:
  - `http.bind_hosts: ["127.0.0.1"]`, `http.port: 3000`
  - `dns.bind_hosts: ["127.0.0.1", "10.16.0.1"]`, `dns.port: 53`
  - Split upstreams:
    - `[/ru/]77.88.8.8`
    - `[/su/]77.88.8.8`
    - `[/xn--p1ai/]77.88.8.8`
    - `[/gosuslugi.ru/]77.88.8.8`
    - `[/sberbank.ru/]77.88.8.8`
    - `tls://dns9.quad9.net`
    - `https://1.1.1.1/dns-query`
  - `edns_client_subnet.enabled: false`
  - `dnssec: true`, `cache_optimistic: true`
  - Pre-seeded filter lists: AdGuard DNS filter, RU AdList, Malware Protection
  - Placeholder `__ADGUARD_PASSWORD_HASH__` for bcrypt-hashed password
- [x] Add `adguardhome` service to `templates/docker-compose.yml`:
  - Image: `adguard/adguardhome:latest`
  - Container name: `adguardhome`
  - Volumes for `./adguard/conf` and `./adguard/work`
  - Host network mode
  - Logging limits (10m max-size, 3 max-files)
