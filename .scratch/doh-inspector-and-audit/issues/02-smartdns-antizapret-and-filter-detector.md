# Issue 02: SmartDNS / SNI-Proxy & Filter Detection Engine

Status: resolved
Type: task

## Summary
Implement reference resolver comparisons (Cloudflare 1.1.1.1 / Google 8.8.8.8) to detect SmartDNS / AntiZapret / SNI proxy behavior and content filtering rules.

## Answer
Implemented in `scripts/doh-inspector.py`:
- `get_canonical_ips()`: Queries Cloudflare 1.1.1.1 / Google 8.8.8.8 with caching.
- `get_ip_asn_info()`: Fetches Country, ASN, and Org info from `ip-api.com` with in-memory caching.
- `classify_verdict()`: Accurately identifies `[MATCH]`, `[MATCH (GEO/CDN)]`, `[SMART-DNS: PROXY]`, `[AD-BLOCKED]`, `[CENSORED]`, and `[TIMEOUT/BLOCKED]`.
- Verified live against Romania, Cyprus, and Netherlands SNI proxies.

## Requirements
1. **Canonical Comparison:**
   - Query reference DoH (`https://1.1.1.1/dns-query` or `https://8.8.8.8/dns-query`) for the same domain to obtain canonical authoritatively resolved IPs.
   - If test resolver returns different IPs, check if it is within legitimate CDN ranges or if it points to an SNI proxy.
2. **ASN & GeoIP Enrichment:**
   - For rewritten or unknown IPs, query ASN and GeoIP metadata via lightweight public APIs (`ip-api.com` or Cymru DNS lookup) with local in-memory caching to prevent rate limits.
   - Identify reverse proxy owners (e.g. AS214368 Oleksandr Radchenko Romania, Lvnet Cyprus, etc.).
3. **Filter Classification:**
   - Detect AdBlock: response is `0.0.0.0`, `127.0.0.1`, `::`, or `NXDOMAIN` for known tracker/ad domains (`doubleclick.net`, `mc.yandex.ru`, etc.).
   - Detect Censorship: response is `0.0.0.0` or ISP block page for controversial/banned domains (`instagram.com`, etc.) while canonical resolver returns clean public IPs.
   - Verdict tags: `[MATCH]`, `[SMART-DNS: PROXY]`, `[AD-BLOCKED]`, `[CENSORED]`, `[ERROR]`.
