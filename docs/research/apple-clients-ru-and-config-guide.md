# Руководство по Apple-клиентам в РФ (2026) и техническая анатомия конфигураций (iOS / iPadOS / macOS)

> **Статус документа:** Актуальное практическое руководство и архитектурная справка  
> **Целевая аудитория:** Пользователи Apple (iPhone, iPad, Mac), администраторы и разработчики `vpn-installer`  
> **Ключевой стек:** `sing-box` (`SFI` / `SFM`), `mihomo` / Clash.Meta (`Karing`, `Clash Mi`, `Stash`, `Clash Verge Rev`, `Mihomo Party`), `Happ`, `Shadowrocket`, `VLESS Reality`, `Hysteria 2`, `TUIC`, `ShadowTLS`, `DoH` (`.mobileconfig`)

---

## Оглавление

1. [Доступность приложений для пользователей из РФ (2026)](#1-доступность-приложений-для-пользователей-из-рф-2026)
   - 1.1. [Ограничения RU App Store в 2026 году](#11-ограничения-ru-app-store-в-2026-году)
   - 1.2. [Уровень 1 — Без смены региона Apple ID (RU App Store / TestFlight)](#12-уровень-1--без-смены-региона-apple-id-ru-app-store--testflight)
   - 1.3. [Уровень 2 — Второй (зарубежный) Apple ID (KZ / TR / US) без выхода из iCloud](#13-уровень-2--второй-зарубежный-apple-id-kz--tr--us-без-выхода-из-icloud)
   - 1.4. [Уровень 3 — macOS (без ограничений App Store)](#14-уровень-3--macos-без-ограничений-app-store)
2. [Техническая анатомия правильных конфигов для Apple](#2-техническая-анатомия-правильных-конфигов-для-apple)
   - 2.1. [Лимит памяти iOS `NEPacketTunnelProvider` и профили `ios` (`SFI`) vs `macos` (`SFM`) vs `default`](#21-лимит-памяти-ios-nepackettunnelprovider-и-профили-ios-sfi-vs-macos-sfm-vs-default)
   - 2.2. [Clash / Mihomo YAML: `geodata-mode`, `geox-url`, бинарные `.mrs` и `nameserver-policy`](#22-clash--mihomo-yaml-geodata-mode-geox-url-бинарные-mrs-и-nameserver-policy)
   - 2.3. [Самохостинг баз правил через `/sub/geo/<filename>`](#23-самохостинг-баз-правил-через-subgeofilename)
   - 2.4. [Обход системных сервисов Apple и устойчивость к троттлингу UDP на LTE](#24-обход-системных-сервисов-apple-и-устойчивость-к-троттлингу-udp-на-lte)
   - 2.5. [Нативный SmartDNS без VPN (`.mobileconfig` DoH)](#25-нативный-smartdns-без-vpn-mobileconfig-doh)
3. [Чек-лист верификации на iPhone / iPad / Mac](#3-чек-лист-верификации-на-iphone--ipad--mac)

---

## 1. Доступность приложений для пользователей из РФ (2026)

### 1.1. Ограничения RU App Store в 2026 году

К 2026 году экосистема распространения прокси- и VPN-приложений в российском App Store радикально изменилась:

- **Массовые удаления в конце марта 2026 года:** из российского сегмента App Store были массово удалены `Happ`, `v2RayTun`, `Streisand` и `V2Box` (дополнив список ранее скрытых клиентов `sing-box`, `Hiddify`, `Stash` и `AmneziaVPN`).
- **Блокировка платёжных инструментов:** с апреля 2026 года прекращено пополнение баланса Apple ID со счетов российских мобильных операторов, а российские банковские карты по-прежнему не принимаются в зарубежных витринах App Store. Это не мешает скачивать бесплатные клиенты со второго зарубежного Apple ID, но требует подарочной карты (Apple Gift Card) или иностранной банковской карты соответствующего региона для покупки платных программ (`Shadowrocket`, `Stash`).

В веб-панели Subscription (`build_dashboard_html()` в `scripts/sub-server.py`) клиенты для пользователей Apple сгруппированы по трём уровням доступности.

| Уровень | Где брать приложение | Рекомендуемые клиенты | Платформа | Ядро / формат Subscription |
| :--- | :--- | :--- | :--- | :--- |
| **Уровень 1** | RU App Store / TestFlight | **Karing**, **Clash Mi** | iPhone / iPad | `sing-box` / `mihomo` (Clash YAML) |
| **Уровень 2** | Зарубежный Apple ID (KZ / TR / US) | **Happ**, **sing-box (SFI)**, **Shadowrocket**, Stash, Streisand, V2Box, v2RayTun | iPhone / iPad | Base64 / `sing-box` (`SFI`) / `.conf` / Clash YAML |
| **Уровень 3** | `.dmg` / GitHub Releases / `brew` | **Clash Verge Rev**, **Mihomo Party**, **Clash Mi**, **sing-box (SFM)**, **Hiddify**, **Happ Desktop** | macOS | Clash YAML / `sing-box` (`SFM`) / Base64 |

> [!WARNING]
> Для пользователей из РФ на iOS **не рекомендуется** использовать `AmneziaWG` в качестве основного транспорта. Согласно [ADR-0014](../adr/0014-deprecate-amneziawg-default-opt-in-only.md), `AmneziaWG` переведён в статус **legacy / opt-in** (`ENABLE_AMNEZIA=0` по умолчанию при установке Node) и не поддерживает гибкий доменный Split Routing и автоматический failover между TCP и UDP. Основной рабочий Protocol Stack — `VLESS Reality` + `Hysteria 2` (+ `TUIC` / `ShadowTLS` на поддерживающих клиентах).

---

### 1.2. Уровень 1 — Без смены региона Apple ID (RU App Store / TestFlight)

Если пользователь не хочет заводить второй Apple ID, на iPhone и iPad доступны два полноценных клиента:

1. **Karing (RU App Store — основной бесплатный вариант для РФ)**
   - **Движок:** `sing-box`.
   - **Преимущества:** доступен напрямую в российском App Store, бесплатный, поддерживает `VLESS Reality`, `Hysteria 2`, `TUIC`, `ShadowTLS`, импорт в 1 клик по схеме `karing://install-config?url=...` и автоматический обход российских ресурсов.
   - **Как отдаёт `sub-server.py`:** по `User-Agent: Karing/...` (или `?format=karing`) `resolve_client_profile()` выдаёт Clash/Mihomo YAML (`build_clash_yaml()`), содержащий `AUTO-FASTEST`, `FALLBACK`, бинарные `.mrs` наборы правил РФ и политику `nameserver-policy` на Яндекс DoH.
2. **Clash Mi (через официальный TestFlight из RU App Store)**
   - **Движок:** `mihomo` (Clash.Meta).
   - **Как установить:** сначала скачать официальное приложение Apple **TestFlight** из RU App Store (оно не подвержено блокировкам), затем перейти по публичной ссылке бета-тестирования `Clash Mi` и установить сборку внутри TestFlight.
   - **Как отдаёт `sub-server.py`:** `User-Agent: ClashMi/...` автоматически определяется как `clash` (`build_clash_yaml()`), с автопереключением на самый быстрый Node.
3. **AmneziaWG (только legacy / opt-in)**
   - Используется исключительно как резервный профиль на тех Node, где оператор явно включил `--with-amnezia` (`ENABLE_AMNEZIA=1`). В веб-дашборде Subscription этот блок явно помечен как устаревший (`Legacy / Опционально`).

---

### 1.3. Уровень 2 — Второй (зарубежный) Apple ID (KZ / TR / US) без выхода из iCloud

Чтобы установить удалённые из RU App Store клиенты (**Happ**, **sing-box (SFI)**, **Shadowrocket**, **Stash**, **Streisand**, **V2Box**, **v2RayTun**), **не нужно сбрасывать телефон или выходить из iCloud**. Учётные записи iCloud и App Store в iOS разделены.

#### Пошаговая инструкция (3 шага)

1. Откройте приложение **App Store** (не «Настройки» устройства!) и нажмите на **аватар профиля** в правом верхнем углу.
2. Пролистайте страницу учётной записи в самый низ и нажмите **Выйти** — выход произойдёт *только* из App Store; iCloud, Фото, Заметки, Связка ключей, «Локатор» и iMessage останутся привязанными к вашему основному аккаунту.
3. Авторизуйтесь под вторым зарубежным Apple ID (регион **Казахстан**, **Турция** или **США**), найдите и скачайте нужные приложения (`Happ`, `sing-box`, `Shadowrocket`, `Stash`, `Streisand`, `V2Box`, `v2RayTun`), после чего выйдите в App Store и вернитесь в свой основной российский Apple ID.

> [!NOTE]
> **Нюансы оплаты платных приложений (`Shadowrocket` ~$2.99 и `Stash`):**  
> - С апреля 2026 года оплата со счёта мобильных операторов РФ недоступна, а карты российских банков не принимаются.  
> - Для покупки `Shadowrocket` (ради нативного `.conf` со скриптом `gemini-auto.js` и SmartDNS) или `Stash` потребуется либо иностранная банковская карта страны аккаунта, либо подарочный сертификат **Apple Gift Card** того же региона (например, в USD для US-аккаунта или в TRY для Турции).  
> - Если зарубежной оплаты нет, используйте бесплатные **Happ** или **sing-box (SFI)** — они поддерживают весь Protocol Stack `vpn-installer` без покупок.

#### Какие ссылки передаёт `sub-server.py` клиентам Уровня 2

- **Happ (`Happ/...`, `?happ=1`):** получает Base64-список URI (`VLESS Reality` с отпечатком `fp=firefox`, `Hysteria 2`), а также HTTP-заголовки `Routing` и `Routing-Enable: true` со встроенным JSON-правилом обхода РФ (`happ://routing/onadd/...`, включая `captive.apple.com` и `push.apple.com` в `DirectSites`).
- **Shadowrocket (`/sub/shadowrocket/<token>` или `shadowrocket://config/add/...`):** получает `.conf` профиль (`build_shadowrocket_conf()`) с `Auto-Fastest`, `Fallback`, `skip-proxy` для Apple, правилами `RUSSIA.list` / `GEOIP,RU,DIRECT` и скриптом `gemini-auto.js` с эндпоинта `/sub/scripts/gemini-auto.js`.
- **sing-box (`SFI/...` или `?format=sfi`):** получает облегчённый iOS-конфиг (см. раздел [2.1](#21-лимит-памяти-ios-nepackettunnelprovider-и-профили-ios-sfi-vs-macos-sfm-vs-default)).
- **Stash (`Stash/...` или `?format=stash`):** получает Clash YAML (`build_clash_yaml()`).
- **Streisand / V2Box / v2RayTun / FoXray:** распознаются по `User-Agent` в `resolve_client_profile()` и получают Base64-подписку с заголовками `Profile-Title` и `Profile-Update-Interval: 24`. Внутри этих приложений нужно один раз включить встроенное правило обхода РФ (`Bypass Russia` / `geosite:ru` + `geoip:ru` -> `Direct`), если не используется формат Clash/sing-box.

---

### 1.4. Уровень 3 — macOS (без ограничений App Store)

На macOS приложения устанавливаются напрямую в обход App Store — через `.dmg`-образы из официальных репозиториев GitHub или через менеджер пакетов Homebrew (`brew`), поэтому региональные блокировки App Store здесь не действуют:

- **Clash Verge Rev / Mihomo Party / Clash Mi:** десктопные клиенты на ядре `mihomo` с визуальным управлением `AUTO-FASTEST`, графиками трафика и простым импортом Clash YAML.
- **sing-box (`SFM`) / `sing-box` CLI:** официальный клиент macOS (`SFM` — Standalone/App Store DMG) и CLI-бинарник (`brew install sing-box`). Поддерживает профили `?format=sfm` с системным TUN и встроенным Web Dashboard (`metacubexd`).
- **Hiddify / Happ Desktop:** кроссплатформенные клиенты (`.dmg` / Homebrew) для пользователей, которым нужен минималистичный интерфейс по ссылке Subscription.
- **iOS-приложения на Apple Silicon (M1–M4):** при желании на Mac с процессорами Apple Silicon можно запускать iPad/iOS-версии клиентов (при установке через зарубежный Apple ID или TestFlight), но нативные macOS-сборки (`SFM`, `Clash Verge Rev`, `Mihomo Party`) предпочтительнее: они корректно интегрируются со штатной маршрутизацией macOS без жёстких ограничений мобильного `NEPacketTunnelProvider`.

---

## 2. Техническая анатомия правильных конфигов для Apple

```mermaid
flowchart LR
    REQ["Запрос Subscription\n(User-Agent / ?format=...)"] --> RES["resolve_client_profile()"]
    RES -->|"SFI/ или ?format=sfi"| SFI["sing-box profile='ios'\nstack: system, mtu: 4064\nclash_api: выкл по умолч."]
    RES -->|"SFM/ или ?format=sfm"| SFM["sing-box profile='macos'\nstack: system, mtu: 4064\nclash_api: 127.0.0.1:9090"]
    RES -->|"Karing/, Stash/, ClashMi/"| CLASH["build_clash_yaml()\ngeox-url + .mrs + nameserver-policy"]
    RES -->|"Happ/, Streisand/, V2Box/, v2RayTun/"| B64["Base64 URI + заголовки\nProfile-Title + Routing"]
    SFI & CLASH -->|"/sub/geo/<filename>"| GEO["Локальный кэш geo-cache/\n(TTL 24ч + 302 CDN fallback)"]
```

### 2.1. Лимит памяти iOS `NEPacketTunnelProvider` и профили `ios` (`SFI`) vs `macos` (`SFM`) vs `default`

В iOS/iPadOS любой VPN-клиент работает внутри изолированного сетевого расширения **NetworkExtension (`NEPacketTunnelProvider`)**. Операционная система накладывает на этот процесс строгий лимит оперативной памяти **Jetsam** — порядка **15–50 МБ** (в зависимости от модели устройства и версии iOS). При превышении потолка ядро ОС немедленно завершает процесс туннеля (`Jetsam kill`), что пользователь видит как внезапное пропадание значка VPN при открытии «тяжёлых» сайтов или обновлении баз правил.

Чтобы `sing-box` стабильно работал на iPhone и iPad, `resolve_client_profile()` в `scripts/sub-server.py` разделяет три профиля генерации в `build_singbox_json()`:

| Параметр `build_singbox_json()` | `profile="ios"` (`SFI/` или `?format=sfi`) | `profile="macos"` (`SFM/` или `?format=sfm`) | `profile="default"` (Linux / Android / Windows) | Зачем это сделано |
| :--- | :--- | :--- | :--- | :--- |
| **`tun.interface_name`** | Опущено | Опущено | `"sing-tun"` | Apple NetworkExtension сам выделяет интерфейс `utunN`; жёсткий `sing-tun` вызывает сбой запуска TUN на iOS/macOS. |
| **`tun.stack`** | `"system"` | `"system"` | По умолчанию (`mixed`/`gvisor`) | Системный стек ядра XNU (`system`) не дублирует userland TCP/IP-буферы в RAM, резко снижая потребление памяти. |
| **`tun.mtu`** | `4064` | `4064` | Не задан | Крупный внутренний MTU TUN на Apple уменьшает число системных вызовов чтения/записи пакетов в `NEPacketTunnelProvider`. |
| **`tun.strict_route`** | `true` | `true` | `false` | Исключает утечку трафика мимо туннеля и петли маршрутизации в таблице XNU (при сохранении `ip_is_private` -> `direct`). |
| **`tun.platform.http_proxy`** | `127.0.0.1:20808` | `127.0.0.1:20808` | Отсутствует | Экспортирует локальный `mixed-in` (`127.0.0.1:20808`) в системный прокси Apple для CFNetwork/App Store и фоновых служб. |
| **`log.level`** | `"warn"` | `"warn"` | `"info"` | Сокращает количество строк лога и аллокаций памяти при высокой нагрузке. |
| **`experimental.cache_file`** | `enabled: true`, `store_rdrc: true` | `enabled: true`, `store_rdrc: true` | Не задан | Кэш маршрутизации и RDRC (`store_rdrc`) ускоряет переподключение и снижает нагрузку на CPU/RAM. |
| **`experimental.clash_api`** | **Выключен** (включается только через `?lan=1` или `?api=1`) | **Включён** (`127.0.0.1:9090`, `metacubexd`) | **Включён** (`127.0.0.1:9090`, `metacubexd`) | Скачивание архива Web Dashboard (`metacubexd`) и удержание сокетов/логов Remote Management на iOS вызывают Jetsam crash. |

> [!TIP]
> **Временная диагностика на iPhone через Web Dashboard:**  
> Если нужно отладить маршруты с iPhone, добавьте к ссылке Subscription параметр `?lan=1` (или `?remote=1`, опционально `?api_port=9095`) либо `?api=1`. Тогда `build_singbox_json()` явно включит `clash_api` (с секретом `get_clash_api_secret(user)`) даже для `profile="ios"`, а при `?lan=1` откроет контроллер на `0.0.0.0:9090`, чтобы подключиться к `http://<IP-телефона>:9090/ui` с компьютера в той же Wi-Fi сети. После отладки верните обычную ссылку без `?lan=1`.

---

### 2.2. Clash / Mihomo YAML: `geodata-mode`, `geox-url`, бинарные `.mrs` и `nameserver-policy`

Многие мобильные клиенты семейства Clash/Mihomo (`Stash`, `Clash Mi`, `Karing`) при импорте стандартных конфигов без блока `geox-url` падают с ошибкой **«нет прямой ссылки для базы geoip»** (или аналогичной ошибкой загрузки GeoIP/GeoSite). Это происходит потому, что ядро `mihomo` в режиме `geodata-mode: true` пытается самостоятельно скачать `geoip.dat`, `geosite.dat` и `country.mmdb`, а без явных URL обращается к пустым или заблокированным в РФ дефолтам.

В `build_clash_yaml()` (`scripts/sub-server.py`) эта проблема устранена тремя решениями:

1. **Явный `geodata-mode: true` + `geox-url` с `-lite` базами:**
   ```yaml
   geodata-mode: true
   geox-url:
     geoip: "https://<host>/sub/geo/geoip-lite.dat"
     geosite: "https://<host>/sub/geo/geosite.dat"
     mmdb: "https://<host>/sub/geo/country-lite.mmdb"
   ```
   Использование `geoip-lite.dat` и `country-lite.mmdb` вместо полных сборок экономит память на мобильных устройствах Apple.

2. **Бинарные `.mrs` `rule-providers` вместо текстовых списков:**
   ```yaml
   rule-providers:
     geosite-ru:
       type: http
       behavior: domain
       format: mrs
       url: "https://<host>/sub/geo/geosite-ru.mrs"
       path: ./ruleset/geosite-ru.mrs
       interval: 86400
     geoip-ru:
       type: http
       behavior: ipcidr
       format: mrs
       url: "https://<host>/sub/geo/geoip-ru.mrs"
       path: ./ruleset/geoip-ru.mrs
       interval: 86400
   ```
   В отличие от текстовых `.yaml`/`.list` наборов, скомпилированный бинарный формат `format: mrs` (источники MetaCubeX `category-ru.mrs` и `ru.mrs`) загружается за миллисекунды и занимает в разы меньше RAM в `NEPacketTunnelProvider`.

3. **Раздельный DNS (`Split-Upstream`) через `nameserver-policy` и `fake-ip-filter`:**
   ```yaml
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
   ```
   Все домены `.ru` и `.рф` (`+.xn--p1ai`) резолвятся через Яндекс DoH и исключаются из `fake-ip`, поэтому российские банки и CDN получают корректные ближайшие IP-адреса. Зарубежные домены резолвятся через Cloudflare/Quad9 DoH (либо в `sing-box` через `dns-remote` на AdGuard Home / `1.1.1.1` с `detour` в активный прокси и принудительным маршрутом для Google/AI-доменов из `FORCE_PROXY_DOMAIN_SUFFIXES`).

---

### 2.3. Самохостинг баз правил через `/sub/geo/<filename>`

На новом iPhone или iPad возникает проблема «курицы и яйца»: чтобы запустить туннель, клиенту (`sing-box SFI`, `Karing`, `Clash Mi`, `Stash`) нужно скачать `.srs`, `.mrs`, `.dat` или `.mmdb` базы правил, но в этот момент **VPN ещё выключен**, а `raw.githubusercontent.com` или сторонние CDN в РФ могут быть заблокированы или сильно замедлены оператором.

В `scripts/sub-server.py` реализован собственный эндпоинт `/sub/geo/<filename>`:

- **Поддерживаемые артефакты (`GEO_ASSET_SOURCES`):**
  - Для `sing-box`: `geosite-category-ru.srs`, `geoip-ru.srs`
  - Для Clash / Mihomo: `geosite-ru.mrs`, `geoip-ru.mrs`, `geoip-lite.dat`, `geosite.dat`, `country-lite.mmdb`
- **Автоматическая подстановка URL (`resolve_geo_asset_url()`):** если Subscription запрашивается по публичному домену/IP (не `127.0.0.1`, `localhost`, `::1`), все ссылки на базы правил в Sing-box JSON и Clash YAML автоматически указывают на `https://<host>/sub/geo/<filename>`.
- **Атомарный кэш и отказоустойчивость (`get_or_fetch_geo_asset()`):**
  - Файлы кэшируются в `<vpn_dir>/geo-cache/` с TTL `86400` секунд (24 часа).
  - Обновление скачивается во временный файл и атомарно подменяется через `os.replace()` (исключена отдача битого файла при параллельных запросах).
  - Если апстрим (`cdn.jsdelivr.net` / `github.com`) временно недоступен, отдаётся последний сохранённый кэш; если кэша ещё нет на диске — сервер возвращает `302 Found` с `Location` на CDN/GitHub fallback.

---

### 2.4. Обход системных сервисов Apple и устойчивость к троттлингу UDP на LTE

1. **Обход системных доменов Apple (`APPLE_BYPASS_DOMAINS` и `APPLE_BYPASS_DOMAIN_SUFFIXES`):**
   - `captive.apple.com` — системная проверка Captive Portal при подключении к публичным Wi-Fi сетям (отели, аэропорты, кафе).
   - `push.apple.com` (и поддомены `*.push.apple.com`) — Apple Push Notification service (APNs), отвечающий за доставку push-уведомлений в фоне.
   - Эти домены принудительно направлены в `direct` / `DIRECT` (и в `dns-direct` / `fake-ip-filter` / `skip-proxy` в Shadowrocket / `DirectSites` в Happ), чтобы push-уведомления не терялись при переключении соты и не создавали лишней нагрузки, а авторизация в публичном Wi-Fi проходила без отключения клиента.

2. **Устойчивость к троттлингу UDP на мобильном LTE в РФ:**
   - Мобильные операторы и ТСПУ в РФ периодически жёстко режут или ограничивают скорость UDP-трафика (`Hysteria 2`, `TUIC`), тогда как `VLESS Reality` поверх TCP/443 остаётся стабильным (и наоборот — на некоторых сетях `Hysteria 2` с обфускацией `salamander` даёт минимальный пинг).
   - Поэтому во всех генерируемых конфигурациях (`build_clash_yaml()`, `build_singbox_json()`, `build_shadowrocket_conf()`) настраивается автоматическая балансировка:
     - **`AUTO-FASTEST` (`url-test` / `proxy-auto`)**: проверяет задержку к `https://www.gstatic.com/generate_204` каждые `300` секунд (`5m`, `tolerance: 50`) по всем здоровым протоколам и Node (`VLESS Reality`, `Hysteria 2`, `TUIC`, `ShadowTLS`).
     - **`FALLBACK` (`type: fallback`)**: резервная группа автоматического переключения при полном отказе или потере пакетов текущего транспорта.
     - **Canary circuit-breaker фильтр:** если мониторинг доступности (`node_health`) пометил конкретный протокол на Node как `degraded`, `sub-server.py` исключает его из `AUTO-FASTEST`, но сохраняет в `FALLBACK` и ручном выборе `PROXY` (с fail-open защитой на случай деградации всех Node).

---

### 2.5. Нативный SmartDNS без VPN (`.mobileconfig` DoH)

Для сценариев, когда постоянно держать VPN включённым нежелательно (например, нужна только работа ИИ-платформ Gemini, AI Studio, ChatGPT, Claude без потери батареи на VPN-расширении), `sub-server.py` генерирует нативный профиль конфигурации Apple:

- **Эндпоинт:** `/sub/<token>/dns.mobileconfig` (или `?format=mobileconfig`, кнопка «Скачать профиль iOS/macOS (.mobileconfig)» в Web-панели Subscription).
- **Устройство (`build_dns_mobileconfig()`):** XML-профиль `com.apple.dnsSettings.managed` с типом `DNSProtocol: HTTPS` и `ServerURL: https://<host>/dns-query/<sub_token>`.
- **Установка на iPhone / iPad:** скачать `.mobileconfig` в Safari -> разрешить загрузку профиля -> открыть «Настройки» -> «Профиль загружен» (или «Основные» -> «VPN и управление устройством») -> установить профиль.
- **Установка на macOS:** открыть `.mobileconfig` двойным кликом -> «Системные настройки» -> «Профили» (или «Управление устройством») -> установить.
- **Поведение:** шифрует все системные DNS-запросы по DoH через наш Node (с Split-Upstream на Яндекс DNS для `.ru` и без ECS Control), разблокируя AI-сервисы без запуска `NEPacketTunnelProvider`. При включении обычного VPN-клиента (Karing, Happ, SFI) клиентские DNS-правила автоматически перехватывают запросы поверх системного DoH.

---

## 3. Чек-лист верификации на iPhone / iPad / Mac

После импорта Subscription (или установки `.mobileconfig`) проверьте работу по следующим пунктам:

- [ ] **Прямой выход трафика РФ (Bypass RU):**
  - Откройте `https://2ip.ru` или `https://yandex.ru/internet` — должен отображаться российский IP вашего домашнего Wi-Fi или мобильного оператора, а не IP зарубежного Node.
  - Проверьте вход в **Госуслуги**, **СберБанк**, **Т-Банк**, **Ozon** — сервисы открываются мгновенно, без бесконечной капчи и блокировок по иностранному ASN.
- [ ] **Заблокированные ресурсы и ИИ-платформы (Proxy + WARP Egress):**
  - Откройте YouTube (проверьте воспроизведение 1080p/4K видео), Instagram, X или `https://ifconfig.me` / `https://ipinfo.io` — определяется зарубежный IP Node.
  - Откройте ChatGPT, Claude, Google Gemini / AI Studio — сервисы загружаются без ошибок `403 Access Denied` и без регионального отказа «недоступно в вашей стране».
- [ ] **APNs Push-уведомления и Captive Portal:**
  - Заблокируйте экран iPhone на 2–3 минуты и отправьте тестовое сообщение / перевод в приложении с push-уведомлениями — уведомление приходит без задержки.
  - При подключении к публичному Wi-Fi с веб-авторизацией (кафе/отель/аэропорт) экран входа на `captive.apple.com` открывается автоматически без отключения VPN.
- [ ] **Отсутствие DNS-утечек:**
  - Откройте `https://www.dnsleaktest.com` (Extended Test) или `https://ipleak.net` — в списке DNS-резолверов для зарубежных запросов **не должно быть** серверов вашего российского интернет-провайдера (должны отображаться только Cloudflare / Quad9 / DoH-резолвер вашего Node).
- [ ] **Стабильность памяти на iOS и переключение Wi-Fi ↔ LTE:**
  - Пролистайте ленту с видео в YouTube/Instagram в течение 1–2 минут: значок VPN в статус-баре iPhone не должен мигать или пропадать (подтверждает отсутствие Jetsam crash в `NEPacketTunnelProvider`).
  - Переключите телефон с Wi-Fi на мобильный LTE: при дросселировании UDP оператором `AUTO-FASTEST` / `FALLBACK` должен перевести трафик на `VLESS Reality` (TCP) без ручного перезапуска туннеля.
- [ ] **Проверка на Mac (при использовании `SFM` / `Clash Verge Rev` / `Mihomo Party`):**
  - Убедитесь, что режим TUN включён и работает не только браузер, но и терминал (`curl -s https://ipinfo.io/country` возвращает страну зарубежного Node, а `curl -s https://2ip.ru` / локальный резолв `.ru` идёт напрямую).
