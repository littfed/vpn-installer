# Спецификация: Self-Hosted AdGuard Home, DoH Egress и Split-DNS

## 1. Контекст и цели
При работе под надзором ТСПУ стандартный DNS на UDP 53 уязвим к пассивному спуфингу (DNS poisoning) и перехвату. Популярные зарубежные DoH/DoT резолверы подвергаются троттлингу со стороны РКН, а передача реальной подсети пользователя (ECS) вызывает геоблокировку на зарубежных ИИ-сервисах (OpenAI, Claude). При этом домены `.ru`/`.рф` требуют быстрых отечественных DNS для корректной маршрутизации к CDN РФ и валидации сертификатов НУЦ Минцифры.

Цель: Интегрировать легковесный контейнер **AdGuard Home** в стек `vpn-installer` в закрытом контуре (порты 53 и 3000 локально, DoH наружу через Caddy и Reality fallback), настроить Split-Upstream, подавление ECS, фильтрацию рекламы и автоматизировать управление через CLI `vpn adguard` и диагностику `vpn doctor`.

## 2. Архитектура решения

### 2.1. Контейнер и конфигурация AdGuard Home
- Образ: `adguard/adguardhome:latest` в `docker-compose.yml`.
- Директории данных: `./adguard/work` и `./adguard/conf` (шаблон `templates/AdGuardHome.yaml.template`).
- Сеть:
  - Порт 53 (UDP/TCP) слушает `127.0.0.1:53` и `10.16.0.1:53` (WireGuard/AmneziaWG gateway).
  - Web UI слушает `127.0.0.1:3000`.
  - Внутренний DoH HTTP эндпоинт слушает `127.0.0.1:3053` или `127.0.0.1:3000/dns-query`.
- Конфигурация апстримов:
  - `[/ru/]77.88.8.8`
  - `[/su/]77.88.8.8`
  - `[/xn--p1ai/]77.88.8.8`
  - `[/gosuslugi.ru/]77.88.8.8`
  - `[/sberbank.ru/]77.88.8.8`
  - `tls://dns9.quad9.net`
  - `https://1.1.1.1/dns-query`
- Безопасность и оптимизация:
  - `edns_client_subnet: false`
  - `dnssec: true`
  - `cache_optimistic: true`
  - Преднастроенные фильтры: AdGuard DNS filter + RU AdList + защита от вредоносного ПО.

### 2.2. Caddy Reverse Proxy & Reality Fallback
- В `Caddyfile` добавляется роут:
  ```caddy
  reverse_proxy /dns-query* 127.0.0.1:3000
  reverse_proxy /adguard/* 127.0.0.1:3000
  ```
- DoH на 443 порту за Reality обрабатывается через Reality fallback на Caddy (8443) без прямого открытия порта.

### 2.3. Интеграция с Sing-box и AmneziaWG
- Серверный Sing-box: `templates/config.json.template` использует `127.0.0.1:53` как основной DNS-резолвер.
- AmneziaWG: Клиентские конфиги (`sub-server.py` и `user-sync.sh`) прописывают `DNS = 10.16.0.1, 77.88.8.8`.
- Клиентские подписки Sing-box (`sub-server.py`): маршрутизируют DNS-запросы в DoH ноды по туннелю.

### 2.4. Инсталлятор и CLI
- `scripts/install.sh --enable-adguard`:
  - Генерирует случайный пароль для пользователя `admin` с хешированием bcrypt.
  - Рендерит `AdGuardHome.yaml` из шаблона.
  - Сохраняет учетные данные в `manifest.json`.
- `bin/vpn adguard`:
  - `vpn adguard` / `vpn adguard url`: вывод статуса, ссылки на Web UI и пароля.
  - `vpn adguard status`: вывод количества заблокированных запросов и состояния апстримов.
  - `vpn adguard restart`: перезапуск контейнера `adguardhome`.
- `scripts/doctor.py`:
  - Проверка статуса контейнера `adguardhome`.
  - Проверка отклика 53 порта (UDP) на `127.0.0.1` и `10.16.0.1`.
  - Проверка DoH эндпоинта на Caddy.

## 3. План тестирования
- Автоматизированные unit/integration тесты (`pytest`):
  - Проверка рендеринга шаблона `AdGuardHome.yaml.template` с split-upstream и `edns_client_subnet: false`.
  - Проверка добавления сервиса `adguardhome` в `docker-compose.yml`.
  - Проверка роутов `/dns-query` и `/adguard/*` в `Caddyfile`.
  - Проверка генерации манифеста и пароля при `--enable-adguard`.
  - Проверка команд CLI `vpn adguard`.
  - Проверка расширенной диагностики в `vpn doctor`.
