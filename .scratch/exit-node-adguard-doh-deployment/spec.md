# Спецификация: Развертывание AdGuard Home, DoH и Split-DNS на Exit-ноде

## 1. Контекст и цели
В рамках ADR-0008 была разработана архитектура **Dual DNS Engine**:
1. Режим **AdGuard Home** (`--enable-adguard`): изолированный контейнер `adguard/adguardhome:latest`, Split-Upstream (домены РФ -> Yandex DNS `77.88.8.8`, зарубежные -> DoT Quad9 / Cloudflare DoH), подавление EDNS Client Subnet (ECS) для защиты от геоблокировок AI-сервисов (OpenAI, Claude), фильтрация рекламы и вредоносных доменов, reverse proxy DoH через Caddy на 443 порту за Reality.
2. Поддержка CLI-управления `vpn adguard [show|filtering <on|off>|status|restart]` и самодиагностики в `vpn doctor`.

**Цель:** Развернуть и верифицировать AdGuard Home с DoH на реальном зарубежном узле `exit_node` (`103.54.16.241`), проверить доступность порта 53, DoH-эндпоинта Caddy (`https://<exit-ip-or-domain>/dns-query`), работу веб-интерфейса и динамический переключатель фильтрации рекламы на лету.

---

## 2. Архитектура развертывания на Exit-ноде

### 2.1. Инвентарь целевого сервера
- **Сервер**: `exit_node`
- **IP**: `103.54.16.241`
- **Пользователь**: `root`
- **Роли**: `vpn_node`, `singbox_engine`, `vless_reality`, `hysteria2`, `mtproto`

### 2.2. План выполнения
1. **Синхронизация обновленных файлов**:
   - `bin/vpn` -> `/opt/vpn-installer/bin/vpn`
   - `scripts/install.sh` -> `/opt/vpn-installer/scripts/install.sh`
   - `scripts/doctor.py` -> `/opt/vpn-installer/scripts/doctor.py`
   - `scripts/baseline.sh` -> `/opt/vpn-installer/scripts/baseline.sh`
   - `scripts/firewall-setup.sh` -> `/opt/vpn-installer/scripts/firewall-setup.sh`
   - `templates/AdGuardHome.yaml.template` -> `/opt/vpn-installer/templates/AdGuardHome.yaml.template`
   - `templates/docker-compose.yml` -> `/opt/vpn-installer/docker-compose.yml` и `/opt/vpn-installer/templates/docker-compose.yml`
   - `templates/Caddyfile` -> `/opt/vpn-installer/templates/Caddyfile`
2. **Активация AdGuard Home через инсталлятор**:
   - Вызов `cd /opt/vpn-installer && bash scripts/install.sh --enable-adguard`.
   - Запуск контейнера `adguardhome` через docker compose.
   - Обновление `manifest.json` (секции `adguard` и `dns.engine: "adguard"`).
3. **Диагностика (`vpn doctor`)**:
   - Проверка отклика 53/UDP и 53/TCP на `127.0.0.1`.
   - Проверка контейнера `adguardhome` в `docker ps`.
4. **Live Smoke-тестирование DNS и фильтрации**:
   - Локальный DNS-запрос через `dig` / `nslookup` на `127.0.0.1:53` для проверки split-upstream.
   - Тестирование DoH-эндпоинта через Caddy (`/dns-query`).
   - Проверка команды `vpn adguard filtering off` и `vpn adguard filtering on`.
