# Спецификация: Деплой на Master-сервер и Live-верификация Remote Management

## 1. Контекст и цели
В предыдущих итерациях в кодовую базу `vpn-installer` были внедрены:
1. **ADR-0008 (Dual DNS Engine)**: Поддержка AdGuard Home с DoH и runtime-переключателем `vpn adguard filtering on|off`, а также легковесного Sing-box Smart DNS.
2. **ADR-0009 (Sing-box Remote Management & Web Dashboard)**: Автоматическая генерация `experimental.clash_api` с детерминированным 16-значным токеном, автозагрузкой Metacubexd через туннель, параметрами `?lan=1` / `?api_port=XXXX` и карточкой отладки на веб-портале `/sub/<token>`.

Все 94 автоматизированных теста успешно пройдены локально, изменения зафиксированы в ветке `main` (коммит `944e758`).

**Цель:** Развернуть обновленную кодовую базу на центральном сервере флота (`ru_master` — `82.146.63.67`), перезапустить сервис подписок, провести валидацию состояния хоста через `vpn doctor` и выполнить live smoke-тестирование выдачи подписок (Sing-box JSON и Web UI Dashboard).

---

## 2. Архитектура и план развертывания

### 2.1. Инвентарь целевого сервера
- **Сервер**: `ru_master`
- **IP**: `82.146.63.67`
- **Пользователь**: `root`
- **Назначение**: Центральный реестр пользователей (`/opt/vpn-installer/users.json`), сервер подписок (`vpn-sub-server`), тестирование доступности нод флота из РФ.

### 2.2. Синхронизируемые файлы
Передаются по SFTP/SSH в `/opt/vpn-installer/`:
- `bin/vpn` (права `0755`) — обновленные команды CLI, включая `vpn adguard` и диагностику.
- `scripts/sub-server.py` (права `0755`) — генератор Sing-box JSON с Clash API и карточкой Web UI.
- `scripts/doctor.py` (права `0755`) — расширенные проверки DNS, сервисов и сертификатов.
- `scripts/fleet-manager.py` (права `0755`) — актуализированный менеджер нод.
- `templates/docker-compose.yml`, `templates/config.json.template`, `templates/Caddyfile`, `templates/AdGuardHome.yaml.template` (права `0644`).

### 2.3. Перезапуск сервисов
- Перезапуск службы `vpn-sub-server.service` (или docker-контейнера `sub-server` в зависимости от конфигурации хоста).
- Проверка статуса службы: `active (running)`.

### 2.4. Верификация и диагностика (`vpn doctor`)
- Запуск `/opt/vpn-installer/bin/vpn doctor` на удаленном сервере.
- Проверка: ядро IPv4 forwarding, Docker-сервисы, доступность локальных портов, синтаксическая корректность `manifest.json`.

### 2.5. Live Smoke-тестирование эндпоинтов
- Получение активного токена пользователя из `/opt/vpn-installer/users.json`.
- Запрос `GET /sub/<token>?format=singbox`:
  - Проверка наличия секции `experimental.clash_api`.
  - Проверка значения `external_controller` (`127.0.0.1:9090`).
  - Проверка наличия 16-значного детерминированного токена `secret`.
- Запрос `GET /sub/<token>?format=singbox&lan=1`:
  - Проверка переключения на `0.0.0.0:9090`.
- Запрос `GET /sub/<token>?format=html`:
  - Проверка наличия блока `🛠️ Отладка и тестирование (Sing-box Web Dashboard)`.
  - Проверка ссылки `http://127.0.0.1:9090/ui` и отображения токена.
