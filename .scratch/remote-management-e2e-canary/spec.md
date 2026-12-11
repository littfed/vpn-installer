# Спецификация: Синтетический E2E-тестер задержек через Remote Management (Clash API)

## 1. Контекст и цели
В ADR-0009 была реализована интеграция `experimental.clash_api` в конфигурации Sing-box, предоставляющая RESTful API для инспекции сокетов, переключения прокси-групп и прямого замера сетевой задержки ядра (`/proxies/{name}/delay`).
Текущий `canary-probe.py` выполняет замеры запуском отдельных процессов sing-box с `curl --proxy` для каждого протокола по отдельности, что создает накладные расходы и не использует встроенный URL Delay Test ядра.

**Цель:** Реализовать высокоточный синтетический E2E-тестер задержек нод на базе Sing-box Remote Management API:
1. Запуск эфемерного микро-клиента Sing-box с `experimental.clash_api` на динамическом порту со всеми нодами из `nodes.json`.
2. Multi-Target замер RTT для каждого протокола:
   - `https://www.google.com/generate_204` (проверка пробития блокировок)
   - `https://api.telegram.org` (проверка доступности Telegram-инфраструктуры)
   - Расчет среднего RTT (`average_delay_ms`).
3. Автоматическое обновление реестра здоровья `node-health.json` с Circuit Breaker (healthy / degraded).
4. Интеграция в периодический `vpn-canary.timer` (каждые 15 минут) и поддержка ручной команды `vpn test remote` (или `vpn node test --remote`).

---

## 2. Архитектура решения

### 2.1. Эфемерный runner с Clash API
- Функция `run_remote_api_probe(nodes, user, timeout=5000)`:
  - Выделяет свободный TCP-порт `controller_port`.
  - Генерирует одноразовый секретный токен `api_secret`.
  - Формирует легковесный Sing-box JSON:
    - `experimental.clash_api.external_controller = "127.0.0.1:<controller_port>"`
    - `experimental.clash_api.secret = api_secret`
    - `outbounds`: все доступные протоколы всех нод (VLESS Reality, Hysteria 2, TUIC, AWG).
  - Запускает процесс Sing-box.
  - Ожидает открытия порта API (функция `wait_port_open`).

### 2.2. Замер задержек Multi-Target
Для каждого outbound-тега:
- Запрос 1:
  `GET http://127.0.0.1:<port>/proxies/<tag>/delay?url=https%3A%2F%2Fwww.google.com%2Fgenerate_204&timeout=5000`
- Запрос 2:
  `GET http://127.0.0.1:<port>/proxies/<tag>/delay?url=https%3A%2F%2Fapi.telegram.org&timeout=5000`
- Заголовок: `Authorization: Bearer <api_secret>`
- Ответ: `{"delay": 84}` (в миллисекундах) или HTTP 4xx/5xx / таймаут.
- Расчет:
  - Если оба успешны: `(delay_google + delay_tg) / 2`.
  - Если один упал: фиксация ошибки или деградации протокола.

### 2.3. Запись в реестр здоровья (`node-health.json`) и Circuit Breaker
Метрики записываются в `node-health.json`:
- `latency_ms`: средняя задержка.
- `targets`: `{"google_ms": X, "telegram_ms": Y}`.
- `status`: `healthy` / `degraded` / `down`.

#### Настройки фильтрации подписок (Circuit Breaker Safeguards):
- Опция в `.env` / `manifest.json`: `CANARY_CIRCUIT_BREAKER_FILTER=0` (по умолчанию `0` — выключено для предотвращения случайного отключения всех протоколов из-за транзитных сбоев сети).
- Защита от полного отключения (Fail-Open): Если включена фильтрация, но ВСЕ протоколы ноды помечены как `down`/`degraded`, система принудительно игнорирует фильтр и возвращает все протоколы, чтобы клиенты не остались без конфигурации.
- Защитный порог: протокол скрывается только при 3 последовательных неудачных замерах (100% loss к обоим таргетам).

### 2.4. CLI-интеграция и Таймер
- CLI команда: `vpn test remote` (вызывает `python3 scripts/canary-probe.py --mode=remote`).
- `vpn-canary.service` на `ru_master` запускает тесты раз в 15 минут.
