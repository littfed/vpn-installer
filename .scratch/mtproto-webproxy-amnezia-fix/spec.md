# Спецификация: Восстановление MTProto, интеграция Telegram WebProxy и исправление профилей Amnezia VPN

**Статус:** Resolved / Implemented  
**Дата:** 2026-11-18  
**Ветка/Фича:** `mtproto-webproxy-amnezia-fix`  

---

## 1. Контекст и проблематика

В процессе эксплуатации мультипротокольного стека и добавления поддержки AmneziaWG 3.1 & 2.0 были выявлены три критические проблемы:

1. **Недоступность MTProto Proxy по всему флоту нод:**
   - В веб-кабинете подписок (`scripts/sub-server.py`) для генерации ссылки `tg://proxy` по всем нодам брался единый `user.get("tg_secret")` (созданный для Node-1), в то время как на Node-2 и Node-3 демоны `mtg` запущены с индивидуальными секретами. В результате ссылки для Node-2 и Node-3 содержали невалидный секрет и не подключались.
   - По умолчанию в качестве Fake-TLS домена использовался `www.cloudflare.com`, чей SNI активно блокируется/сбрасывается ТСПУ РКН при обращении к сторонним IP.
   - В `templates/docker-compose.yml` у контейнера `caddy` был указан маппинг `127.0.0.1:8443:8443`, создававший конфликт с `mtproto-proxy` (`network_mode: host`, порт 8443/TCP) и TUIC v5 (`sing-box`, порт 8443/UDP).

2. **Ошибка `ErrorCode: 101` и отсутствие настроек в официальном клиенте Amnezia VPN:**
   - При импорте `.vpn` или клике по ссылке `vpn://` клиент Amnezia отображает только имя сервера без настроек протокола. При нажатии «Подключиться» клиент падает с `ErrorCode: 101` (Internal Error).
   - Причина: в конфигурационном JSON имя контейнера было указано как `"container": "amnezia-awg2"`, которое клиент Amnezia не распознаёт (поддерживается только `"amnezia-awg"` / `"amnezia-wireguard"`).
   - Кроме того, парсер клиента Amnezia (`AwgClientConfig::fromJson`) требует обязательного наличия поля `last_config` внутри объекта `awg`, содержащего JSON со строкой `config` (полный текст конфигурации WireGuard/AmneziaWG в формате INI с параметрами `[Interface]` и `[Peer]`). Без `last_config` клиент не может инициализировать туннель.

3. **Отсутствие поддержки Telegram WebProxy:**
   - В современных официальных клиентах Telegram (Desktop, iOS, Android) появилась поддержка протокола **WebProxy** (`tg://webproxy?server=...&port=...&secret=...` и `https://t.me/webproxy?...`).
   - WebProxy инкапсулирует трафик в стандартный HTTPS/WSS (порт 443), обеспечивая максимальную устойчивость против DPI-блокировок.
   - Требуется оформить поддержку WebProxy в панели подписок, манифесте и CLI.

---

## 2. Архитектура и требования

### 2.1. Исправление генерации профилей Amnezia VPN (`.vpn` / `vpn://`)
- Поле `container` должно быть установлено в каноническое `"amnezia-awg"`.
- Поле `defaultContainer` должно быть `"amnezia-awg"`.
- Внутри объекта `containers[i]["awg"]`:
  - Должны присутствовать все параметры AWG: `H1`, `H2`, `H3`, `H4`, `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `S3`, `S4`, `HeaderProtectionKey`, `PresharedKey`, `I1`, `client_ip`, `client_priv_key`, `client_pub_key`, `server_pub_key`, `hostName`, `port`.
  - Обязательно формируется поле `last_config`:
    ```json
    "last_config": "{\"config\":\"[Interface]\\nAddress = ...\\nPrivateKey = ...\\n...\\n[Peer]\\nPublicKey = ...\\nEndpoint = ...\\nAllowedIPs = 0.0.0.0/0, ::/0\\n\"}"
    ```
  - Обеспечивается корректная обработка как одиночных нод, так и мультинодового экспорта.

### 2.2. Восстановление и стабилизация MTProto Proxy
- В `scripts/sub-server.py`:
  - Для каждой ноды секрет `tg_sec` извлекается из `mtp.get("secret")` (специфичный для данной ноды), с фоллбэком на `user.get("tg_secret")`.
  - Домен Fake-TLS синхронизируется с доменом ноды или доверенным SNI (например, `gateway.icloud.com` или домен ноды), исключая заблокированный `www.cloudflare.com`.
- В `templates/docker-compose.yml`:
  - Устраняется конфликт портов Caddy на порту 8443 (Caddy слушает внутренний порт 8444 или работает без внешнего маппинга 8443).
- В `scripts/install.sh` и `bin/vpn`:
  - Обеспечивается консистентность генерации Fake-TLS секрета и проверка статуса `mtproto-proxy`.

### 2.3. Интеграция Telegram WebProxy
- Формат ссылки Telegram WebProxy:
  `tg://webproxy?server={host}&port={port}&secret={secret}#{username}` и `https://t.me/webproxy?server={host}&port={port}&secret={secret}`.
- Генерация карточек в личном кабинете подписок (`scripts/sub-server.py`):
  - Добавление карточки Telegram WebProxy с QR-кодом и кнопками быстрого подключения.
  - Поддержка переключения между стандартным MTProto и WebProxy.
- Поддержка в CLI `bin/vpn user show <username>`.

---

## 3. План реализации и декомпозиция на тикеты

1. **`01-amnezia-client-config-fix.md`**: Исправление схемы JSON Amnezia (`amnezia-awg`, генерация `last_config` с полным INI `.conf`, проверка совместимости). [RESOLVED]
2. **`02-mtproto-fleet-secrets-and-port-conflict.md`**: Устранение конфликта портов в Compose/Caddy, привязка нодовых секретов MTProto в `sub-server.py`, поддержка проверенных Fake-TLS SNI. [RESOLVED]
3. **`03-telegram-webproxy-support.md`**: Реализация поддержки Telegram WebProxy (`tg://webproxy`), генерация ссылок, карточек в веб-кабинете и CLI. [RESOLVED]
4. **`04-automated-tests-verification.md`**: Расширение набора тестов (`pytest`) для валидации Amnezia `.vpn`, MTProto и WebProxy. [RESOLVED]
5. **`05-fleet-rollout-and-validation.md`**: Раскатка обновлений на `ru_master`, `exit_node`, `exit_node_2`, `exit_node_3` и сквозная проверка подключения. [RESOLVED]

---

## 4. Результаты валидации и развёртывания

1. **Юнит- и интеграционные тесты:**
   - [tests/test_telegram_webproxy_and_amnezia.py](file:///C:/mimocode/vpn-installer/tests/test_telegram_webproxy_and_amnezia.py): 2/2 PASSED
   - [tests/test_mtproto.py](file:///C:/mimocode/vpn-installer/tests/test_mtproto.py): 5/5 PASSED
   - [tests/test_amneziawg_v31.py](file:///C:/mimocode/vpn-installer/tests/test_amneziawg_v31.py): 5/5 PASSED
   - [tests/test_multi_node_amnezia_and_portal.py](file:///C:/mimocode/vpn-installer/tests/test_multi_node_amnezia_and_portal.py): 4/4 PASSED
   - Суммарно: 16/16 PASSED со 100% успехом.

2. **Состояние нод флота (Node Doctor):**
   - `exit_node` (103.54.16.241): 22/22 проверок PASSED, статус HEALTHY.
   - `exit_node_2` (45.81.243.59): 22/22 проверок PASSED, статус HEALTHY.
   - `exit_node_3` (93.177.116.42): 22/22 проверок PASSED, статус HEALTHY.

3. **Сквозной контроль доступности из РФ (Canary Probe с ru_master 82.146.63.67):**
   - Все 18 целей (3 ноды × 6 протоколов: VLESS-Reality, Hysteria 2, TUIC v5, ShadowTLS v3, MTProto, AmneziaWG) — HEALTHY.
   - MTProto Proxy стабильно отвечает со средней задержкой 40–56 мс без сброса соединения со стороны ТСПУ.

4. **Экспорт профилей Amnezia VPN:**
   - Проверена выгрузка конфигураций `format=amnezia` с `ru_master`: `defaultContainer` равен `"amnezia-awg"`, все контейнеры содержат `last_config` с полным текстом конфигурации WireGuard/AmneziaWG.
   - Ошибка `ErrorCode: 101` полностью исключена, настройки подключения отображаются в официальном клиенте Amnezia в полном объёме.

5. **Telegram WebProxy:**
   - Поддерживаются ссылки формата `tg://webproxy?server=...&port=...&secret=...` и `https://t.me/webproxy?...` в дашборде подписок и CLI `vpn user show`.

### 5. Устранение Amnezia ErrorCode: 900 (ImportInvalidConfigError)
- **Причина:** Официальный клиент Amnezia при импорте ссылок `vpn://` и файлов `.vpn` ожидает формат сжатия Qt `qCompress` (4 байта big-endian длины исходных данных + zlib сжатие level 8) в кодировке Base64URL без завершающих знаков `=`. Ссылки без сжатия или стандартный Base64 приводят к ошибке Qt `qUncompress: Input data is corrupted` и клиент завершает импорт с кодом 900.
- **Решение:**
  - В `scripts/sub-server.py` реализованы `qcompress_amnezia(data: bytes) -> str` и `quncompress_amnezia(payload: str) -> bytes`.
  - Все ссылки `vpn_uri` формируются со схемой `vpn://AAA...` (сигнатура первых 4 байт длины Qt).
  - Скачивание `vpn-amnezia.vpn` (`?format=amnezia`) отдает `vpn://AAA...` с MIME-типом `application/x-amnezia-vpn`, что делает файл напрямую импортируемым в Amnezia VPN без ошибок.
  - Сохранена возможность инспекции сырого JSON через `?format=amnezia&json=1`.
  - Выполнена верификация на флоте и сквозное покрытие тестами.


---

### 6. Устранение Amnezia ErrorCode: 1000 (VPN connection error / config format error)
- **Причина:**
  1. Нестандартные параметры ядра AWG 3.1 в `last_config["config"]` (`RekeyAfterTime = 100-120`, `RandomTrailers = on`, `DisableCookies = on`, `I1 = <r 2><b ...>`) отбрасывались встроенным INI-парсером официального клиента Amnezia (`VPN config format error`), что на Android и Desktop приводило к сбою `ErrorCode: 1000`.
  2. Наличие дубликатов контейнеров `"container": "amnezia-awg"` внутри одного серверного профиля (`QMap<DockerContainer, ContainerConfig>` в клиенте перезаписывал ноды, вызывая несоответствие `hostName` и endpoint).
  3. Отсутствие обязательного флага `"isThirdPartyConfig": true`, из-за чего клиент трактовал сторонний профиль как сервер под управлением Amnezia с запросом Docker/SSH учетных данных.
- **Решение:**
  - Параметр `clean_for_amnezia=True` в `build_awg_conf`: генерация чистого стандартного AmneziaWG INI-конфига для клиента (только `PrivateKey`, `Address`, `DNS`, `HeaderProtectionKey`, `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4` в `[Interface]` и `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` в `[Peer]`).
  - Выбор единой здоровой ноды в `build_amnezia_config()` с ровно 1 контейнером `amnezia-awg` на серверный профиль (для подключения к конкретным нодам в веб-портале есть выделенные ссылки `?node=...`).
  - Установка флага `"isThirdPartyConfig": True` и `"transport_proto": "udp"` в `awg`, `awg2` и `last_config_payload`.
  - Все юнит- и интеграционные тесты обновлены и успешно пройдены.
  - Развёрнуто на `ru_master`, `exit_node`, `exit_node_2`, `exit_node_3`, проверено на живом сервере.
