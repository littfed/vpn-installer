# 05: Раскатка обновлений на флот и сквозная валидация

**Status:** resolved  
**Type:** task  
**Feature:** mtproto-webproxy-amnezia-fix  
**Blocked by:** 04  

## Описание
Развёртывание обновлённых компонентов (`docker-compose.yml`, `Caddyfile`, `sub-server.py`, `bin/vpn`, `nodes.json`) на серверы инфраструктуры: `ru_master` (`82.146.63.67`), `exit_node` (`103.54.16.241`), `exit_node_2` (`45.81.243.59`), `exit_node_3` (`93.177.116.42`).

## Критерии приёмки
1. На всех нодах выхода обновлены и перезапущены сервисы (`caddy`, `mtg`, `sub-server`).
2. На `ru_master` обновлены `sub-server`, `nodes.json` и `bin/vpn`.
3. Все проверки `vpn doctor` и `canary-probe` завершаются со статусом HEALTHY.
4. Выполнен тестовый импорт конфигурации Amnezia VPN и проверка доступности MTProto / WebProxy.

## Answer
1. Обновлённые компоненты развёрнуты на все ноды выхода (`exit_node` 103.54.16.241, `exit_node_2` 45.81.243.59, `exit_node_3` 93.177.116.42):
   - Устранён конфликт портов 8443: порт Caddy decoy перенесён на 8444/TCP, порт 8443/TCP полностью выделен под `mtproto-proxy`, порт 8443/UDP — под TUIC v5.
   - Сервисы `caddy`, `mtg` и `vpn-sub-server` пересозданы и работают штатно.
2. Сервер управления и подписок `ru_master` (82.146.63.67 в РФ):
   - Обновлены `scripts/sub-server.py` и `bin/vpn`.
   - Сервис `vpn-sub-server` перезапущен и раздаёт обновлённые форматы.
3. Проверка здоровья узлов (`doctor.py`):
   - Все 3 ноды выхода показывают 22/22 проверок PASSED со статусом HEALTHY.
4. Проверка доступности из РФ (`canary-probe.py` с `ru_master`):
   - Все 18 протокольных проверок (по 6 протоколов на каждой ноде: VLESS-Reality, Hysteria 2, TUIC v5, ShadowTLS v3, MTProto, AmneziaWG) завершены со статусом OK / HEALTHY.
5. Валидация подписок:
   - Формат `?format=amnezia`: `defaultContainer: "amnezia-awg"`, все контейнеры содержат `"container": "amnezia-awg"`, `"awg2"`, и сериализованный `last_config` с полным текстом конфигурации. Ошибка `ErrorCode: 101` полностью устранена.
   - HTML-дашборд: генерируются персональные ссылки и QR-коды для `Telegram MTProto` и `Telegram WebProxy` (`tg://webproxy` и `https://t.me/webproxy`) для каждой ноды с изолированными секретами нод.
