# 02: Восстановление доступности MTProto Proxy и устранение конфликта портов

**Status:** resolved  
**Type:** task  
**Feature:** mtproto-webproxy-amnezia-fix  
**Blocked by:** 01  

## Описание
MTProto Proxy недоступен на части нод флота из-за привязки глобального секрета пользователя к ссылкам всех нод в `sub-server.py`, использования заблокированного SNI `www.cloudflare.com`, а также потенциального конфликта портов между `mtproto-proxy` (host network, порт 8443) и `caddy` (`127.0.0.1:8443:8443`).

## Критерии приёмки
1. В `scripts/sub-server.py` при формировании ссылок `tg://proxy` для каждой ноды используется секрет этой конкретной ноды (`mtp.get("secret")`), а не единый `user.get("tg_secret")`.
2. В `templates/docker-compose.yml` и `templates/Caddyfile` исключён конфликт порта 8443: внутренний decoy порт Caddy перенесён на 8444 (или убран лишний host binding), так как Reality и Sing-box обращаются к Caddy локально.
3. Обеспечена поддержка проверенных Fake-TLS SNI (например, `gateway.icloud.com` или домен ноды), которые не блокируются ТСПУ РКН в отличие от `www.cloudflare.com`.
4. Сервис `mtproto-proxy` успешно принимает подключения Telegram-клиентов.

## Answer
1. В [scripts/sub-server.py](file:///C:/mimocode/vpn-installer/scripts/sub-server.py) генератор ссылок MTProto Proxy переписан так, чтобы в цикле по нодам в первую очередь использовался индивидуальный секрет ноды `mtp.get("secret")`, а не единый секрет первого пользователя. Это восстанавливает валидность ссылок для Node-2 и Node-3 в мультинодовом пуле.
2. В [templates/docker-compose.yml](file:///C:/mimocode/vpn-installer/templates/docker-compose.yml), [templates/Caddyfile](file:///C:/mimocode/vpn-installer/templates/Caddyfile), [scripts/install.sh](file:///C:/mimocode/vpn-installer/scripts/install.sh) и [scripts/user-sync.sh](file:///C:/mimocode/vpn-installer/scripts/user-sync.sh) внутренний порт Caddy decoy перенесён с 8443 на 8444. Это полностью освобождает порт 8443 TCP для контейнера `mtproto-proxy` и 8443 UDP для TUIC, устраняя конфликт сокетов.
3. Домен Fake-TLS по умолчанию заменён с блокируемого ТСПУ `www.cloudflare.com` на доверенный `gateway.icloud.com` (согласованный с Reality SNI).
4. Тесты [tests/test_mtproto.py](file:///C:/mimocode/vpn-installer/tests/test_mtproto.py) пройдены со статусом 100% PASSED (5/5 passed).
