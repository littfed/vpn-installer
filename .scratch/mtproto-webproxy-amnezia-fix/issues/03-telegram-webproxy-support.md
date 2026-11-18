# 03: Интеграция поддержки Telegram WebProxy

**Status:** resolved  
**Type:** task  
**Feature:** mtproto-webproxy-amnezia-fix  
**Blocked by:** 02  

## Описание
В современных официальных клиентах Telegram (Desktop, iOS, Android) появилась встроенная поддержка Telegram WebProxy (`tg://webproxy` и `https://t.me/webproxy`), использующего инкапсуляцию трафика Telegram в HTTPS/WebSocket поверх стандартного порта 443. Необходимо реализовать экспорт ссылок Telegram WebProxy и интеграцию в кабинет подписок и CLI.

## Критерии приёмки
1. В `scripts/sub-server.py` реализована генерация URI `tg://webproxy?server={host}&port={port}&secret={secret}#{username}` и веб-ссылки `https://t.me/webproxy?...`.
2. В веб-кабинете подписок оформлена отдельная карточка для Telegram WebProxy с QR-кодом, описанием и кнопкой быстрого подключения в клиент.
3. В CLI `bin/vpn user show <username>` выводятся реквизиты и ссылки как для классического MTProto Proxy, так и для Telegram WebProxy.
4. Ссылки поддерживают мультинодовый режим для всех активных нод пула.

## Answer
1. В [scripts/sub-server.py](file:///C:/mimocode/vpn-installer/scripts/sub-server.py) добавлена генерация Telegram WebProxy:
   - Deep link: `tg://webproxy?server={host}&port={port}&secret={node_tg_sec}#{username}`
   - Web link: `https://t.me/webproxy?server={host}&port={port}&secret={node_tg_sec}`
   - Функция `render_proto_card` расширена поддержкой ссылок `web_url` (кнопка «🌐 Ссылка t.me») и специальной кнопки быстрого перехода «✈️ В Telegram».
   - В дашборде личного кабинета подписок выводятся отдельные карточки для каждой активной ноды пула как для классического MTProto Proxy, так и для Telegram WebProxy.
2. В [bin/vpn](file:///C:/mimocode/vpn-installer/bin/vpn) в команду `vpn user show <username>` добавлен вывод блока `--- Telegram WebProxy ---` и соответствующего терминального QR-кода при флаге `--qr`.
3. В тесты [tests/test_mtproto.py](file:///C:/mimocode/vpn-installer/tests/test_mtproto.py) добавлена проверка наличия Telegram WebProxy и ссылки `tg://webproxy?` в выводе `vpn user show`.
