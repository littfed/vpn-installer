# 04: Автоматизированные тесты для Amnezia .vpn, MTProto и Telegram WebProxy

**Status:** resolved  
**Type:** task  
**Feature:** mtproto-webproxy-amnezia-fix  
**Blocked by:** 03  

## Описание
Необходимо добавить модульные и интеграционные тесты для проверки корректности формирования профилей Amnezia VPN, ссылок MTProto и ссылок Telegram WebProxy.

## Критерии приёмки
1. Тесты проверяют, что экспортируемый `build_amnezia_config` содержит `defaultContainer: "amnezia-awg"`, контейнер `"container": "amnezia-awg"` и валидный `last_config` с полным текстом INI-файла.
2. Тесты проверяют, что мультинодовый экспорт MTProto в `sub-server.py` использует индивидуальные секреты нод.
3. Тесты проверяют корректность формирования ссылок `tg://webproxy` и `https://t.me/webproxy`.
4. Весь набор тестов (`pytest`) выполняется со статусом 100% PASSED без регрессий.

## Answer
1. Создан новый файл тестов [tests/test_telegram_webproxy_and_amnezia.py](file:///C:/mimocode/vpn-installer/tests/test_telegram_webproxy_and_amnezia.py):
   - `test_build_amnezia_config_last_config_structure`: валидирует структуру экспорта `.vpn` для официального клиента Amnezia, проверяет `"container": "amnezia-awg"` и десериализацию `last_config` с полным INI текстом `[Interface]` и `[Peer]`.
   - `test_multi_node_mtproto_and_webproxy_distinct_secrets`: проверяет изоляцию индивидуальных секретов нод в пуле (предотвращая отправку секрета Node-1 для Node-2 и Node-3), валидирует генерацию карточек `Telegram WebProxy` и корректность схем `tg://webproxy?` и `https://t.me/webproxy?`.
2. В процессе прогона тестов выявлена и устранена ошибка разрешения хоста в [scripts/sub-server.py](file:///C:/mimocode/vpn-installer/scripts/sub-server.py): добавлено чтение поля `node.get("ip")` во всех функциях форматирования профилей, что гарантирует подстановку реальных публичных IP адресов нод вместо фоллбэка `127.0.0.1`.
3. Все тесты выполнены успешно:
   - `tests/test_telegram_webproxy_and_amnezia.py`: 2 passed
   - `tests/test_mtproto.py`: 5 passed
   - `tests/test_amneziawg_v31.py`: 5 passed
   - `tests/test_multi_node_amnezia_and_portal.py`: 4 passed
