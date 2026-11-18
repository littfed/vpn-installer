# 01: Исправление формата профилей Amnezia VPN (ErrorCode 101 и last_config)

**Status:** resolved  
**Type:** task  
**Feature:** mtproto-webproxy-amnezia-fix  

## Описание
В текущей реализации `scripts/sub-server.py` и `bin/vpn` генерируемый JSON для официального клиента Amnezia VPN (`.vpn` / `vpn://`) содержит `"container": "amnezia-awg2"` и не содержит обязательного поля `last_config`. Из-за этого официальный клиент Amnezia (v4/v5) не распознает настройки подключения, отображает пустое соединение и при попытке подключения возвращает `ErrorCode: 101`.

## Критерии приёмки
1. Контейнер AmneziaWG именуется как `"amnezia-awg"` (и `defaultContainer: "amnezia-awg"`).
2. В объекте `awg` формируется валидное поле `last_config`, содержащее строковый JSON с ключом `config`, в котором записан полный текст INI-конфигурации WireGuard/AmneziaWG (`[Interface]` и `[Peer]`).
3. Все параметры AWG 3.1 & 2.0 (`HeaderProtectionKey`, `H1-H4`, `Jc`, `Jmin`, `Jmax`, `S1-S4`, `I1`, `PresharedKey`) присутствуют как в самом объекте `awg`, так и в тексте конфигурации внутри `last_config`.
4. Сгенерированные файлы `.vpn` и base64-ссылки `vpn://` валидируются тестами и содержат корректные IP, порты и ключи клиентов и нод.

## Answer
- В [scripts/sub-server.py](file:///C:/mimocode/vpn-installer/scripts/sub-server.py) функция `build_amnezia_config` обновлена:
  1. `defaultContainer` установлен в канонический `"amnezia-awg"`.
  2. Для каждого контейнера установлены `"container": "amnezia-awg"` и дублирующий ключ `"awg2"` для гарантированной совместимости со всеми версиями клиента Amnezia.
  3. Внутри объекта `awg` динамически формируется `last_config` через вызов `build_awg_conf()`, содержащий валидный строковый JSON с полным текстом конфигурации (`[Interface]` со всеми параметрами AWG 3.1 & 2.0, и `[Peer]`). Это полностью устраняет падение клиента с `ErrorCode: 101` и обеспечивает корректное отображение параметров подключения.
- Обновлены тесты в [tests/test_amneziawg_v31.py](file:///C:/mimocode/vpn-installer/tests/test_amneziawg_v31.py) и [tests/test_multi_node_amnezia_and_portal.py](file:///C:/mimocode/vpn-installer/tests/test_multi_node_amnezia_and_portal.py). Все 9 тестов успешно пройдены (9 passed).
