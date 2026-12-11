---
name: singbox-mtproto-node-ops
description: >-
  Runbooks, troubleshooting procedures, and testing commands for provisioning,
  configuring, and verifying sing-box (VLESS Reality, Hysteria 2, WARP egress)
  and MTProto (amnezia-telemt) on remote nodes, and integrating them into the
  master subscription fleet.
  MANUAL ACTIVATION ONLY: Do NOT trigger this skill automatically.
  Activate ONLY when the user explicitly requests "singbox-mtproto-node-ops",
  "singbox-node-ops", or specifically instructs you to use this skill.
---

# Sing-box & MTProto Node Operations & Diagnostics

> **Режим работы:** Ручная активация (Manual / Opt-In Only). Не активируется автоматически без прямого указания пользователя.

Этот скилл содержит проверенные практикой регламенты для развертывания, конфигурации, диагностики и ввода в эксплуатацию выходных нод флота `vpn-installer`.

---

## 1. Чеклист добавления новой ноды в эксплуатацию

При получении реквизитов нового сервера (`IP`, `root`, `password` / `ssh-key`):

```mermaid
flowchart TD
    A["1. Вход и аудит окружения\n(ОС, Docker, открытые порты)"] --> B["2. Развертывание Sing-box\n(VLESS Reality + Hysteria 2 + WARP)"]
    B --> C["3. Развертывание MTProto\n(amnezia-telemt / mtg)"]
    C --> D["4. Локальное и трансграничное тестирование\n(L4 reachability, Reality, MTProto probe)"]
    D --> E["5. Атомарное добавление в реестр мастера\n(ru_master: /opt/vpn-installer/nodes.json)"]
    E --> F["6. Проверка выдачи в сервисе подписок\n(JSON, Sing-box, Telegram data)"]
```

---

## 2. Безопасное удаленное исполнение (Paramiko & SSH)

При написании скриптов автоматизации на Python для исключения зависаний:

1. **Всегда задавать таймауты соединения:**
   ```python
   client.connect(
       ip,
       username="root",
       password=pwd,
       timeout=10,
       banner_timeout=15,
       auth_timeout=10
   )
   ```
2. **Предотвращать зависание потоков ввода/вывода (дренирование):**
   ```python
   stdin, stdout, stderr = client.exec_command(cmd, timeout=30)
   stdin.channel.shutdown_write()  # Обязательно сигнализировать EOF для stdin
   out = stdout.read().decode('utf-8', errors='replace')
   err = stderr.read().decode('utf-8', errors='replace')
   ```
3. **Атомарная запись удаленных файлов:**
   Никогда не писать напрямую через `sftp.open(path, 'w')` в боевые реестры (это мгновенно обнуляет файл и ломает concurrent readers). Использовать:
   ```bash
   cat > /path/to/target.tmp && mv /path/to/target.tmp /path/to/target
   ```

---

## 3. Регламент настройки MTProto (`amnezia-telemt`)

### 3.1. Генерация FakeTLS секрета
Секрет FakeTLS состоит из префикса `ee` и hex-дампа домена маскировки:
```python
domain = "wb.ru"
secret = "ee" + domain.encode("latin-1").hex()
# Для wb.ru: ee743380af95b04100aae91bac52876a6977622e7275
```

### 3.2. Docker Compose сервис (`/opt/vpn-installer/docker-compose.yml`)
```yaml
services:
  amnezia-telemt:
    image: amneziavpn/amnezia-telemt:latest
    container_name: amnezia-telemt
    restart: always
    environment:
      - SECRET=ee743380af95b04100aae91bac52876a6977622e7275
      - PORT=8443
    ports:
      - "8443:8443"
```

### 3.3. Фиксация в `manifest.json` ноды
```json
{
  "mtproto": {
    "enabled": true,
    "port": 8443,
    "secret": "ee743380af95b04100aae91bac52876a6977622e7275",
    "domain": "wb.ru",
    "tag": "nl-node4-mtproto"
  }
}
```

---

## 4. Регламент проверки и тестирования (Verification Matrix)

### 4.1. Диагностика сетевой связности и блокировок ТСПУ
Если нода не работает у клиентов из РФ:
1. **Тест ICMP Ping из РФ:** Если ping есть, хост физически в сети.
2. **Тест TCP SYN на порт 443 и 8443 из РФ:**
   ```bash
   # Выполняется с ru_master (82.146.63.67):
   nc -zvw3 <NODE_IP> 443
   nc -zvw3 <NODE_IP> 8443
   ```
3. **Диагноз блокировки ТСПУ:**
   - Если с `ru_master` порт закрыт по таймауту (`Connection timed out`), но с европейского сервера открыт: **IP-адрес ноды внесен в черный список ТСПУ (TCP SYN blackhole)**.
   - Решение: Смена IP-адреса ноды в панели провайдера (FirstVDS/Clodo/Hetzner).

### 4.2. Автоматизированная проверка MTProto Handshake
Запустите вспомогательный скрипт:
```bash
python .agents/skills/singbox-mtproto-node-ops/scripts/probe_mtproto.py --host <NODE_IP> --port 8443 --domain wb.ru
```

### 4.3. Проверка Smart WARP и доступа к AI
На выходной ноде:
```bash
# Внешний IP дата-центра:
curl -s https://api.ipify.org
# Внешний IP через Cloudflare WARP (интерфейс warp-out в sing-box):
curl -s --socks5 127.0.0.1:10808 https://chatgpt.com/api/auth/csrf
```

---

## 5. Интеграция в реестр флота на `ru_master`

1. Сформировать блок новой ноды для `/opt/vpn-installer/nodes.json`.
2. Записать обновленный `nodes.json` атомарно на мастере (`82.146.63.67`).
3. Перезапустить сервис подписок:
   ```bash
   docker restart vpn-sub-server
   ```
4. Проверить ответ сервиса подписок:
   ```bash
   curl -s "https://zzz.littfed.ru/sub/<TOKEN>/tg?format=tg_data" | grep "<NODE_IP>"
   curl -s "https://zzz.littfed.ru/sub/<TOKEN>/sing-box" | jq '.outbounds | length'
   ```

---

## 6. Вспомогательные скрипты

- `scripts/probe_mtproto.py`: Проверка FakeTLS соединения с Telegram DC.
- `scripts/check_node_reality.py`: Диагностика доступности Reality и дифференциальный тест ТСПУ.
