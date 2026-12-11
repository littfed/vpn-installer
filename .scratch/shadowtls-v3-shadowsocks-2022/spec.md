# Спецификация: ShadowTLS v3 поверх Shadowsocks-2022

## 1. Контекст и цели
В условиях жесткой фильтрации ТСПУ / РКН (блокировка протоколов WireGuard, OpenVPN, троттлинг QUIC/UDP для Hysteria 2, активное зондирование TLS-рукопожатий Reality) протокол **ShadowTLS v3** в связке с **Shadowsocks-2022** обеспечивает наивысшую устойчивость к детекции:
1. **Настоящее TLS 1.3 рукопожатие с доверенным SNI**: Сервер прозрачно проксирует входящие TLS-рукопожатия на легитимный внешний хост (`gateway.icloud.com`), пересылая любые неавторизованные сканирующие запросы цензоров на реальный сервер Apple.
2. **Challenge-Response авторизация (v3)**: Только клиенты, знающие предварительный пароль (`password`), проходят аутентификацию в расширении TLS и переводятся ядром на внутренний транспорт.
3. **Современный шифр Shadowsocks-2022**: Внутренний трафик шифруется алгоритмом `2022-blake3-aes-128-gcm`, защищенным от повторного воспроизведения пакетов (replay attacks).

**Цель:** Развернуть ShadowTLS v3 нативно внутри Sing-box 1.14.4 на TCP-порту 2083, интегрировать генерацию ключей в инсталлятор, обновить правила фаервола, самодиагностику `vpn doctor` и выдачу подписок (Sing-box, Clash.Meta, URI).

---

## 2. Архитектура решения

### 2.1. Конфигурация Sing-box (`templates/config.json.template`)
В конфигурацию Sing-box добавляются два связанных inbound-блока:
```json
{
  "type": "shadowtls",
  "tag": "shadowtls-in",
  "listen": "::",
  "listen_port": 2083,
  "version": 3,
  "password": "{{ SHADOWTLS_PASSWORD }}",
  "users": [
    {
      "password": "{{ SHADOWTLS_PASSWORD }}"
    }
  ],
  "handshake": {
    "server": "gateway.icloud.com",
    "server_port": 443
  },
  "strict_mode": true,
  "detour": "ss-in"
},
{
  "type": "shadowsocks",
  "tag": "ss-in",
  "listen": "127.0.0.1",
  "network": "tcp",
  "method": "2022-blake3-aes-128-gcm",
  "password": "{{ SS_2022_KEY }}",
  "multiplex": {
    "enabled": true
  }
}
```

### 2.2. Генерация секретов и сохранение в Manifest
В `scripts/install.sh`:
- Генерация пароля ShadowTLS: 16 байт base64/hex.
- Генерация ключа Shadowsocks 2022-blake3-aes-128-gcm: ровно 16 байт в формате base64 (стандарт AEAD-2022).
- Запись в `manifest.json`:
  ```json
  "shadowtls": {
    "enabled": true,
    "port": 2083,
    "version": 3,
    "decoy_sni": "gateway.icloud.com",
    "password": "...",
    "ss_method": "2022-blake3-aes-128-gcm",
    "ss_key": "..."
  }
  ```

### 2.3. Сеть и фаервол (`scripts/firewall-setup.sh`)
- Открытие порта `2083/tcp` во входящих правилах UFW/iptables.
- Защита от brute-force: rate-limit или стандартный доступ.

### 2.4. Самодиагностика (`scripts/doctor.py`)
- Проверка доступности порта `2083/tcp`.
- Проверка наличия секции ShadowTLS в активной конфигурации Sing-box.
- Тест TLS 1.3 хендшейка к порту 2083 с SNI `gateway.icloud.com` (демонстрация прозрачного ответа decoy).

### 2.5. Экспорт подписок (`scripts/subscription-server.py`)
- **Sing-box JSON**: В секцию `outbounds` добавляются:
  1. `type: "shadowtls"` с `server_port: 2083`, `sni: "gateway.icloud.com"`, `version: 3`, `detour: "ss-out"`.
  2. `type: "shadowsocks"` с `method: "2022-blake3-aes-128-gcm"`, `password: "<key>"`.
- **Clash.Meta (Mihomo) YAML**:
  Прокси-блок `type: ss` с плагином `shadow-tls`.
- **URI-формат**:
  `shadowtls://...` или комбинация SS-2022 + ShadowTLS plugin URL.
