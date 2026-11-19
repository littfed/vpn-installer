# Спецификация: Read-Only проверка версий и актуальности Docker-образов

**Статус:** In Progress  
**Дата:** 2026-11-19  
**Ветка/Фича:** `image-version-check`  

---

## 1. Цель и требования
Пользователю необходим инструмент для прозрачного аудита версий Docker-образов на локальной ноде и по всему флоту нод:
- **Строго Read-Only**: ничего не обновлять, не скачивать слои образов, не перезапускать туннели и контейнеры.
- Определение фактической версии бинарника внутри контейнера (например, `sing-box v1.14.4`, `mtg v2.3.0`, `caddy v2.11.9`, `AdGuardHome v0.107.80`).
- Определение локального Image Digest (`RepoDigests`).
- Запрос удалённого Digest из Docker Registry (Docker Hub, GHCR) через метаданные манифеста (`docker buildx imagetools inspect`).
- Сравнение локального и удалённого хеша для выявления устаревших образов (`UP-TO-DATE` vs `OUTDATED`).
- Поддержка одиночной ноды и мультинодового флота (`--fleet` / `vpn node check-images`).
- Форматы вывода: наглядная ASCII-таблица в терминале и машиночитаемый `--json`.

---

## 2. Архитектура решения

1. **`scripts/image-check.py`**:
   - Читает `docker-compose.yml` и список запущенных контейнеров.
   - Для каждого контейнера определяет:
     - Имя контейнера и сервис в compose.
     - Тег образа (например, `ghcr.io/sagernet/sing-box:latest`, `nineseconds/mtg:2`).
     - Внутреннюю версию бинарника (`sing-box version`, `/mtg version`, `caddy version`, `AdGuardHome --version`).
     - Локальный digest (`docker inspect --format '{{json .RepoDigests}}'`).
     - Удалённый digest через `docker buildx imagetools inspect <image>`.
     - Статус: `UP-TO-DATE`, `OUTDATED`, `LOCAL-ONLY` / `UNKNOWN`.
   - Режимы работы:
     - Локальный аудит (по умолчанию).
     - Мультинодовый аудит (`--fleet`): опрос всех нод из `nodes.json` через SSH без изменения состояния.
     - Экспорт в JSON (`--json`).

2. **CLI `bin/vpn`**:
   - `vpn system check-updates`: проверка актуальности образов на текущей ноде.
   - `vpn image check` / `vpn image list`: алиас для удобства.
   - `vpn node check-images`: проверка образов по всему флоту нод.

3. **Автотесты**:
   - `tests/test_image_check.py`: проверка парсинга, логики сравнения дайджестов, генерации таблицы, флага `--json` и интеграции с CLI.
