# nftserver

Сервер для управления правилами nftables фаервола с REST API, SQLite-хранилищем,
токенной авторизацией, аудит-логгированием с ротацией и поддержкой синхронизации между несколькими узлами.

## Архитектура

```
nftserver/
├── api/            # REST-эндпоинты
├── auth/           # Middleware токенов
├── auditlog/       # JSON audit log с ротацией
├── config/         # Загрузка JSON-конфига
├── database/       # SQLite-слой
├── firewall/       # nftables-движок
├── sync/           # Синхронизация узлов
├── main.go         # Точка входа
├── config.json.example  # Конфиг (пример)
├── nftserver.service    # systemd unit
├── Makefile        # сборка и установка
└── go.mod/go.sum
```

См. [ARCHITECTURE.md](ARCHITECTURE.md) — Mermaid-диаграмма архитектуры.

## Настройка

```bash
# 1. Скопировать конфигурацию (пример)
sudo cp config.json.example /etc/nftserver/config.json

# 2. Настроить config.json - отредактируйте пути, токены, адреса узлов

# 3. Запустить сервер
sudo systemctl start nftserver
sudo systemctl enable nftserver
```

## Конфигурация

| Параметр     | Описание |
|--------------|----------|
| `server`     | Хост и порт REST API |
| `database`   | Путь к SQLite-файлу |
| `api_token`  | Токен авторизации |
| `nodes`      | Список узлов для синхронизации |
| `table_name` | Имя таблицы в nftables |
| `chain_name` | Имя цепочки в nftables |
| `log`        | Настройки аудит-лога (файл, размер/время ротации, кол-во бэкапов) |

## REST API

Все эндпоинты требуют заголовок `Authorization: Bearer <token>` (также поддерживается `?token=<token>`).

**Создание правила** (порты можно передавать строкой или числом)
```bash
curl -X POST http://localhost:8080/api/rules \
  -H "Authorization: Bearer changeme" \
  -H "Content-Type: application/json" \
  -d '{
    "source_ip":  "192.168.1.0/24",
    "source_port": "*",
    "dest_ip":    "10.0.0.0/8",
    "dest_port":  80,
    "protocol":   "tcp",
    "enabled":    true
  }'
```

**Редактирование правила**
```bash
curl -X PUT http://localhost:8080/api/rules/1 \
  -H "Authorization: Bearer changeme" \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "172.16.0.0/16", "protocol": "udp"}'
```

**Удаление правила**
```bash
curl -X DELETE http://localhost:8080/api/rules/1 \
  -H "Authorization: Bearer changeme"
```

**Включение/Отключение правила**
```bash
curl -X POST http://localhost:8080/api/rules/1/toggle \
  -H "Authorization: Bearer changeme" \
  -H "Content-Type: application/json" \
  -d '{"enabled": false}'
```

**Получение всех правил**
```bash
curl http://localhost:8080/api/rules \
  -H "Authorization: Bearer changeme"
```

**Получение правила по ID**
```bash
curl http://localhost:8080/api/rules/1 \
  -H "Authorization: Bearer changeme"
```

**Синхронизация (получение правил для узла)**
```bash
curl http://localhost:8080/api/sync/node1 \
  -H "Authorization: Bearer changeme"
```

## Модель правила

```json
{
  "id": 1,
  "source_ip": "192.168.1.0/24",
  "source_port": "*",
  "dest_ip": "10.0.0.0/8",
  "dest_port": "80",
  "protocol": "tcp",
  "enabled": true
}
```

**Описание полей**

| Поле | Тип | Описание |
|------|-----|----------|
| `id` | int | Уникальный идентификатор |
| `source_ip` | string | IP-адрес источника или `*` |
| `source_port` | string/number | Порт источника или `*` |
| `dest_ip` | string | IP-адрес назначения или `*` |
| `dest_port` | string/number | Порт назначения или `*` |
| `protocol` | string | Протокол: `tcp`, `udp`, `*` |
| `enabled` | bool | Активно / отключено |

## Синхронизация

При старте сервер читает список узлов из `config.json`. Клиент или cron-задача
вызывает `GET /api/sync/:node` на соседнем узле и применяет полученные правила.

## Управление systemd

```bash
# Запуск
sudo systemctl start nftserver

# Остановка
sudo systemctl stop nftserver

# Перезапуск
sudo systemctl restart nftserver

# Статус
sudo systemctl status nftserver

# Включение автозагрузки
sudo systemctl enable nftserver
```

## Сборка и установка

```bash
# Прямая компиляция
go build -o ./bin/nftserver ./main.go

# Или с Makefile:
make build    # Сборка бинара
make install  # Копирование в /usr/local/bin/
make systemd  # Установка systemd-сервиса
```

## Требования

- Linux (с поддержкой nftables, `nft` v1.0+)
- Go 1.21+
- SQLite3

## Тестирование

Проект покрыт unit- и e2e-тестами (42 теста). Для nftables используется мок-движок,
поэтому тесты не требуют прав root.

```bash
make test        # Запуск всех тестов
go test -v ./... # Подробный вывод
go test ./api    # Только e2e-тесты API
```

### Покрытие тестов

| Пакет | Тип | Описание |
|-------|-----|----------|
| `api` | e2e (HTTP-сервер) | CRUD, auth, toggle, sync |
| `auditlog` | unit | JSON-логгер, ротация по размеру и времени |
| `auth` | unit | Bearer token middleware |
| `config` | unit | Загрузка и парсинг JSON |
| `database` | unit | SQLite CRUD (через в-памяти БД) |
| `firewall` | unit | Сборка nft-правил, мок-движок |
| `sync` | integration | HTTP-синхронизация между узлами |
