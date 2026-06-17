# Архитектура nftserver

```mermaid
graph TD
    Client[Клиент<br/>curl / API] --> API["API<br/>api/server.go"]

    subgraph nftserver["nftserver"]
        API --> Auth["Auth Middleware<br/>auth/auth.go"]
        Auth --> RulesAPI["GET/POST/PUT/DELETE<br/>api/rules/:id"]
        Auth --> SyncAPI["GET<br/>api/sync/:node"]

        RulesAPI --> DB["database/<br/>database.go"]
        RulesAPI --> FW["firewall/<br/>firewall.go"]
        RulesAPI --> Audit["auditlog/<br/>auditlog.go"]

        SyncAPI --> DB2["database/<br/>database.go"]
    end

    subgraph storage["Хранилище и инфраструктура"]
        DB ==> SQLite["SQLite<br/>rules.db"]
        FW ==> NFT["nftables<br/>системные правила"]
    end

    style Client fill:#e1f5fe,stroke:#01579a,stroke-width:2px
    style Auth fill:#fff3e0,stroke:#ff6f00,stroke-width:2px
    style DB fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style FW fill:#fff3e0,stroke:#ff6f00,stroke-width:2px
    style Audit fill:#e1bee7,stroke:#6a1b9a,stroke-width:2px
    style SQLite fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style NFT fill:#ffebee,stroke:#c62828,stroke-width:2px
```

## Описание компонентов

| Компонент | Файл | Назначение |
|-----------|------|------------|
| **API** | `api/server.go` | REST-эндпоинты для правил и синхронизации |
| **Auth** | `auth/auth.go` | Middleware токенов (Bearer + query param) |
| **AuditLog** | `auditlog/auditlog.go` | JSON audit логгер с ротацией по размеру/времени |
| **Database** | `database/database.go` | SQLite CRUD операций |
| **Firewall** | `firewall/firewall.go` | Управление правилами nftables (handle-based delete) |
| **Sync** | `sync/sync.go` | HTTP-клиент для синхронизации между узлами |
| **Config** | `config/config.go` | Загрузка конфигурации |
| **SQLite** | `rules.db` | Хранилище правил |
| **nftables** | — | Системные правила фаервола |

## Потоки данных

### Создание правила
```
Клиент → POST /api/rules → Auth → database.CreateRule() → SQLite
                                   ↓
                              firewall.EnableRule() → nftables
                                   ↓
                              auditlog.Write("create", ...) → /var/log/nftserver/audit.log
```

### Синхронизация (pull)
```
Клиент → GET /api/sync/:node → Auth → database.GetAllRules() → JSON
```

### Включение/Отключение правила
```
Клиент → POST /api/rules/:id/toggle → Auth → database.ToggleRule()
                                                    ↓
                                           firewall.EnableRule()/DisableRule() → nftables
                                                    ↓
                                           auditlog.Write("toggle", ...) → audit.log
```

### Обновление правила
```
Клиент → PUT /api/rules/:id → Auth → database.GetRuleByID()
                                      ↓
                                 database.UpdateRule() → SQLite
                                      ↓
                                 firewall.DisableRule() + EnableRule() → nftables
                                      ↓
                                 auditlog.Write("update", ...) → audit.log
```

### Удаление правила
```
Клиент → DELETE /api/rules/:id → Auth → firewall.DisableRule() → nftables
                                         ↓
                                    database.DeleteRule() → SQLite
                                         ↓
                                    auditlog.Write("delete", ...) → audit.log
```
