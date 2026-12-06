# Отчёт по качеству и аудиту: `demo_out`

**Оценка:** 0/100  |  **Quality gate:** НЕ ПРОЙДЕН  |  Время анализа: 1.2 с

**Сканирование:** полное

**Совпавших baseline-находок:** 0

| Критичность | Кол-во |
|---|---|
| critical | 39 |
| high | 71 |
| medium | 0 |
| low | 0 |
| info | 1 |

Категории: secret: 110, git: 1

## Охват сканирования

Файлов-кандидатов: 6; сверх лимита размера: 0; ошибок доступа: 0.

_gitleaks: не установлен или не настроен - пропущен_

## Воспроизводимость

- **Commit:** `b8b5603486f7690adc0e035adbad2ddde900d6b5`
- **Ref:** `main`
- **CodeAudit:** `b8b5603-dirty`
- **Python:** `3.14.5`
- **Конфигурация SHA-256:** `7a7eb34f55a203a24170f3ba3dfa89396107d158d33795c801b180647fd4d9f8`
- **Локальные правила SHA-256:** `673bb3ebb4f88421d5eeb4b8d940137429a64ae622dacfba3609d08354787af5`
- **Версии анализаторов:** bandit 1.9.4

## Динамика проверок

Первый прогон в этой папке отчётов - сравнивать не с чем.

| Дата | Оценка | high+critical | Gate |
|---|---|---|---|
| 2026-12-06T23:12:07 - текущий | 0 | 110 | FAILED |

## Изменения находок между запусками

### Новые: 111

- `slack-token` — `history.jsonl`:1 (critical)
- `jwt-token` — `history.jsonl`:1 (high)
- `hardcoded-credential` — `history.jsonl`:1 (high)
- `slack-token` — `history.jsonl`:2 (critical)
- `jwt-token` — `history.jsonl`:2 (high)
- `hardcoded-credential` — `history.jsonl`:2 (high)
- `slack-token` — `history.jsonl`:3 (critical)
- `jwt-token` — `history.jsonl`:3 (high)
- `hardcoded-credential` — `history.jsonl`:3 (high)
- `slack-token` — `history.jsonl`:4 (critical)
- `jwt-token` — `history.jsonl`:4 (high)
- `hardcoded-credential` — `history.jsonl`:4 (high)
- `slack-token` — `history.jsonl`:5 (critical)
- `jwt-token` — `history.jsonl`:5 (high)
- `hardcoded-credential` — `history.jsonl`:5 (high)
- `slack-token` — `history.jsonl`:6 (critical)
- `jwt-token` — `history.jsonl`:6 (high)
- `hardcoded-credential` — `history.jsonl`:6 (high)
- `slack-token` — `history.jsonl`:7 (critical)
- `jwt-token` — `history.jsonl`:7 (high)
- `hardcoded-credential` — `history.jsonl`:7 (high)
- `slack-token` — `history.jsonl`:8 (critical)
- `jwt-token` — `history.jsonl`:8 (high)
- `hardcoded-credential` — `history.jsonl`:8 (high)
- `slack-token` — `history.jsonl`:9 (critical)
- `jwt-token` — `history.jsonl`:9 (high)
- `hardcoded-credential` — `history.jsonl`:9 (high)
- `slack-token` — `history.jsonl`:10 (critical)
- `jwt-token` — `history.jsonl`:10 (high)
- `hardcoded-credential` — `history.jsonl`:10 (high)
- `slack-token` — `history.jsonl`:11 (critical)
- `jwt-token` — `history.jsonl`:11 (high)
- `hardcoded-credential` — `history.jsonl`:11 (high)
- `slack-token` — `history.jsonl`:12 (critical)
- `jwt-token` — `history.jsonl`:12 (high)
- `hardcoded-credential` — `history.jsonl`:12 (high)
- `slack-token` — `report.html`:21 (critical)
- `jwt-token` — `report.html`:21 (high)
- `hardcoded-credential` — `report.json`:44 (high)
- `slack-token` — `report.json`:55 (critical)
- `hardcoded-credential` — `report.json`:55 (high)
- `jwt-token` — `report.json`:66 (high)
- `hardcoded-credential` — `report.json`:66 (high)
- `hardcoded-credential` — `report.json`:99 (high)
- `hardcoded-credential` — `report.json`:716 (high)
- `slack-token` — `report.json`:727 (critical)
- `hardcoded-credential` — `report.json`:727 (high)
- `jwt-token` — `report.json`:738 (high)
- `hardcoded-credential` — `report.json`:738 (high)
- `hardcoded-credential` — `report.json`:749 (high)
- `hardcoded-credential` — `report.json`:784 (high)
- `slack-token` — `report.json`:795 (critical)
- `hardcoded-credential` — `report.json`:795 (high)
- `jwt-token` — `report.json`:806 (high)
- `hardcoded-credential` — `report.json`:806 (high)
- `hardcoded-credential` — `report.json`:839 (high)
- `hardcoded-credential` — `report.md`:125 (high)
- `slack-token` — `report.md`:126 (critical)
- `hardcoded-credential` — `report.md`:126 (high)
- `jwt-token` — `report.md`:127 (high)
- `hardcoded-credential` — `report.md`:127 (high)
- `hardcoded-credential` — `report.md`:128 (high)
- `hardcoded-credential` — `report.sarif`:1113 (high)
- `slack-token` — `report.sarif`:1142 (critical)
- `hardcoded-credential` — `report.sarif`:1142 (high)
- `jwt-token` — `report.sarif`:1171 (high)
- `hardcoded-credential` — `report.sarif`:1171 (high)
- `hardcoded-credential` — `report.sarif`:1200 (high)
- `hardcoded-credential` — `report.sarif`:1272 (high)
- `slack-token` — `report.sarif`:1283 (critical)
- `hardcoded-credential` — `report.sarif`:1283 (high)
- `jwt-token` — `report.sarif`:1294 (high)
- `hardcoded-credential` — `report.sarif`:1294 (high)
- `hardcoded-credential` — `report.sarif`:1327 (high)
- `unsigned-commits` — ``:0 (info)
- `azure-connection-string` — `bench/bench.py`:74 (critical)
- `npm-token` — `bench/bench.py`:75 (critical)
- `azure-connection-string` — `tests/test_audit.py`:690 (critical)
- `hardcoded-credential` — `tests/test_audit.py`:691 (high)
- `twilio-auth-token` — `tests/test_audit.py`:691 (critical)
- `heroku-api-key` — `tests/test_audit.py`:692 (critical)
- `artifactory-token` — `tests/test_audit.py`:693 (critical)
- `npm-token` — `tests/test_audit.py`:694 (critical)
- `rubygems-api-key` — `tests/test_audit.py`:695 (critical)
- `hardcoded-credential` — `bench/bench.py`:48 (high)
- `aws-access-key` — `bench/bench.py`:118 (critical)
- `hardcoded-credential` — `run_demo.py`:19 (high)
- `slack-token` — `run_demo.py`:21 (critical)
- `jwt-token` — `run_demo.py`:22 (high)
- `url-credentials` — `run_demo.py`:23 (high)
- `aws-access-key` — `run_demo.py`:43 (critical)
- `aws-access-key` — `tests/test_external_tools.py`:54 (critical)
- `hardcoded-credential` — `tests/test_external_tools.py`:54 (high)
- `hardcoded-credential` — `bench/bench.py`:48 (high)
- `aws-access-key` — `bench/bench.py`:118 (critical)
- `hardcoded-credential` — `run_demo.py`:19 (high)
- `slack-token` — `run_demo.py`:21 (critical)
- `jwt-token` — `run_demo.py`:22 (high)
- `url-credentials` — `run_demo.py`:23 (high)
- `aws-access-key` — `run_demo.py`:43 (critical)
- `aws-access-key` — `tests/test_external_tools.py`:54 (critical)
- `hardcoded-credential` — `tests/test_external_tools.py`:54 (high)
- `aws-access-key` — `tests/test_external_tools.py`:54 (critical)
- `hardcoded-credential` — `tests/test_external_tools.py`:54 (high)
- `hardcoded-credential` — `bench/bench.py`:34 (high)
- `aws-access-key` — `bench/bench.py`:96 (critical)
- `hardcoded-credential` — `run_demo.py`:19 (high)
- `slack-token` — `run_demo.py`:21 (critical)
- `jwt-token` — `run_demo.py`:22 (high)
- `url-credentials` — `run_demo.py`:23 (high)
- `aws-access-key` — `run_demo.py`:43 (critical)
### Повторно появившиеся: 0

Нет.
### Устранённые: 0

Нет.

## Находки

| Sev | Категория | Инструмент | Правило | Место | Описание |
|---|---|---|---|---|---|
| critical | secret | git-history | azure-connection-string | bench/bench.py:74 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | npm-token | bench/bench.py:75 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | bench/bench.py:118 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | bench/bench.py:118 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | bench/bench.py:96 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | builtin | slack-token | history.jsonl:1 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:2 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:3 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:4 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:5 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:6 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:7 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:8 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:9 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:10 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:11 | Токен Slack |
| critical | secret | builtin | slack-token | history.jsonl:12 | Токен Slack |
| critical | secret | builtin | slack-token | report.html:21 | Токен Slack |
| critical | secret | builtin | slack-token | report.json:55 | Токен Slack |
| critical | secret | builtin | slack-token | report.json:727 | Токен Slack |
| critical | secret | builtin | slack-token | report.json:795 | Токен Slack |
| critical | secret | builtin | slack-token | report.md:126 | Токен Slack |
| critical | secret | builtin | slack-token | report.sarif:1142 | Токен Slack |
| critical | secret | builtin | slack-token | report.sarif:1283 | Токен Slack |
| critical | secret | git-history | slack-token | run_demo.py:21 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | run_demo.py:43 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | slack-token | run_demo.py:21 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | run_demo.py:43 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | slack-token | run_demo.py:21 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | run_demo.py:43 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | azure-connection-string | tests/test_audit.py:690 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | twilio-auth-token | tests/test_audit.py:691 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | heroku-api-key | tests/test_audit.py:692 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | artifactory-token | tests/test_audit.py:693 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | npm-token | tests/test_audit.py:694 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | rubygems-api-key | tests/test_audit.py:695 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | tests/test_external_tools.py:54 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | tests/test_external_tools.py:54 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| critical | secret | git-history | aws-access-key | tests/test_external_tools.py:54 @57dabb4f64 | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | bench/bench.py:48 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | bench/bench.py:48 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | bench/bench.py:34 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | builtin | jwt-token | history.jsonl:1 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:1 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:2 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:2 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:3 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:3 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:4 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:4 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:5 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:5 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:6 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:6 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:7 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:7 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:8 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:8 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:9 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:9 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:10 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:10 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:11 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:11 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | history.jsonl:12 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | history.jsonl:12 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.html:21 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.json:44 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:55 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.json:66 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.json:66 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:99 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:716 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:727 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.json:738 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.json:738 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:749 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:784 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:795 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.json:806 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.json:806 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.json:839 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.md:125 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.md:126 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.md:127 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.md:127 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.md:128 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1113 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1142 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.sarif:1171 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1171 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1200 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1272 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1283 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | jwt-token | report.sarif:1294 | JWT-токен в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1294 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | builtin | hardcoded-credential | report.sarif:1327 | Похоже на пароль/токен, заданный прямо в коде |
| high | secret | git-history | hardcoded-credential | run_demo.py:19 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | jwt-token | run_demo.py:22 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | url-credentials | run_demo.py:23 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | run_demo.py:19 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | jwt-token | run_demo.py:22 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | url-credentials | run_demo.py:23 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | run_demo.py:19 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | jwt-token | run_demo.py:22 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | url-credentials | run_demo.py:23 @e2e165d26f | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | tests/test_audit.py:691 @f03bc4472e | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | tests/test_external_tools.py:54 @bb82f8c53d | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | tests/test_external_tools.py:54 @2e357d071b | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| high | secret | git-history | hardcoded-credential | tests/test_external_tools.py:54 @57dabb4f64 | Секрет в истории коммитов (даже если удалён из HEAD - считать скомпрометированным) |
| info | git | git-audit | unsigned-commits |  | Ни один коммит не подписан (GPG/SSH) |