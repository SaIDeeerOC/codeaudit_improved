Репозиториев с дефектами: 20, чистых контрольных: 4. Внедрено дефектов (пар правило+файл): 139.

| Правило | Категория | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| mutable-default | error | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| syntax-error | error | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| forbidden-file | git | 7 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| huge-commit | git | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| large-blob | git | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| weak-message | git | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| aws-access-key | secret | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| azure-connection-string | secret | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| hardcoded-credential | secret | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| npm-token | secret | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| bare-except | style | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| high-complexity | style | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| line-too-long | style | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| missing-eof-newline | style | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| none-comparison | style | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| todo-marker | style | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| trailing-whitespace | style | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| unused-import | style | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| wildcard-import | style | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| c-unsafe-func | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| csharp-binaryformatter | vulnerability | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| dangerous-eval | vulnerability | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| go-cmd-injection | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| go-deserialization | vulnerability | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| go-ssrf | vulnerability | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| js-eval | vulnerability | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| ruby-marshal | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| rust-insecure-random | vulnerability | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| rust-unsafe | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| sh-curl-pipe | vulnerability | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| shell-true | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| sql-injection | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| tls-verify-disabled | vulnerability | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| unsafe-deserialization | vulnerability | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| weak-hash | vulnerability | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |

| Категория | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| error | 7 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| git | 31 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| secret | 17 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| style | 34 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| vulnerability | 50 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **всего** | 139 | 0 | 0 | 1.00 | 1.00 | 1.00 |

- Ложные срабатывания на чистых репозиториях: 0
- Верных решений quality gate: 22/24 (92%)
- Среднее время анализа репозитория: 1.57 с (макс. 2.37 с)