#!/bin/sh
# cp pre-push-hook.sh .git/hooks/pre-push && chmod +x .git/hooks/pre-push
# Проверка перед push: запускает codeaudit pipeline с флагами --quiet --no-progress.
# Требует python3 в PATH. Код возврата 1, если quality gate не пройден.

# Проверка наличия python3
if ! command -v python3 >/dev/null 2>&1; then
    echo "Ошибка: python3 не найден в PATH. Установите Python 3.11+ и добавьте в PATH." >&2
    exit 1
fi

# Проверка, что мы в Git-репозитории
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "Ошибка: не в Git-репозитории (git rev-parse --show-toplevel не удался)." >&2
    exit 1
}

# Запуск pipeline с тихими флагами
python3 "$REPO_ROOT/pipeline.py" "$REPO_ROOT" --out /tmp/audit-report --quiet --no-progress \
  || { echo "Quality gate не пройден: см. отчёт в /tmp/audit-report/report.md"; exit 1; }
