#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Интерактивная точка входа CodeAudit.

Запуск: python3 run.py (Windows: run.bat).
Каталог репозитория можно передать аргументом командной строки.
Меню предоставляет демонстрационный режим, анализ репозитория, настройку порогов,
справку и диагностику окружения.
Используется стандартная библиотека Python; поддерживаются Windows, Linux и macOS.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path

from codeaudit.config import load_config
from codeaudit.core import SEV

HERE = Path(__file__).resolve().parent

if os.name == "nt":
    os.system("")  # активирует обработку ANSI-кодов в Windows 10+


def _supports_color():
    if os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        return True  # после os.system("") Windows 10 понимает ANSI
    return sys.stdout.isatty()


_COLOR = _supports_color()

C_TITLE = "\033[96m" if _COLOR else ""
C_OK = "\033[92m" if _COLOR else ""
C_WARN = "\033[93m" if _COLOR else ""
C_ERR = "\033[91m" if _COLOR else ""
C_DIM = "\033[90m" if _COLOR else ""
C_END = "\033[0m" if _COLOR else ""


def ok(msg):
    print(f"{C_OK}[ok]{C_END} {msg}")


def warn(msg):
    print(f"{C_WARN}[!]{C_END} {msg}")


def err(msg):
    print(f"{C_ERR}[x]{C_END} {msg}")


def py(*args):
    """Запуск python-файла проекта тем же интерпретатором, живой вывод."""
    return subprocess.run([sys.executable, *[str(a) for a in args]]).returncode


def pause():
    try:
        input(f"\n{C_DIM}Нажмите Enter, чтобы вернуться в меню...{C_END}")
    except EOFError:
        pass


def ask_path(prompt):
    raw = input(prompt).strip().strip('"').strip("'")
    return Path(raw).expanduser() if raw else None


def find_python_tool():
    return HERE / "pipeline.py", HERE / "config.toml"


def default_report_dir(repo):
    repo = Path(repo).resolve()
    identity = os.path.normcase(str(repo))
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:8]
    safe_name = re.sub(r"[^\w.-]+", "-", repo.name).strip(".-") or "repository"
    return HERE / "reports" / f"{safe_name}-{digest}"


def action_demo():
    print()
    rc = py(HERE / "run_demo.py")
    report = HERE / "demo_out" / "report.html"
    if report.exists():
        ans = input(f"\n{C_DIM}Открыть отчёт в браузере? [Y/n]: {C_END}").strip().lower()
        if ans in ("", "y", "yes", "д", "дa"):
            webbrowser.open(report.as_uri())
            ok(f"Открыт: {report}")
    if rc not in (0, 1):
        err(f"Демо завершилось с кодом {rc} — смотри текст выше или раздел «Частые проблемы» в ЗАПУСК.md")
    pause()


def action_check(repo=None):
    print()
    pipeline, config = find_python_tool()
    if repo is None:
        print("Проверка своего репозитория. Нужна папка, внутри которой есть .git.")
        print(f"{C_DIM}Подсказка: если репозиторий только на GitHub — сначала")
        print(f"git clone <ссылка>, а не «Download ZIP» (в ZIP нет истории .git).{C_END}\n")
        repo = ask_path("Путь к папке репозитория (или Enter для отмены): ")
        if repo is None:
            warn("Отменено.")
            pause()
            return
    repo = repo.expanduser()
    if not repo.is_dir():
        err(f"Каталог не найден: {repo}")
        pause()
        return
    if not (repo / ".git").exists():
        warn(f"В папке нет .git — история коммитов проверяться не будет (no-history).")
        ans = input(f"{C_DIM}Продолжить только статический анализ? [Y/n]: {C_END}").strip().lower()
        if ans not in ("", "y", "yes", "д"):
            pause()
            return
    print()
    default_out = default_report_dir(repo)
    print(f"Отчёт будет сохранён отдельно для этого репозитория.")
    raw_out = input(f"Папка отчёта [Enter — {default_out}]: ").strip().strip('"').strip("'")
    out = Path(raw_out).expanduser() if raw_out else default_out
    if not out.is_absolute():
        out = HERE / out
    out = out.resolve()
    if (out / "report.html").exists():
        ans = input(f"В этой папке уже есть отчёт. Обновить его и сохранить историю? [Y/n]: ").strip().lower()
        if ans not in ("", "y", "yes", "д", "да"):
            warn("Проверка отменена.")
            pause()
            return
    rc = py(pipeline, repo, "--out", out, "--config", config)
    print()
    if rc == 0:
        ok(f"quality gate ПРОЙДЕН. Отчёт: {out / 'report.html'}")
    elif rc == 1:
        warn("quality gate НЕ пройден — исправляй находки из отчёта и запускай снова.")
        print(f"    Отчёт: {out / 'report.html'}")
    else:
        err(f"Ошибка запуска (код {rc}). Проверь путь и текст ошибки выше.")
        pause()
        return
    if (out / "report.html").exists():
        ans = input(f"{C_DIM}Открыть отчёт в браузере? [Y/n]: {C_END}").strip().lower()
        if ans in ("", "y", "yes", "д"):
            webbrowser.open((out / "report.html").as_uri())
    pause()


def action_last_findings(repo=None):
    print()
    if repo is None:
        repo = ask_path("Путь к папке репозитория (или Enter для отмены): ")
        if repo is None:
            warn("Отменено.")
            pause()
            return
    repo = Path(repo).expanduser()
    if not repo.is_dir():
        err(f"Каталог не найден: {repo}")
        pause()
        return
    report_dir = default_report_dir(repo)
    report_json = report_dir / "report.json"
    if not report_json.exists():
        err(f"Отчёт не найден: {report_json}")
        print(f"{C_DIM}Запустите проверку репозитория (пункт 2) или укажите папку с отчётом.{C_END}")
        pause()
        return
    try:
        data = json.loads(report_json.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        err(f"Не удалось прочитать отчёт: {error}")
        pause()
        return
    summary = data.get("summary", {})
    print(f"Репозиторий: {summary.get('repo', repo.name)}")
    print(f"Дата: {summary.get('date', '?')}  Оценка: {summary.get('score', '?')}/100  "
          f"Gate: {'ПРОЙДЕН' if summary.get('gate_passed') else 'НЕ ПРОЙДЕН'}")
    print(f"Находок: {len(data.get('findings', []))}  "
          f"(по критичности: {summary.get('by_severity', {})})")
    print(f"Исключено: {summary.get('suppressed_count', 0)}  Baseline: {summary.get('baseline_count', 0)}")
    print()
    by_sev = {}
    for finding in data.get("findings", []):
        by_sev.setdefault(finding["severity"], []).append(finding)
    for severity in reversed(SEV):
        items = by_sev.get(severity, [])
        if not items:
            continue
        print(f"--- {severity.upper()} ({len(items)}) ---")
        for finding in items[:20]:
            location = finding.get("file") or f"commit {finding.get('commit','')}"
            line = f":{finding.get('line',0)}" if finding.get("line") else ""
            print(f"  {finding.get('tool')}/{finding.get('rule')}  {location}{line}  — {finding.get('message')}")
        if len(items) > 20:
            print(f"  ... и ещё {len(items) - 20}")
        print()
    if (report_dir / "report.html").exists():
        ans = input(f"{C_DIM}Открыть отчёт в браузере? [Y/n]: {C_END}").strip().lower()
        if ans in ("", "y", "yes", "д"):
            webbrowser.open((report_dir / "report.html").as_uri())
    pause()


EDITABLE = {
    "gate.min_score": "минимальная оценка для gate (0-100)",
    "gate.max_high": "сколько high/critical находок допустимо",
    "git.max_blob_mb": "максимальный размер файла в истории, МБ",
    "style.max_line_length": "максимальная длина строки кода",
}


def _read_config_values(config):
    values = {}
    section = ""
    for line in config.read_text(encoding="utf-8").splitlines():
        sec = re.match(r"\[(\w+)\]", line.strip())
        if sec:
            section = sec.group(1)
            continue
        m = re.match(r"(\w+)\s*=\s*([^#]+)", line)
        if m:
            values[f"{section}.{m.group(1)}"] = m.group(2).strip().strip('"')
    return values


def _set_config_value(config, key, new_raw):
    section, name = key.split(".", 1)
    pattern = re.compile(
        r"^(\s*" + re.escape(name) + r"\s*=\s*)([^#\n]+)(#.*)?$", re.M
    )
    text = config.read_text(encoding="utf-8")
    new_text, n = pattern.subn(
        lambda m: m.group(1) + new_raw + (" " + m.group(3) if m.group(3) else ""), text
    )
    if n:
        config.write_text(new_text, encoding="utf-8")
    return n


def action_config():
    print()
    _, config = find_python_tool()
    if not config.exists():
        err(f"Не найден {config}")
        pause()
        return
    values = _read_config_values(config)
    print(f"Текущие пороги ({config.name}):\n")
    for key in EDITABLE:
        cur = values.get(key, "?")
        print(f"  {key:<24} = {cur:<10}  {C_DIM}— {EDITABLE[key]}{C_END}")
    print(f"\n{C_DIM}Остальные настройки — прямо в файле {config.name} любым текстовым редактором.{C_END}")
    key = input("\nКакой ключ поменять (Enter — ничего): ").strip()
    if not key:
        pause()
        return
    if key not in EDITABLE:
        warn(f"Такой ключ менять через меню нельзя. Доступны: {', '.join(EDITABLE)}")
        pause()
        return
    raw = input(f"Новое значение для {key} (сейчас {values.get(key, '?')}): ").strip()
    try:
        int(raw)
    except ValueError:
        err("Нужно целое число, например: 70")
        pause()
        return
    if _set_config_value(config, key, raw):
        ok(f"{key} = {raw} сохранено в {config.name}")
    else:
        err("Строка не найдена — поправь файл руками.")
    pause()


def action_doctor():
    print("\nПроверка готовности CodeAudit\n")
    if sys.version_info >= (3, 11):
        ok(f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    else:
        err(f"Python {sys.version_info.major}.{sys.version_info.minor}: нужен Python 3.11+ для TOML-настроек")

    git_path = shutil.which("git")
    if git_path:
        ok(f"Git найден: {git_path}")
    else:
        err("Git не найден в PATH. Установите Git и перезапустите терминал.")

    config = HERE / "config.toml"
    if sys.version_info < (3, 11):
        warn("config.toml не будет прочитан; будут использованы встроенные настройки.")
    else:
        try:
            cfg = load_config(config)
            ok(f"Конфигурация прочитана: {config.name}")
            semgrep_config = Path(cfg["tools"]["semgrep_config"])
            if not semgrep_config.is_absolute():
                semgrep_config = HERE / semgrep_config
            if cfg["tools"]["offline"] and not semgrep_config.exists():
                warn(f"Не найден каталог локальных правил Semgrep: {semgrep_config}")
        except (OSError, ValueError) as error:
            err(f"Ошибка конфигурации: {error}")

    optional_tools = {
        "ruff": "pip install ruff",
        "bandit": "pip install bandit",
        "semgrep": "pip install semgrep",
        "gitleaks": "установите Gitleaks из пакета вашей ОС",
        "shellcheck": "установите ShellCheck из пакета вашей ОС",
    }
    print("\nНеобязательные анализаторы:")
    for tool, install_hint in optional_tools.items():
        path = shutil.which(tool)
        if path:
            ok(f"{tool}: найден ({path})")
        else:
            warn(f"{tool}: не установлен; будет пропущен. Подсказка: {install_hint}")
    if os.access(HERE, os.W_OK):
        ok(f"Папка проекта доступна для записи: {HERE}")
    else:
        warn(f"Нет очевидного доступа на запись в папку проекта: {HERE}")
    pause()


def action_help():
    print()
    print("Где искать результаты:")
    print(f"  {C_DIM}демо:{C_END}            demo_out/report.html   (создаёт пункт 1)")
    print(f"  {C_DIM}свой репозиторий:{C_END} reports/<имя-репозитория>-<id>/report.html (создаёт пункт 2)")
    print("\nДальше по документации:")
    print(f"  {C_DIM}ЗАПУСК.md{C_END}  — пошаговая инструкция и «частые проблемы»")
    print(f"  {C_DIM}README.md{C_END}  — архитектура, стадии, метрики качества")
    print("\nСтарые способы запуска тоже работают:")
    print(f"  {C_DIM}run_demo.bat{C_END}      — только демо, двойной клик")
    print(f"  {C_DIM}check_repo.bat{C_END}    — перетащить папку репозитория на иконку")
    print(f"  {C_DIM}python3 pipeline.py <репозиторий> --out report{C_END} — напрямую")
    pause()


def show_banner():
    ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    git = f"{C_OK}есть{C_END}" if _git_ok() else f"{C_ERR}не найден{C_END}"
    print()
    print(f"{C_TITLE}=" * 58)
    print("  CodeAudit — проверка качества кода и истории Git")
    print("=" * 58 + C_END)
    print(f"  Python: {ver}   Git: {git}   Проект: {HERE}")
    if sys.version_info < (3, 11):
        warn("Python < 3.11: config.toml будет проигнорирован конвейером (значения по умолчанию).")
    print()
    print("  1 — Демонстрация: учебный репозиторий с дефектами")
    print("  2 — Проверить свой репозиторий")
    print("  3 — Посмотреть и поменять пороги (config.toml)")
    print("  4 — Справка: где отчёты и что читать дальше")
    print("  5 — Проверить готовность окружения")
    print("  6 — Показать находки последнего прогона из папки отчётов")
    print("  0 — Выход")


def _git_ok():
    try:
        return subprocess.run(["git", "--version"], capture_output=True).returncode == 0
    except OSError:
        return False


def menu():
    while True:
        show_banner()
        try:
            choice = input(f"\n{C_TITLE}Выбери пункт и нажми Enter: {C_END}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "1":
            action_demo()
        elif choice == "2":
            action_check()
        elif choice == "3":
            action_config()
        elif choice == "4":
            action_help()
        elif choice == "5":
            action_doctor()
        elif choice == "6":
            action_last_findings()
        elif choice in ("0", "q", "Q", "exit"):
            print("Пока!")
            return 0
        else:
            err("Нет такого пункта. Введи число от 0 до 5.")


def main():
    argv = [a for a in sys.argv[1:] if a.strip()]
    if argv:
        # Аргумент задаёт путь к репозиторию, в том числе при перетаскивании на run.bat.
        action_check(Path(argv[0]))
        return 0
    # Отсутствие pipeline.py рядом со скриптом может указывать на запуск из архива.
    if not (HERE / "pipeline.py").exists():
        err("Рядом с run.py нет pipeline.py — скорее всего файл запущен внутри архива.")
        err("Распакуй архив ЦЕЛИКОМ (правый клик — «Извлечь всё») и запускай из распакованной папки.")
        pause()
        return 2
    return menu()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nПрервано.")
        sys.exit(130)
