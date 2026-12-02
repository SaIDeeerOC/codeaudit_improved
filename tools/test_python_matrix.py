#!/usr/bin/env python3
"""Run the project test suite with explicitly selected local Python executables."""
import argparse
import signal
import subprocess
import sys
from pathlib import Path


def _interpreter_version(executable, run):
    result = run(
        [executable, "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"Не удалось запустить {executable}.")
    try:
        major, minor = (int(part) for part in result.stdout.strip().split(".", 1))
    except ValueError as error:
        raise RuntimeError(f"Интерпретатор вернул некорректную версию: {result.stdout!r}") from error
    return major, minor


def run_interpreter_tests(executable, root, config=None, out_dir=None, run=subprocess.run):
    try:
        major, minor = _interpreter_version(executable, run)
    except (OSError, RuntimeError) as error:
        print(f"[!!] {executable}: {error}", file=sys.stderr)
        return 1

    if (major, minor) < (3, 11):
        print(f"[!!] {executable}: Python {major}.{minor}; требуется Python 3.11+.", file=sys.stderr)
        return 1

    cmd = [executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    # config/out are for pipeline.py, not unittest; accepted for future extensibility

    print(f"\n=== Проверка на Python {major}.{minor}: {executable} ===", flush=True)
    try:
        result = run(cmd, cwd=root)
    except OSError as error:
        print(f"[!!] {executable}: {error}", file=sys.stderr)
        return 1
    return result.returncode


def run_interpreter_tests_detailed(executable, root, config=None, out_dir=None, run=subprocess.run):
    """Версия с детальным результатом для сводки."""
    try:
        major, minor = _interpreter_version(executable, run)
    except (OSError, RuntimeError) as error:
        return (executable, "неизвестно", False, str(error))

    if (major, minor) < (3, 11):
        return (executable, f"Python {major}.{minor}", False, "Требуется Python 3.11+")

    cmd = [executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    # config/out are for pipeline.py, not unittest; accepted for future extensibility

    try:
        result = run(cmd, cwd=root)
    except OSError as error:
        return (executable, f"Python {major}.{minor}", False, str(error))
    return (executable, f"Python {major}.{minor}", result.returncode == 0, "")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python", action="append", dest="interpreters", metavar="EXECUTABLE",
        help="путь к локальному Python 3.11+; параметр можно указать несколько раз")
    parser.add_argument(
        "--config", metavar="PATH",
        help="путь к файлу конфигурации для pipeline.py")
    parser.add_argument(
        "--out", metavar="DIR",
        help="директория для отчётов")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    interpreters = args.interpreters or [sys.executable]

    results = []
    interrupted = False

    def handle_interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True
        print("\n[!!] Прервано пользователем (Ctrl+C)", file=sys.stderr)
        sys.exit(130)

    signal.signal(signal.SIGINT, handle_interrupt)

    for executable in interpreters:
        if interrupted:
            break
        results.append(run_interpreter_tests_detailed(executable, root, args.config, args.out))

    passed = sum(1 for _, _, ok, _ in results if ok)
    failed = len(results) - passed

    print("\n=== Итоговая сводка ===")
    for exe, ver, ok, err in results:
        status = "ПРОЙДЕН" if ok else "ПРОВАЛЕН"
        extra = f" ({err})" if err else ""
        print(f"  {status}: {exe} [{ver}]{extra}")

    print(f"\nПройдено: {passed}, провалено: {failed} из {len(results)}.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
