#!/usr/bin/env python3
"""Локальный конвейер анализа качества кода и аудита Git.

Запуск: python3 pipeline.py /путь/к/репозиторию --out report
Код возврата: 0 - quality gate пройден, 1 - gate не пройден или скан неполный,
2 - ошибка запуска.
"""
import argparse
import concurrent.futures
import json
import os
import sys
import threading
import time
from collections import Counter
from pathlib import Path

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass

from codeaudit.cache import CACHEABLE, cache_load, cache_save, cached_stage
from codeaudit.baseline import baseline_diff, build_baseline, load_baseline, write_baseline
from codeaudit.config import load_config
from codeaudit.core import ScanCoverage, SEV, atomic_write_text
from codeaudit.fingerprints import fingerprinted_findings
from codeaudit.history import git_audit
from codeaudit.provenance import build_provenance, collect_tool_versions, version_satisfies
from codeaudit.reports import score_of, write_reports
from codeaudit.scanners import (builtin_patterns, builtin_python, builtin_python_lint,
                                builtin_secrets, builtin_style, tool_bandit, tool_gitleaks,
                                tool_ruff, tool_semgrep, tool_shellcheck)
from codeaudit.suppressions import apply_suppressions, load_suppressions

StageFunction = tuple[str, object, bool]


def _repo_identity(root: Path) -> str:
    return os.path.normcase(str(root.resolve()))


def _quality_gate(findings: list, cfg: dict[str, object],
                  scan_complete: bool) -> tuple[int, int, bool]:
    score = score_of(findings)
    high = sum(finding.severity in ("high", "critical") for finding in findings)
    passed = scan_complete and high <= int(cfg["gate"]["max_high"]) and score >= int(cfg["gate"]["min_score"])
    return score, high, passed


def _finding_records(findings: list,
                     fingerprints: dict[int, str] | None = None
                     ) -> list[dict[str, object]]:
    fingerprints = fingerprints or {
        id(finding): fingerprint for fingerprint, finding in fingerprinted_findings(findings)
    }
    return [{
        "fingerprint": fingerprints[id(finding)],
        "category": finding.category,
        "tool": finding.tool,
        "severity": finding.severity,
        "rule": finding.rule,
        "message": finding.message,
        "file": finding.file.replace("\\", "/"),
        "line": finding.line,
        "commit": finding.commit,
    } for finding in findings]


def _valid_history_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    score = entry.get("score")
    if type(score) is not int or not 0 <= score <= 100:
        return False
    if not isinstance(entry.get("repo_id"), str) or not isinstance(entry.get("date"), str):
        return False
    if type(entry.get("gate")) is not bool:
        return False
    severities = entry.get("severities")
    if not isinstance(severities, dict) or any(
            not isinstance(name, str) or type(count) is not int or count < 0
            for name, count in severities.items()):
        return False
    suppressed = entry.get("suppressed", 0)
    return type(suppressed) is int and suppressed >= 0


def _finding_lifecycle(current: list, previous_entries: list[dict[str, object]],
                       scan_complete: bool,
                       fingerprints: dict[int, str] | None = None
                       ) -> dict[str, object]:
    empty = {"available": False, "new": [], "reopened": [], "resolved": []}
    if not scan_complete:
        return empty
    records = _finding_records(current, fingerprints)
    current_by_id = {item["fingerprint"]: item for item in records}
    complete_history = [entry for entry in previous_entries if entry.get("scan_complete")]
    previous = complete_history[-1] if complete_history else None
    seen = {fingerprint for entry in complete_history
            for fingerprint in entry.get("finding_fingerprints", [])}
    previous_records = {
        item["fingerprint"]: item for item in previous.get("finding_records", [])
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str)
    } if previous else {}
    new = [item for key, item in current_by_id.items() if key not in seen]
    reopened = [item for key, item in current_by_id.items()
                if key in seen and key not in previous_records]
    resolved = [item for key, item in previous_records.items() if key not in current_by_id]
    return {"available": True, "new": new, "reopened": reopened, "resolved": resolved}


def _progress_text(completed: int, total: int, name: str, elapsed: float, width: int = 20) -> str:
    percent = int(completed * 100 / total) if total else 100
    filled = int(width * completed / total) if total else width
    bar = "#" * filled + "-" * (width - filled)
    return f"[{bar}] {completed}/{total} ({percent:3d}%) | {name} | {elapsed:.0f} с"


class _StageProgress:
    def __init__(self, completed: int, total: int, name: str, started: float,
                 no_progress: bool = False) -> None:
        self.completed = completed
        self.total = total
        self.name = name
        self.started = started
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.failed = False
        self.no_progress = no_progress

    def _render(self) -> None:
        elapsed = time.monotonic() - self.started
        print("\r" + _progress_text(self.completed, self.total, self.name, elapsed),
              end="", file=sys.stderr, flush=True)

    def __enter__(self) -> "_StageProgress":
        if not self.no_progress and sys.stderr.isatty():
            self._render()
            self.thread = threading.Thread(target=self._tick, daemon=True)
            self.thread.start()
        return self

    def _tick(self) -> None:
        while not self.stop_event.wait(1):
            self._render()

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc_value: BaseException | None,
                 traceback: object) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join()
        elapsed = time.monotonic() - self.started
        text = _progress_text(self.completed + 1, self.total, self.name, elapsed)
        status = " | ошибка" if exc_type or self.failed else " | готово"
        prefix = "\r" if self.thread else ""
        print(prefix + text + status, file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", nargs="?")
    parser.add_argument("--out", default="report")
    parser.add_argument("--config")
    parser.add_argument("--format", default=None,
                        help="форматы отчётов: json,md,html,sarif,csv,junit,all "
                             "(по умолчанию все существующие: json,md,html,sarif)")
    parser.add_argument("--severity-threshold", choices=SEV, default=None,
                        help="показывать в отчёте находки не ниже указанной критичности; "
                             "оценка и quality gate считаются по всем находкам без изменений")
    parser.add_argument("--baseline", help="путь к локальному baseline находок")
    parser.add_argument("--update-baseline", action="store_true",
                        help="показать diff и явно обновить baseline после полного сканирования")
    parser.add_argument("--show-baseline", help="показать содержимое baseline и завершить работу")
    parser.add_argument("--suppressions",
                        help="TOML-файл исключений; по умолчанию используется .codeaudit-suppressions.toml в репозитории")
    parser.add_argument("--no-cache", action="store_true",
                        help="сканировать все файлы заново, не использовать кэш прошлого прогона")
    parser.add_argument("--quiet", action="store_true", help="минимальный вывод в консоль")
    parser.add_argument("--verbose", action="store_true", help="подробный вывод в консоль")
    parser.add_argument("--no-progress", action="store_true",
                        help="отключить прогресс-бар (полезно в не-tty и CI режимах)")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1),
                        help="число параллельных сканирующих потоков")
    args = parser.parse_args(argv)

    allowed_formats = {"json", "md", "html", "sarif", "csv", "junit", "vscode", "patch", "all"}
    if args.format:
        formats = {item.strip() for item in args.format.split(",") if item.strip()}
        unknown = formats - allowed_formats
        if unknown:
            parser.error(f"неизвестные форматы --format: {', '.join(sorted(unknown))}; "
                         f"допустимые: {', '.join(sorted(allowed_formats))}")
        if "all" in formats:
            formats = {"json", "md", "html", "sarif", "csv", "junit", "vscode", "patch"}
    else:
        formats = {"json", "md", "html", "sarif"}

    if args.show_baseline:
        try:
            baseline = load_baseline(args.show_baseline)
        except ValueError as error:
            print(f"Ошибка baseline: {error}", file=sys.stderr)
            return 2
        print(f"Baseline для {baseline['repo_id']} ({len(baseline['findings'])} находок):")
        for item in baseline["findings"]:
            print(f"- {item['severity']} {item['tool']}/{item['rule']} "
                  f"{item['file']}:{item['line']} — {item['message']}")
        return 0
    if args.repo is None:
        parser.error("укажите репозиторий (или используйте --show-baseline)")
    if args.update_baseline and not args.baseline:
        print("Ошибка: --update-baseline требует --baseline PATH", file=sys.stderr)
        return 2
    root = Path(args.repo).resolve()
    if not root.is_dir():
        print("Каталог не найден", file=sys.stderr)
        return 2
    try:
        cfg = load_config(args.config)
    except ValueError as error:
        print(f"Ошибка конфигурации: {error}", file=sys.stderr)
        return 2
    repo_id = _repo_identity(root)
    baseline = None
    if args.baseline:
        baseline_path = Path(args.baseline).resolve()
        if baseline_path.exists():
            try:
                baseline = load_baseline(baseline_path, repo_id)
            except ValueError as error:
                print(f"Ошибка baseline: {error}", file=sys.stderr)
                return 2
        elif not args.update_baseline:
            print(f"Ошибка baseline: файл не найден: {baseline_path}", file=sys.stderr)
            return 2
    else:
        baseline_path = None
    suppressions_path = (Path(args.suppressions).resolve() if args.suppressions
                         else root / ".codeaudit-suppressions.toml")
    suppressions, expired_suppressions = [], []
    if args.suppressions or suppressions_path.exists():
        try:
            suppressions, expired_suppressions = load_suppressions(suppressions_path)
        except ValueError as error:
            print(f"Ошибка исключений: {error}", file=sys.stderr)
            return 2

    outdir = Path(args.out).resolve()
    if outdir == root:
        print("Папка отчёта не должна совпадать с корнем проверяемого репозитория", file=sys.stderr)
        return 2
    try:
        relative_out = outdir.relative_to(root)
    except ValueError:
        relative_out = None
    if relative_out is not None:
        cfg["scan"]["_exclude_paths"] = [str(outdir)]

    started = time.monotonic()
    outdir.mkdir(parents=True, exist_ok=True)
    findings, notes, failed_stages = [], [], []
    cache = None if args.no_cache or relative_out is not None else cache_load(outdir, args.config)
    if relative_out is not None and not args.no_cache:
        notes.append("Кэш отключён: каталог отчёта расположен внутри проверяемого репозитория.")
    coverage = ScanCoverage()
    tool_versions, version_errors = collect_tool_versions()
    for name, error in version_errors.items():
        notes.append(f"{name}: {error}")
    required_tools = set(cfg["tools"]["required"])
    requirement_failures = set()
    for name in sorted(required_tools):
        if name not in tool_versions:
            requirement_failures.add(name)
    for name, constraint in cfg["tools"]["versions"].items():
        if not version_satisfies(tool_versions.get(name), constraint):
            requirement_failures.add(name)
            notes.append(f"{name}: версия {tool_versions.get(name, 'не обнаружена')} "
                         f"не соответствует ограничению {constraint}")
    if requirement_failures:
        notes.append("Не выполнены требования к анализаторам: " +
                     ", ".join(sorted(requirement_failures)))
    stages = [
        ("ruff", tool_ruff, True), ("bandit", tool_bandit, True),
        ("semgrep", tool_semgrep, True), ("gitleaks", tool_gitleaks, False),
        ("shellcheck", tool_shellcheck, True),
        ("builtin-python", builtin_python, True), ("builtin-lint", builtin_python_lint, True),
        ("builtin-patterns", builtin_patterns, True), ("builtin-style", builtin_style, True),
        ("builtin-secrets", builtin_secrets, True), ("git-audit", git_audit, False),
    ]
    reused_total = 0
    lock = threading.Lock()
    parallel = args.jobs > 1

    def run_stage(name: str, function, coverage_aware: bool) -> None:
        nonlocal reused_total
        if not args.quiet:
            with lock:
                print(f"[..] {name}: работаю...", flush=True)
        try:
            if cache is not None and name in CACHEABLE:
                result, reused = cached_stage(name, function, root, cfg, cache, coverage=coverage,
                                              lock=lock)
                with lock:
                    reused_total += reused
                    if reused:
                        notes.append(f"{name}: из кэша переиспользовано файлов: {reused}")
            else:
                result = function(root, cfg, coverage=coverage) if coverage_aware else function(root, cfg)
                reused = 0
        except Exception as error:
            failed_stages.append(name)
            notes.append(f"{name}: ошибка {error!r}")
            with lock:
                print(f"[!!] {name}: ошибка (подробно в отчёте)", file=sys.stderr, flush=True)
            return
        if result is None:
            with lock:
                notes.append(f"{name}: не установлен или не настроен - пропущен")
                if name in required_tools:
                    requirement_failures.add(name)
                if not args.quiet:
                    print(f"[--] {name}: пропущен (не установлен/не настроен)", flush=True)
            return
        with lock:
            if not args.quiet:
                print(f"[ok] {name}: {len(result)}" +
                      (f" (файлов из кэша: {reused})" if reused else ""))
            findings.extend(result)

    if parallel:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
            futures = [executor.submit(run_stage, name, fn, cov)
                       for name, fn, cov in stages]
            concurrent.futures.wait(futures)
    else:
        for index, (name, function, coverage_aware) in enumerate(stages):
            stage_started = time.monotonic()
            with _StageProgress(index, len(stages), name, stage_started,
                                no_progress=args.no_progress) as stage_progress:
                try:
                    if cache is not None and name in CACHEABLE:
                        result, reused = cached_stage(name, function, root, cfg, cache, coverage=coverage,
                                                      lock=lock)
                        reused_total += reused
                        if reused:
                            notes.append(f"{name}: из кэша переиспользовано файлов: {reused}")
                    else:
                        result = function(root, cfg, coverage=coverage) if coverage_aware else function(root, cfg)
                        reused = 0
                except Exception as error:
                    failed_stages.append(name)
                    notes.append(f"{name}: ошибка {error!r}")
                    print(f"[!!] {name}: ошибка (подробно в отчёте)", file=sys.stderr, flush=True)
                    stage_progress.failed = True
                    continue
                if result is None:
                    notes.append(f"{name}: не установлен или не настроен - пропущен")
                    if name in required_tools:
                        requirement_failures.add(name)
                    if not args.quiet:
                        print(f"[--] {name}: пропущен (не установлен/не настроен)", flush=True)
                    continue
                if not args.quiet:
                    print(f"[ok] {name}: {len(result)}" +
                          (f" (файлов из кэша: {reused})" if reused else ""))
                findings.extend(result)

    if cache is not None:
        try:
            cache_save(outdir, cache)
        except OSError as error:
            notes.append(f"Кэш не сохранён: {error!r}")
            print(f"[!!] Кэш не сохранён: {error}", file=sys.stderr, flush=True)

    findings = list({(finding.tool, finding.rule, finding.file, finding.line, finding.commit): finding
                     for finding in findings}.values())
    findings, suppressed_findings = apply_suppressions(findings, suppressions)
    if expired_suppressions:
        notes.append(f"Просроченных исключений: {len(expired_suppressions)}; соответствующие находки учитываются.")
        notes.extend(f"Просрочено исключение: {item.rule} в {item.file}; причина: {item.reason}; срок: {item.expires}"
                     for item in expired_suppressions)
    if suppressed_findings:
        notes.append(f"Исключено по .codeaudit-suppressions.toml: {len(suppressed_findings)} находок.")
    coverage_data = coverage.as_dict()
    if coverage_data["size_limited_files"]:
        notes.append(f"Файлов сверх лимита размера: {coverage_data['size_limited_files']}; см. сведения об охвате.")
    if coverage_data["errors"]:
        notes.append(f"Ошибок доступа к файлам или каталогам: {coverage_data['errors']}; скан неполный.")
    scan_complete = not failed_stages and not coverage.has_errors and not requirement_failures
    if failed_stages:
        notes.append("Неполный скан: ошибки этапов " + ", ".join(failed_stages))
    if requirement_failures:
        notes.append("Неполный скан: не выполнены требования к анализаторам " +
                     ", ".join(sorted(requirement_failures)))

    all_findings = findings
    fingerprint_map = {
        id(finding): fingerprint for fingerprint, finding in fingerprinted_findings(all_findings)
    }
    baseline_findings = []
    if baseline:
        baseline_ids = {item["fingerprint"] for item in baseline["findings"]}
        baseline_pairs = [(fingerprint_map[id(finding)], finding) for finding in all_findings]
        baseline_findings = [finding for fingerprint, finding in baseline_pairs
                             if fingerprint in baseline_ids]
        findings = [finding for fingerprint, finding in baseline_pairs
                    if fingerprint not in baseline_ids]
        if baseline_findings:
            notes.append(f"Совпавших baseline-находок: {len(baseline_findings)}; они не влияют на score/gate.")

    score, high, gate_ok = _quality_gate(findings, cfg, scan_complete)

    history_path = outdir / "history.jsonl"
    previous = []
    history_text = history_path.read_text(encoding="utf-8") if history_path.exists() else ""
    for line in history_text.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if _valid_history_entry(entry):
            previous.append(entry)
    previous_same = [entry for entry in previous if entry["repo_id"] == repo_id]
    finding_changes = _finding_lifecycle(all_findings, previous_same, scan_complete, fingerprint_map)
    records = _finding_records(all_findings, fingerprint_map)
    entry = {"date": time.strftime("%Y-%m-%dT%H:%M:%S"), "repo": root.name, "repo_id": repo_id,
             "score": score, "gate": gate_ok,
             "severities": dict(Counter(finding.severity for finding in findings)),
             "suppressed": len(suppressed_findings), "scan_complete": scan_complete,
             "finding_fingerprints": [item["fingerprint"] for item in records],
             "finding_records": records, "finding_changes": finding_changes}
    delta = score - previous_same[-1]["score"] if previous_same else None
    provenance = build_provenance(root, args.config, cfg, tool_versions)
    notes.extend(provenance.get("metadata_errors", []))
    if args.update_baseline:
        if not scan_complete:
            notes.append("Baseline не обновлён: требуется полное сканирование.")
            print("Baseline не обновлён: сканирование неполное.", file=sys.stderr)
        else:
            updated_baseline = build_baseline(repo_id, all_findings)
            added, removed = baseline_diff(baseline, updated_baseline)
            print(f"Diff baseline: +{len(added)} новых, -{len(removed)} удалённых.")
            for item in added:
                print(f"+ {item['severity']} {item['tool']}/{item['rule']} "
                      f"{item['file']}:{item['line']} — {item['message']!r}")
            for item in removed:
                print(f"- {item['severity']} {item['tool']}/{item['rule']} "
                      f"{item['file']}:{item['line']} — {item['message']!r}")
            try:
                approval = input("Сохранить этот baseline? [y/N]: ").strip().lower()
            except EOFError:
                approval = ""
            if approval in ("y", "yes", "д", "да"):
                write_baseline(baseline_path, updated_baseline)
                print(f"Baseline сохранён: {baseline_path}")
            else:
                notes.append("Baseline не обновлён: подтверждение не дано.")
                print("Baseline не обновлён.")
    separator = "\n" if history_text and not history_text.endswith("\n") else ""
    atomic_write_text(history_path, history_text + separator + json.dumps(entry, ensure_ascii=False) + "\n")
    elapsed = time.monotonic() - started
    report_findings = findings
    if args.severity_threshold is not None:
        min_index = SEV.index(args.severity_threshold)
        report_findings = [f for f in findings if SEV.index(f.severity) >= min_index]
    write_reports(outdir, root, report_findings, score, gate_ok, notes,
                  history=previous_same[-9:] + [dict(entry, current=True)], delta=delta,
                  elapsed=elapsed, scan_complete=scan_complete,
                  suppressed_findings=suppressed_findings, coverage=coverage_data,
                  baseline_findings=baseline_findings, finding_changes=finding_changes,
                  provenance=provenance, fingerprints=fingerprint_map, formats=formats)
    print(f"Оценка {score}/100, high+critical={high}, gate={'OK' if gate_ok else 'FAILED'}; "
          f"отчёты: {args.out}/")
    if not scan_complete:
        print("Сканирование неполное; quality gate считается не пройденным.")
    if delta is not None:
        print(f"Динамика: {previous_same[-1]['score']} -> {score} ({delta:+d} к прошлому прогону)")
    if suppressed_findings:
        print(f"Исключено по причине и сроку: {len(suppressed_findings)} находок (см. отчёт).")
    cache_message = f"; из кэша переиспользовано файлов: {reused_total}" if reused_total else ""
    print(f"Готово за {elapsed:.1f} с{cache_message}")
    return 0 if gate_ok else 1


if __name__ == "__main__":
    sys.exit(main())
