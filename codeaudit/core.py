import os
import stat
import shutil
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

SEV = ["info", "low", "medium", "high", "critical"]
WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 8, "critical": 20}
PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Finding:
    category: str
    tool: str
    severity: str
    rule: str
    message: str
    file: str = ""
    line: int = 0
    commit: str = ""


@dataclass(frozen=True)
class CoverageIssue:
    file: str
    reason: str
    detail: str
    blocks_gate: bool
    size_bytes: int | None = None


class ScanCoverage:
    def __init__(self) -> None:
        self.files: set[str] = set()
        self._issues: dict[tuple[str, str], CoverageIssue] = {}

    def add_file(self, path: str) -> None:
        self.files.add(path)

    def add_issue(self, issue: CoverageIssue) -> None:
        self._issues[(issue.file, issue.reason)] = issue

    @property
    def issues(self) -> list[CoverageIssue]:
        return sorted(self._issues.values(), key=lambda issue: (issue.file, issue.reason))

    @property
    def has_errors(self) -> bool:
        return any(issue.blocks_gate for issue in self._issues.values())

    def as_dict(self) -> dict[str, object]:
        issues = [
            {"file": issue.file, "reason": issue.reason, "detail": issue.detail,
             "blocks_gate": issue.blocks_gate, **(
                 {"size_bytes": issue.size_bytes} if issue.size_bytes is not None else {})}
            for issue in self.issues
        ]
        return {
            "files_considered": len(self.files),
            "size_limited_files": sum(not issue.blocks_gate for issue in self._issues.values()),
            "errors": sum(issue.blocks_gate for issue in self._issues.values()),
            "issues": issues,
        }


def progress(msg: str) -> None:
    print(f"  ... {msg}", file=sys.stderr, flush=True)


def atomic_write_text(path: str | Path, text: str) -> None:
    path = Path(path)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                prefix=f".{path.name}.", suffix=".tmp", delete=False) as stream:
            temporary_path = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass


def _record_file_error(coverage: ScanCoverage | None, root: Path, path: Path,
                       reason: str, error: Exception) -> None:
    if coverage is not None:
        coverage.add_issue(CoverageIssue(rel(root, path), reason, str(error), True))


def iter_files(root: str | Path, cfg: dict[str, object], suffixes: set[str] | None = None,
               skip: set[str] | None = None, label: str = "",
               coverage: ScanCoverage | None = None) -> Iterator[Path]:
    root = Path(root)
    root_resolved = root.resolve()
    ex = set(cfg["scan"]["exclude_dirs"])
    excluded_paths = [Path(path).resolve() for path in cfg["scan"].get("_exclude_paths", [])]
    limit = cfg["scan"]["max_file_kb"] * 1024
    n = 0

    def onerror(error: OSError) -> None:
        filename = getattr(error, 'filename', None) or root
        _record_file_error(coverage, root, Path(filename), "directory-read-error", error)

    def excluded(path: Path) -> bool:
        if ex & set(path.relative_to(root).parts):
            return True
        try:
            resolved = path.resolve()
        except OSError as error:
            _record_file_error(coverage, root, path, "path-error", error)
            return True
        return any(resolved == excluded_path or excluded_path in resolved.parents
                   for excluded_path in excluded_paths)

    for current, directories, filenames in os.walk(root, topdown=True, onerror=onerror, followlinks=False):
        directory = Path(current)
        directories[:] = [name for name in directories if not excluded(directory / name)]
        for name in filenames:
            path = directory / name
            if excluded(path):
                continue
            try:
                resolved = path.resolve(strict=True)
            except (OSError, RuntimeError) as error:
                _record_file_error(coverage, root, path, "path-error", error)
                continue
            if resolved != root_resolved and root_resolved not in resolved.parents:
                if coverage is not None:
                    coverage.add_issue(CoverageIssue(
                        rel(root, path), "external-path",
                        "Разрешённый путь указывает за пределы репозитория.",
                        True))
                continue
            path = resolved
            if suffixes and path.suffix not in suffixes:
                continue
            try:
                file_stat = path.stat()
            except OSError as error:
                _record_file_error(coverage, root, path, "stat-error", error)
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                continue
            relative = rel(root, path)
            if coverage is not None:
                coverage.add_file(relative)
            if file_stat.st_size > limit:
                if coverage is not None:
                    coverage.add_issue(CoverageIssue(
                        relative, "size-limit",
                        f"Размер {file_stat.st_size} байт превышает лимит {limit} байт.",
                        False, file_stat.st_size))
                continue
            if skip and str(path) in skip:
                continue
            n += 1
            if label and n % 5000 == 0:
                progress(f"{label}: просмотрено {n} файлов")
            yield path


def rel(root: str | Path, p: str | Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(Path(root)))
    except ValueError:
        return str(p)
