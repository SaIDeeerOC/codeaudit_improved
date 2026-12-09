import ast
import json
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from .core import CoverageIssue, Finding, PROJECT_ROOT, iter_files, rel

SECRET_RE: list[tuple[str, re.Pattern[str], str, str]] = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}"), "critical", "Ключ доступа AWS (access key id)"),
    ("aws-secret-key", re.compile(r"(?i)aws(?:.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]"), "critical", "Секретный ключ AWS"),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "critical", "Приватный ключ в коде"),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "critical", "Токен GitHub"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "critical", "Ключ Google API"),
    ("stripe-api-key", re.compile(r"\b(?:sk|rk)_(?:test|live)_[0-9a-zA-Z]{24,}\b"), "critical", "Ключ Stripe (секретный)"),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,}\b"), "critical", "Токен Slack"),
    ("telegram-bot-token", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b"), "critical", "Токен бота Telegram"),
    ("jwt-token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "high", "JWT-токен в коде"),
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.\-]{1,30}://[^/\s:@]{1,64}:[^/\s:@]{1,64}@"), "high", "Учётные данные в адресе (user:pass@host)"),
    ("hardcoded-credential", re.compile(
        r"""(?i)[a-z0-9_]*(?:password|passwd|secret|api[_-]?key|token)[a-z0-9_]*\s*[:=]\s*['"][^'"\s]{8,}['"]"""),
     "high", "Похоже на пароль/токен, заданный прямо в коде"),
    ("azure-connection-string", re.compile(
        r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+;"), "critical",
     "Строка подключения Azure (хранилище)"),
    ("mailgun-api-key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), "critical", "Ключ API Mailgun"),
    ("twilio-auth-token", re.compile(r"(?i)twilio.{0,30}['\"]?[A-Fa-f0-9]{32}['\"]?"), "critical",
     "Токен аутентификации Twilio"),
    ("heroku-api-key", re.compile(
        r"(?i)heroku.{0,30}['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?"),
     "critical", "Ключ API Heroku"),
    ("artifactory-token", re.compile(r"\bAKC[a-zA-Z0-9+/=]{20,}\b"), "critical", "Токен Artifactory"),
    ("npm-token", re.compile(r"\bnpm_[a-zA-Z0-9]{36,}\b"), "critical", "Токен npm"),
    ("rubygems-api-key", re.compile(r"(?i)rubygems.{0,30}['\"]?[a-fA-F0-9]{32}['\"]?"), "critical",
     "Ключ API RubyGems"),
]

SRC_SUFFIXES: set[str] = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".h", ".cpp", ".cs", ".go", ".php", ".rb", ".rs", ".sh"}
JS_SUFFIXES: set[str] = {".js", ".ts", ".jsx", ".tsx"}
PATTERN_RULE = tuple[str, set[str] | None, re.Pattern[str], str, str]
PATTERN_RULES: list[PATTERN_RULE] = [
    ("js-eval", JS_SUFFIXES, re.compile(r"\beval\s*\(|new\s+Function\s*\("), "high", "eval/Function: выполнение произвольного кода"),
    ("js-innerhtml", JS_SUFFIXES, re.compile(r"\.innerHTML\s*=|document\.write\s*\("), "medium", "Возможный XSS (innerHTML/document.write)"),
    ("js-exec-concat", JS_SUFFIXES, re.compile(r"\bexec(?:Sync)?\s*\([^)]*(?:\+|\$\{)"), "high", "Конкатенация в exec - инъекция команд"),
    ("c-unsafe-func", {".c", ".h", ".cpp"}, re.compile(r"\b(?:gets|strcpy|strcat|sprintf)\s*\("), "high", "Небезопасная функция C (переполнение буфера)"),
    ("c-system", {".c", ".h", ".cpp"}, re.compile(r"\bsystem\s*\("), "medium", "system(): риск инъекции команд"),
    ("php-eval", {".php"}, re.compile(r"\beval\s*\(|\bsystem\s*\(\s*\$_(?:GET|POST|REQUEST)"), "high", "Выполнение недоверенного кода/команд в PHP"),
    ("php-sqli", {".php"}, re.compile(r"(?:mysql_query|mysqli_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST)"), "high", "SQL-инъекция: пользовательский ввод в запросе"),
    ("java-exec", {".java"}, re.compile(r"Runtime\.getRuntime\(\)\.exec"), "medium", "Runtime.exec: риск инъекции команд"),
    ("java-weak-hash", {".java"}, re.compile(r'MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"'), "medium", "Слабый хеш-алгоритм"),
    ("go-deserialization", {".go"}, re.compile(r"\bgob\.NewDecoder\s*\("), "medium", "Десериализация Gob (Go) из недоверенного источника"),
    ("go-ssrf", {".go"}, re.compile(r"\bhttp\.Get\s*\([^)]*(?:\+|fmt\.Sprint|os\.Getenv)"), "high",
     "SSRF: URL собирается динамически в http.Get (Go)"),
    ("go-cmd-injection", {".go"}, re.compile(r"\bexec\.Command\s*\([^)]*(?:\+|fmt\.Sprint)"), "high",
     "Инъекция команд: аргументы exec.Command собираются динамически (Go)"),
    ("rust-unsafe", {".rs"}, re.compile(r"\bunsafe\b"), "medium", "Блок unsafe в Rust — отключены проверки безопасности компилятора"),
    ("rust-cmd-injection", {".rs"}, re.compile(r"\bstd::process::Command\b.*(?:\.arg\s*\([^)]*\+|format!)"), "high",
     "Инъекция команд в Rust: динамические аргументы Command"),
    ("rust-insecure-random", {".rs"}, re.compile(r"\bthread_rng\s*\("), "medium",
     "thread_rng не криптографически стойкий генератор (Rust)"),
    ("ruby-marshal", {".rb"}, re.compile(r"\bMarshal\.load\s*\("), "medium",
     "Marshal.load небезопасна для недоверенных данных (Ruby)"),
    ("ruby-cmd-injection", {".rb"}, re.compile(r"\b(?:system|exec|`)\s*\([^)]*(?:\+|\#\{)"), "high",
     "Инъекция команд в Ruby: динамическая строка в system/exec"),
    ("ruby-insecure-random", {".rb"}, re.compile(r"\bsrand\s*\("), "medium", "srand с фиксированным_seed — предсказуемые случайные числа (Ruby)"),
    ("csharp-binaryformatter", {".cs"}, re.compile(r"\bBinaryFormatter\b"), "medium",
     "BinaryFormatter небезопасен для десериализации (C#)"),
    ("csharp-cmd-injection", {".cs"}, re.compile(r"\bProcess\.Start\s*\([^)]*(?:\+|\$)"), "high",
     "Инъекция команд в C#: Process.Start с динамической строкой"),
    ("csharp-ssrf", {".cs"}, re.compile(r"\bnew\s+(?:WebClient|HttpClient)\s*\("), "medium",
     "SSRF: WebClient/HttpClient с динамическим URL (C#)"),
    ("sh-curl-pipe", {".sh"}, re.compile(r"curl[^|\n]*\|\s*(?:ba)?sh"), "high", "Выполнение скрипта из сети без проверки"),
    ("chmod-777", None, re.compile(r"chmod\s+(?:-R\s+)?777"), "medium", "Права 777 на файлы"),
]


def _batches(root: str | Path, cfg: dict[str, object], suffixes: set[str] | None,
             size: int = 100, coverage: CoverageIssue | None = None) -> Iterator[list[str]]:
    batch: list[str] = []
    for path in iter_files(root, cfg, suffixes, coverage=coverage):  # type: ignore[arg-type]
        batch.append(str(path))
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def _checked_output(result: tuple[int, str, str], tool: str,
                    allowed_codes: tuple[int, ...] = (0, 1)) -> str:
    if result[0] not in allowed_codes:
        raise RuntimeError(f"{tool} завершился с кодом {result[0]}: {result[2].strip()}")
    return result[1]


def tool_ruff(root: str | Path, cfg: dict[str, object],
              coverage: CoverageIssue | None = None) -> list[Finding] | None:
    files = list(_batches(root, cfg, {".py"}, coverage=coverage))  # type: ignore[arg-type]
    out: list[Finding] = []
    for batch in files:
        if shutil.which("ruff") is None:
            return None
        try:
            p = subprocess.run(
                ["ruff", "check", "--output-format", "json", "--select", "E,F,W,B,N,S,C90", *batch],
                cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                stdin=subprocess.DEVNULL)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "timeout"
        if code not in (0, 1):
            raise RuntimeError(f"ruff завершился с кодом {code}: {stderr.strip()}")
        for item in json.loads(stdout or "[]"):
            code = item["code"]
            category = ("vulnerability" if code.startswith("S")
                        else "error" if code[0] in "FB" or code.startswith("E9")
                        else "style")
            severity = "medium" if category in ("vulnerability", "error") else "low"
            out.append(Finding(category, "ruff", severity, code, item["message"],
                               rel(root, item["filename"]), item["location"]["row"]))
    return out


def tool_bandit(root: str | Path, cfg: dict[str, object],
                coverage: CoverageIssue | None = None) -> list[Finding] | None:
    out: list[Finding] = []
    for batch in _batches(root, cfg, {".py"}, coverage=coverage):  # type: ignore[arg-type]
        if shutil.which("bandit") is None:
            return None
        try:
            p = subprocess.run(["bandit", "-f", "json", "-q", *batch], cwd=root,
                               capture_output=True, text=True, encoding="utf-8", errors="replace",
                               stdin=subprocess.DEVNULL)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "timeout"
        if code not in (0, 1):
            raise RuntimeError(f"bandit завершился с кодом {code}: {stderr.strip()}")
        m = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}
        out.extend(Finding("vulnerability", "bandit", m.get(item["issue_severity"], "low"),
                           item["test_id"], item["issue_text"], rel(root, item["filename"]),
                           item["line_number"])
                    for item in json.loads(stdout or "{}").get("results", []))
    return out


def tool_semgrep(root: str | Path, cfg: dict[str, object],
                 coverage: CoverageIssue | None = None) -> list[Finding] | None:
    semgrep_config = cfg["tools"]["semgrep_config"]
    if semgrep_config == "auto":
        if cfg["tools"].get("offline", True):
            return None
    else:
        semgrep_config = str(Path(semgrep_config) if Path(semgrep_config).is_absolute()
                             else PROJECT_ROOT / semgrep_config)
        if not Path(semgrep_config).exists():
            return None
    out: list[Finding] = []
    for batch in _batches(root, cfg, SRC_SUFFIXES, coverage=coverage):  # type: ignore[arg-type]
        if shutil.which("semgrep") is None:
            return None
        try:
            p = subprocess.run(
                ["semgrep", "scan", "--config", semgrep_config, "--json",
                 "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids", *batch],
                cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                stdin=subprocess.DEVNULL, timeout=1800)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "timeout"
        if code not in (0,):
            raise RuntimeError(f"semgrep завершился с кодом {code}: {stderr.strip()}")
        m = {"INFO": "low", "WARNING": "medium", "ERROR": "high"}
        out.extend(Finding("vulnerability", "semgrep", m.get(item["extra"].get("severity"), "low"),
                           item["check_id"], item["extra"].get("message", ""), item["path"],
                           item["start"]["line"])
                    for item in json.loads(stdout or "{}").get("results", []))
    return out


def tool_gitleaks(root: str | Path, cfg: dict[str, object]) -> list[Finding] | None:
    if shutil.which("gitleaks") is None:
        return None
    with tempfile.TemporaryDirectory() as td:
        report_path = Path(td) / "g.json"
        pathspecs = ["--all", "--", "."]
        excluded = list(cfg["scan"]["exclude_dirs"])
        for path in cfg["scan"].get("_exclude_paths", []):
            try:
                excluded.append(Path(path).resolve().relative_to(root).as_posix())  # type: ignore[arg-type]
            except ValueError:
                continue
        for path in excluded:
            normalized = path.strip("/\\")
            if normalized:
                pathspecs.append(f":(exclude){normalized}/**")
        max_megabytes = max(1, cfg["scan"]["max_file_kb"] // 1024)
        try:
            p = subprocess.run(
                ["gitleaks", "git", "--log-opts", " ".join(pathspecs),
                 "--max-target-megabytes", str(max_megabytes), "--report-format", "json",
                 "--report-path", str(report_path), "--no-banner", "--exit-code", "0", str(root)],
                cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                stdin=subprocess.DEVNULL)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "timeout"
        if code not in (0,):
            raise RuntimeError(f"gitleaks завершился с кодом {code}: {stderr.strip()}")
        data = json.loads(report_path.read_text(encoding="utf-8") or "[]") if report_path.exists() else []
    return [Finding("secret", "gitleaks", "critical", item["RuleID"], item["Description"],
                    item["File"], item["StartLine"], item["Commit"][:10]) for item in data]


def tool_shellcheck(root: str | Path, cfg: dict[str, object],
                    coverage: CoverageIssue | None = None) -> list[Finding] | None:
    if shutil.which("shellcheck") is None:
        return None
    files = [str(path) for path in iter_files(root, cfg, {".sh"}, coverage=coverage)]  # type: ignore[arg-type]
    if not files:
        return []
    out: list[Finding] = []
    for start in range(0, len(files), 100):
        try:
            p = subprocess.run(["shellcheck", "-f", "json", *files[start:start + 100]], cwd=root,
                               capture_output=True, text=True, encoding="utf-8", errors="replace",
                               stdin=subprocess.DEVNULL)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "timeout"
        if code not in (0, 1):
            raise RuntimeError(f"shellcheck завершился с кодом {code}: {stderr.strip()}")
        m = {"error": "medium", "warning": "low", "info": "info", "style": "info"}
        out.extend(Finding("style", "shellcheck", m.get(item["level"], "low"),
                           f"SC{item['code']}", item["message"], rel(root, item["file"]), item["line"])
                    for item in json.loads(stdout or "[]"))
    return out


def _dynamic_sql(node: ast.Call) -> bool:
    if not node.args:
        return False
    arg = node.args[0]
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return not (isinstance(arg.left, ast.Constant) and isinstance(arg.right, ast.Constant))
    return isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format"


def _is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _read_text(path: Path, root: str | Path,
               coverage: CoverageIssue | None) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        if coverage is None:
            raise
        coverage.add_issue(CoverageIssue(rel(root, path), "read-error", str(error), True))
        return None


def builtin_python(root: str | Path, cfg: dict[str, object],
                   skip: set[str] | None = None,
                   coverage: CoverageIssue | None = None) -> list[Finding]:
    out: list[Finding] = []
    for path in iter_files(root, cfg, {".py"}, skip=skip, label="builtin-python", coverage=coverage):  # type: ignore[arg-type]
        filename = rel(root, path)
        source = _read_text(path, root, coverage)
        if source is None:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError as error:
            out.append(Finding("error", "builtin", "high", "syntax-error", str(error.msg),
                               filename, error.lineno or 0))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = ast.unparse(node.func)
                keywords = {key.arg: key.value for key in node.keywords if key.arg}

                def vulnerability(severity: str, rule: str, message: str) -> None:
                    out.append(Finding("vulnerability", "builtin", severity, rule, message,
                                       filename, node.lineno))

                if name in ("eval", "exec"):
                    vulnerability("high", "dangerous-eval", f"Вызов {name}() - риск выполнения произвольного кода")
                elif name in ("pickle.loads", "pickle.load", "yaml.load"):
                    vulnerability("medium", "unsafe-deserialization", f"{name}() небезопасна для недоверенных данных")
                if name.startswith("subprocess.") and _is_const(keywords.get("shell"), True):
                    vulnerability("medium", "shell-true", "subprocess с shell=True - риск инъекции команд")
                if name.endswith((".execute", ".executemany", ".executescript")) and _dynamic_sql(node):
                    vulnerability("high", "sql-injection", "SQL-запрос собирается из строк - используйте параметры")
                if name in ("hashlib.md5", "hashlib.sha1"):
                    vulnerability("medium", "weak-hash", f"{name}: слабый хеш-алгоритм")
                if _is_const(keywords.get("verify"), False):
                    vulnerability("medium", "tls-verify-disabled", "Отключена проверка TLS-сертификата")
                if name.endswith(".run") and _is_const(keywords.get("debug"), True):
                    vulnerability("medium", "debug-enabled", "Включён debug-режим приложения")
                if name == "tempfile.mktemp":
                    vulnerability("low", "insecure-tempfile", "tempfile.mktemp подвержена гонке (TOCTOU)")
            elif isinstance(node, ast.ExceptHandler) and node.type is None:
                out.append(Finding("style", "builtin", "low", "bare-except", "Голый except:",
                                   filename, node.lineno))
    return out


def _resolve_import(root: Path, current: Path, module: str | None, level: int) -> Path | None:
    """Resolve an import to a project file path, or None if it is external/stdlib."""
    if level > 0:
        base = current.parent
        for _ in range(level - 1):
            base = base.parent
        if module is None:
            # from . import X -> edge to the package __init__.py
            cand = base / "__init__.py"
            if cand.exists() and cand.is_relative_to(root):
                return cand
            return None
        base = base / Path(*module.split("."))
    else:
        base = root / Path(*module.split(".")) if module else root
    for cand in (base.with_suffix(".py"), base / "__init__.py"):
        if cand.exists() and cand.is_relative_to(root):
            return cand
    return None


def _find_cycles(edges: dict[Path, set[Path]], out: list[Finding], root: Path) -> None:
    """Detect circular imports via DFS and append one finding per back edge."""
    WHITE, GRAY, BLACK = 0, 1, 2
    color: dict[Path, int] = {node: WHITE for node in edges}
    stack: list[Path] = []

    def dfs(node: Path) -> None:
        color[node] = GRAY
        stack.append(node)
        for nxt in edges.get(node, ()):
            if nxt not in color:
                continue
            if color[nxt] == GRAY:
                out.append(Finding(
                    "error", "builtin", "high", "circular-import",
                    f"Циклический импорт: {rel(root, node)} → {rel(root, nxt)}",
                    str(node), 0))
            elif color[nxt] == WHITE:
                dfs(nxt)
        stack.pop()
        color[node] = BLACK

    for node in list(color):
        if color[node] == WHITE:
            dfs(node)


def builtin_python_lint(root: str | Path, cfg: dict[str, object],
                        skip: set[str] | None = None,
                        coverage: CoverageIssue | None = None) -> list[Finding]:
    style: dict[str, object] = cfg["style"]
    out: list[Finding] = []
    root_path = Path(root)
    import_edges: dict[Path, set[Path]] = {}

    def add(severity: str, rule: str, message: str, filename: str, line: int,
            category: str = "style") -> None:
        out.append(Finding(category, "builtin", severity, rule, message, filename, line))

    for path in iter_files(root, cfg, {".py"}, skip=skip, label="builtin-lint", coverage=coverage):  # type: ignore[arg-type]
        filename = rel(root, path)
        source = _read_text(path, root, coverage)
        if source is None:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        nodes = list(ast.walk(tree))
        used = {node.id for node in nodes if isinstance(node, ast.Name)}
        for node in nodes:
            if isinstance(node, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets):
                used |= {item.value for item in getattr(node.value, "elts", [])
                         if isinstance(item, ast.Constant)}
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        add("low", "wildcard-import", "Импорт `*` засоряет пространство имён", filename, node.lineno)
                        continue
                    name = alias.asname or alias.name.split(".")[0]
                    if name not in used and path.name != "__init__.py":
                        add("low", "unused-import", f"Неиспользуемый импорт «{name}»", filename, node.lineno)
                edges = import_edges.setdefault(path, set())
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        target = _resolve_import(root_path, path, alias.name, 0)
                        if target is not None:
                            edges.add(target)
                elif isinstance(node, ast.ImportFrom):
                    target = _resolve_import(root_path, path, node.module, node.level or 0)
                    if target is not None:
                        edges.add(target)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                complexity = 1
                for child in ast.walk(node):
                    if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
                                          ast.IfExp, ast.comprehension)):
                        complexity += 1
                    elif isinstance(child, ast.BoolOp):
                        complexity += len(child.values) - 1
                if complexity > style["max_complexity"]:
                    add("medium", "high-complexity",
                        f"Цикломатическая сложность {complexity} > {style['max_complexity']} ({node.name})",
                        filename, node.lineno)
                length = (node.end_lineno or node.lineno) - node.lineno + 1
                if length > style["max_function_lines"]:
                    add("low", "long-function", f"Функция {node.name}: {length} строк", filename, node.lineno)
                if len(node.args.args) + len(node.args.kwonlyargs) > style["max_args"]:
                    add("low", "too-many-args", f"Слишком много аргументов у {node.name}", filename, node.lineno)
                if not re.match(r"^_*[a-z][a-z0-9_]*_*$", node.name) and not (
                        node.name.startswith("__") and node.name.endswith("__")):
                    add("low", "naming-function", f"Имя функции «{node.name}» не в snake_case",
                        filename, node.lineno)
                defaults = node.args.defaults + [default for default in node.args.kw_defaults if default is not None]
                for default in defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                            isinstance(default, ast.Call) and ast.unparse(default.func) in ("list", "dict", "set")):
                        add("medium", "mutable-default", "Изменяемое значение аргумента по умолчанию",
                            filename, default.lineno, "error")
            elif isinstance(node, ast.ClassDef) and not re.match(r"^_?[A-Z][A-Za-z0-9]*$", node.name):
                add("low", "naming-class", f"Имя класса «{node.name}» не в CapWords", filename, node.lineno)
            elif isinstance(node, ast.Assert) and isinstance(node.test, ast.Tuple) and node.test.elts:
                add("medium", "assert-on-tuple", "assert на непустом кортеже всегда истинен",
                    filename, node.lineno, "error")
            elif isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops) \
                    and any(_is_const(item, None) for item in node.comparators):
                add("low", "none-comparison", "Сравнение с None через ==; используйте is", filename, node.lineno)
            if isinstance(node, (ast.Module, ast.ClassDef)):
                seen: set[str] = set()
                for statement in node.body:
                    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and not statement.decorator_list:
                        if statement.name in seen:
                            add("low", "redefined-function", f"Функция «{statement.name}» переопределена",
                                filename, statement.lineno, "error")
                        seen.add(statement.name)
    _find_cycles(import_edges, out, root_path)
    return out


def builtin_patterns(root: str | Path, cfg: dict[str, object],
                     skip: set[str] | None = None,
                     coverage: CoverageIssue | None = None) -> list[Finding]:
    out: list[Finding] = []
    for path in iter_files(root, cfg, SRC_SUFFIXES, skip=skip, label="builtin-patterns",  # type: ignore[arg-type]
                           coverage=coverage):
        filename = rel(root, path)
        source = _read_text(path, root, coverage)
        if source is None:
            continue
        for line_number, line in enumerate(source.splitlines(), 1):
            for rule, suffixes, pattern, severity, message in PATTERN_RULES:
                if (suffixes is None or path.suffix in suffixes) and pattern.search(line):
                    out.append(Finding("vulnerability", "builtin", severity, rule, message,
                                       filename, line_number))
    return out


def builtin_style(root: str | Path, cfg: dict[str, object],
                  skip: set[str] | None = None,
                  coverage: CoverageIssue | None = None) -> list[Finding]:
    style: dict[str, object] = cfg["style"]
    out: list[Finding] = []
    rules: dict[str, object] = cfg.get("scanning", {}).get("rules", {})  # type: ignore[assignment]
    for path in iter_files(root, cfg, SRC_SUFFIXES, skip=skip, label="builtin-style",  # type: ignore[arg-type]
                           coverage=coverage):
        filename = rel(root, path)
        text = _read_text(path, root, coverage)
        if text is None:
            continue
        lines = text.splitlines()
        trailing = [index for index, line in enumerate(lines, 1) if line != line.rstrip()]
        if trailing:
            out.append(Finding("style", "builtin", "info", "trailing-whitespace",
                               f"Пробелы в конце строки ({len(trailing)} шт.)", filename, trailing[0]))
        long_count = 0
        for index, line in enumerate(lines, 1):
            if len(line.expandtabs(4)) > style["max_line_length"] and long_count < 50:
                long_count += 1
                out.append(Finding("style", "builtin", "low", "line-too-long",
                                   f"Строка {len(line)} симв. > {style['max_line_length']}", filename, index))
            if re.search(r"\b(?:TODO|FIXME|XXX|HACK)\b", line):
                out.append(Finding("style", "builtin", "info", "todo-marker",
                                   "Маркер незавершённой работы", filename, index))
        if text and not text.endswith("\n"):
            out.append(Finding("style", "builtin", "info", "missing-eof-newline", "Нет перевода строки в конце файла",
                               filename, len(lines)))
        if path.suffix == ".py" and {" ", "\t"} <= {line[0] for line in lines if line[:1] in (" ", "\t")}:
            out.append(Finding("style", "builtin", "low", "mixed-indentation",
                               "Смешаны табы и пробелы в отступах", filename, 1))
        if rules.get("style_magic_numbers"):
            for index, line in enumerate(lines, 1):
                code = line.split("#", 1)[0]
                for match in re.finditer(r"\b(?!0\b|1\b|2\b|10\b|100\b|1000\b)\d{2,}\b", code):
                    out.append(Finding("style", "builtin", "info", "magic-number",
                                       f"Волшебное число {match.group(0)}", filename, index))
                    break
        if rules.get("style_commented_code"):
            for index, line in enumerate(lines, 1):
                if re.match(r"^\s*#\s*(?:def |async def |class |function |import |from |console\.(?:log|error|warn)|print\()", line):
                    out.append(Finding("style", "builtin", "info", "commented-code",
                                       "Закомментированный код", filename, index))
        if rules.get("style_dead_code"):
            terminator_stack: list[tuple[int, str]] = []
            for index, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip())
                while terminator_stack and terminator_stack[-1][0] >= indent:
                    terminator_stack.pop()
                if terminator_stack:
                    out.append(Finding("style", "builtin", "info", "dead-code",
                                       "Недостижимый код после return/raise/break/continue", filename, index))
                if re.match(r"^(?:return|raise|break|continue|throw)\b", stripped):
                    terminator_stack.append((indent, stripped))
    return out


def scan_text_for_secrets(text: str, filename: str, line_offset: int = 0,
                          commit: str = "", tool: str = "builtin") -> list[Finding]:
    out: list[Finding] = []
    for index, line in enumerate(text.splitlines(), 1):
        for rule, pattern, severity, message in SECRET_RE:
            if pattern.search(line):
                out.append(Finding("secret", tool, severity, rule, message, filename,
                                   line_offset or index, commit))
    return out


def builtin_secrets(root: str | Path, cfg: dict[str, object],
                    skip: set[str] | None = None,
                    coverage: CoverageIssue | None = None) -> list[Finding]:
    out: list[Finding] = []
    for path in iter_files(root, cfg, skip=skip, label="builtin-secrets", coverage=coverage):  # type: ignore[arg-type]
        try:
            data = path.read_bytes()
        except OSError as error:
            if coverage is not None:
                coverage.add_issue(CoverageIssue(rel(root, path), "read-error", str(error), True))
            continue
        if b"\0" in data[:2048]:
            continue
        out.extend(scan_text_for_secrets(data.decode(errors="replace"), rel(root, path)))
    return out