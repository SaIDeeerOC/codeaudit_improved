import csv
import html
import io
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from pathlib import PureWindowsPath
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

from .core import Finding, SEV, WEIGHT, atomic_write_text
from .fingerprints import fingerprinted_findings
from .suppressions import SuppressedFinding

REMEDIATION = {
    "dangerous-eval": "Замените динамическое выполнение явным разбором допустимых операций.",
    "sql-injection": "Используйте параметризованные запросы вместо сборки SQL из строк.",
    "shell-true": "Передавайте команду и аргументы списком; избегайте shell=True.",
    "hardcoded-credential": "Удалите секрет из кода, отзовите/замените его и храните вне репозитория.",
    "aws-access-key": "Отзовите ключ и проверьте историю Git: удаление из текущей версии недостаточно.",
    "private-key": "Считайте ключ скомпрометированным, замените его и удалите из истории Git.",
    "syntax-error": "Исправьте синтаксис в указанном файле и повторите проверку.",
    "tls-verify-disabled": "Включите проверку сертификата; не отключайте TLS-верификацию в production.",
    "weak-hash": "Для защиты целостности используйте современный криптографический хеш.",
}


def score_of(findings):
    return max(0, 100 - sum(WEIGHT[finding.severity] for finding in findings))


def _markdown_cell(value):
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


@dataclass(frozen=True)
class _ReportData:
    root: Path
    findings: list[Finding]
    baseline_findings: list[Finding]
    suppressed_findings: list[SuppressedFinding]
    score: int
    gate_ok: bool
    notes: list[str]
    history: list[dict] | None
    delta: int | None
    elapsed: float | None
    scan_complete: bool
    coverage: dict
    finding_changes: dict
    provenance: dict
    fingerprints: dict
    severities: Counter
    categories: Counter


def _finding_location(finding):
    location = (f"{finding.file}:{finding.line}" if finding.file and finding.line else finding.file
                or (f"commit {finding.commit}" if finding.commit else ""))
    if finding.file and finding.commit:
        location += f" @{finding.commit}"
    return location


def _sarif_rule_id(finding):
    return f"{finding.tool}/{finding.rule}"


def _sarif_level(severity):
    return "error" if severity in ("high", "critical") else "warning" if severity == "medium" else "note"


def _sarif_uri(filename):
    windows_path = PureWindowsPath(filename)
    if windows_path.is_absolute() and not Path(filename).is_absolute():
        return windows_path.as_uri(), False
    path = Path(filename)
    if path.is_absolute():
        return path.as_uri(), False
    return quote(path.as_posix(), safe="/-._~"), True


def _sarif_result(finding, rule_index, fingerprint, suppressed=None, baseline=False):
    result = {
        "ruleId": _sarif_rule_id(finding),
        "ruleIndex": rule_index,
        "level": _sarif_level(finding.severity),
        "message": {"text": finding.message},
        "properties": {"category": finding.category, "tool": finding.tool,
                       "severity": finding.severity},
    }
    if baseline:
        result["baselineState"] = "unchanged"
        result["properties"]["baseline"] = True
    if finding.file:
        uri, relative = _sarif_uri(finding.file)
        artifact = {"uri": uri}
        if relative:
            artifact["uriBaseId"] = "%SRCROOT%"
        physical_location = {"artifactLocation": artifact}
        if finding.line > 0:
            physical_location["region"] = {"startLine": finding.line}
        result["locations"] = [{"physicalLocation": physical_location}]
    if finding.commit:
        result["properties"]["commit"] = finding.commit
    if suppressed is not None:
        result["suppressions"] = [{
            "kind": "external",
            "status": "accepted",
            "justification": f"{suppressed.reason} (expires {suppressed.expires})",
        }]
    result["partialFingerprints"] = {"codeaudit/v2": fingerprint}
    return result


def _sarif_document(report):
    findings = [(finding, None, False) for finding in report.findings]
    findings.extend((finding, None, True) for finding in report.baseline_findings)
    findings.extend((item.finding, item, False) for item in report.suppressed_findings)
    visible = [finding for finding, _, _ in findings]
    fallback = {id(finding): fingerprint for fingerprint, finding in fingerprinted_findings(visible)}
    fingerprints = [report.fingerprints.get(id(finding), fallback[id(finding)])
                    for finding in visible]
    rule_levels = {}
    rule_properties = {}
    for finding, _, _ in findings:
        rule_id = _sarif_rule_id(finding)
        level = _sarif_level(finding.severity)
        rank = {"note": 0, "warning": 1, "error": 2}
        if rule_id not in rule_levels or rank[level] > rank[rule_levels[rule_id]]:
            rule_levels[rule_id] = level
        rule_properties[rule_id] = {"category": finding.category, "tool": finding.tool}

    rule_ids = sorted(rule_levels)
    rule_indices = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    rules = [{
        "id": rule_id,
        "name": rule_id.rsplit("/", 1)[-1],
        "shortDescription": {"text": rule_id.rsplit("/", 1)[-1]},
        "defaultConfiguration": {"level": rule_levels[rule_id]},
        "properties": rule_properties[rule_id],
    } for rule_id in rule_ids]
    results = [
        _sarif_result(finding, rule_indices[_sarif_rule_id(finding)], fingerprint,
                      suppressed, baseline)
        for (finding, suppressed, baseline), fingerprint in zip(findings, fingerprints)
    ]
    source_uri = report.root.resolve().as_uri()
    if not source_uri.endswith("/"):
        source_uri += "/"
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeAudit", "rules": rules}},
            "invocations": [{"executionSuccessful": report.scan_complete}],
            "originalUriBaseIds": {"%SRCROOT%": {"uri": source_uri}},
            "results": results,
            "properties": {
                "score": report.score,
                "gatePassed": report.gate_ok,
                "scanComplete": report.scan_complete,
                "coverage": report.coverage,
                "provenance": report.provenance,
                "findingChanges": report.finding_changes,
            },
        }],
    }


def _write_json_report(outdir, report, summary):
    visible = [*report.findings, *report.baseline_findings]
    fallback = {id(finding): fingerprint for fingerprint, finding in fingerprinted_findings(visible)}
    fingerprint_of = lambda finding: report.fingerprints.get(id(finding), fallback[id(finding)])
    data = {"summary": summary,
            "findings": [{**finding.__dict__, "fingerprint": fingerprint_of(finding)}
                         for finding in report.findings],
            "baseline_findings": [{**finding.__dict__, "fingerprint": fingerprint_of(finding)}
                                  for finding in report.baseline_findings],
            "suppressed_findings": [
                {**item.finding.__dict__, "suppression_reason": item.reason,
                 "suppression_expires": item.expires}
                for item in report.suppressed_findings],
            "coverage": report.coverage,
            "finding_changes": report.finding_changes,
            "provenance": report.provenance}
    atomic_write_text(outdir / "report.json", json.dumps(data, ensure_ascii=False, indent=2))


def _write_csv_report(outdir, report):
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["severity", "category", "tool", "rule", "file", "line", "message"])
    for finding in [*report.findings, *report.baseline_findings,
                    *(item.finding for item in report.suppressed_findings)]:
        writer.writerow([finding.severity, finding.category, finding.tool, finding.rule,
                         finding.file, str(finding.line), finding.message])
    atomic_write_text(outdir / "report.csv", buffer.getvalue())


def _write_junit_report(outdir, report):
    failures = 0
    cases = []
    for finding in report.findings:
        failed = finding.severity in ("high", "critical")
        if failed:
            failures += 1
        body = ""
        if failed:
            body = (f'<failure message="{xml_escape(finding.message)}" '
                    f'type="{xml_escape(finding.rule)}">{xml_escape(finding.message)}</failure>')
        cases.append(f'  <testcase name="{xml_escape(finding.rule)}" '
                     f'file="{xml_escape(finding.file)}" line="{finding.line}">{body}</testcase>')
    xml = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
           f"<testsuite name=\"CodeAudit\" tests=\"{len(report.findings)}\" "
           f"failures=\"{failures}\" errors=\"0\">\n"
           + "\n".join(cases) + "\n</testsuite>\n")
    atomic_write_text(outdir / "report.junit.xml", xml)


def _append_markdown_history(markdown, history, delta):
    if not history:
        return
    markdown.extend(["", "## Динамика проверок", ""])
    markdown.append(f"К прошлому прогону: **{delta:+d}**" if delta is not None
                    else "Первый прогон в этой папке отчётов - сравнивать не с чем.")
    markdown += ["", "| Дата | Оценка | high+critical | Gate |", "|---|---|---|---|"]
    for entry in history:
        if not isinstance(entry, dict):
            continue
        values = entry.get("severities", {})
        values = values if isinstance(values, dict) else {}
        high_count = _history_count(values.get("high")) + _history_count(values.get("critical"))
        score = _history_score(entry.get("score"))
        mark = " - текущий" if entry.get("current") else ""
        markdown.append(f"| {_markdown_cell(entry.get('date', '?'))}{mark} | "
                        f"{score} | {high_count} | "
                        f"{'OK' if entry.get('gate') is True else 'FAILED'} |")


def _history_count(value):
    return value if type(value) is int and value >= 0 else 0


def _history_score(value):
    return value if type(value) is int and 0 <= value <= 100 else "?"


def _score_chart_svg(report):
    history = [entry for entry in (report.history or []) if isinstance(entry, dict)]
    points = [(entry.get("date", ""), entry.get("score")) for entry in history
              if type(entry.get("score")) is int and 0 <= entry.get("score") <= 100]
    if len(points) < 2:
        return ""
    width, height, padding = 720, 260, 45
    dates = [point[0] for point in points]
    scores = [point[1] for point in points]
    x_step = (width - 2 * padding) / (len(points) - 1) if len(points) > 1 else 0
    y_top = padding
    y_bottom = height - padding
    path = []
    for index, score in enumerate(scores):
        x = padding + index * x_step
        y = y_bottom - (score / 100) * (y_bottom - y_top)
        path.append(f"{'L' if index else 'M'}{x:.1f},{y:.1f}")
    min_score, max_score = min(scores), max(scores)
    y_range = max(max_score - min_score, 10)
    labels_y = [min_score, (min_score + max_score) / 2, max_score]
    grid = ""
    for label in labels_y:
        y = y_bottom - ((label - min_score) / y_range) * (y_bottom - y_top)
        grid += f"<line x1=\"{padding}\" y1=\"{y:.1f}\" x2=\"{width - padding}\" y2=\"{y:.1f}\" "
        grid += f"stroke=\"var(--border)\" stroke-dasharray=\"2,2\"/><text x=\"{padding - 5}\" y=\"{y + 4:.1f}\" "
        grid += f"font-size=\"10\" fill=\"var(--muted)\" text-anchor=\"end\">{label:.0f}</text>"
    circles = "".join(
        f"<a href=\"#history-{html.escape(dates[index])}\"><circle cx=\"{padding + index * x_step:.1f}\" "
        f"cy=\"{y_bottom - (score / 100) * (y_bottom - y_top):.1f}\" "
        f"r=\"4\" fill=\"var(--accent)\" style=\"cursor:pointer;transition:r 0.2s\"><title>"
        f"{html.escape(dates[index])}: score {score}</title></circle></a>"
        for index, score in enumerate(scores))
    x_labels = "".join(
        f"<text x=\"{padding + index * x_step:.1f}\" y=\"{height - padding + 16}\" "
        f"font-size=\"10\" fill=\"var(--muted)\" text-anchor=\"middle\">{html.escape(dates[index])}</text>"
        for index in range(len(dates)))
    return (f"<h2>Динамика оценки</h2>"
            f"<svg width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\" "
            f"role=\"img\" aria-label=\"Динамика оценки\" style=\"max-width:100%;height:auto\">"
            f"<style>"
            f"@keyframes draw{{from{{stroke-dashoffset:1000}}to{{stroke-dashoffset:0}}}}"
            f"polyline{{stroke-dasharray:1000;stroke-dashoffset:1000;animation:draw 1s ease-out forwards}}"
            f"circle:hover{{r:6;filter:brightness(1.2)}}"
            f"</style>"
            f"<rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"var(--bg)\"/>{grid}"
            f"<polyline points=\"{' '.join(path)}\" fill=\"none\" stroke=\"var(--accent)\" stroke-width=\"2\"/>"
            f"{circles}{x_labels}"
            f"<text x=\"{width/2}\" y=\"{height - 6}\" font-size=\"12\" fill=\"var(--muted)\" text-anchor=\"middle\">Дата</text>"
            f"<text x=\"{padding/2}\" y=\"{height/2}\" font-size=\"12\" fill=\"var(--muted)\" text-anchor=\"middle\" "
            f"transform=\"rotate(-90 {padding/2},{height/2})\">Оценка</text></svg>")


def _append_markdown_findings(markdown, findings):
    markdown += ["", "## Находки", "",
                 "| Sev | Категория | Инструмент | Правило | Место | Описание |",
                 "|---|---|---|---|---|---|"]
    for finding in findings:
        values = (finding.severity, finding.category, finding.tool, finding.rule,
                  _finding_location(finding), finding.message)
        markdown.append("| " + " | ".join(_markdown_cell(value) for value in values) + " |")


def _append_markdown_changes(markdown, changes):
    markdown.extend(["", "## Изменения находок между запусками", ""])
    if not changes.get("available"):
        markdown.append("Сравнение не выполнялось: нет предыдущего полного сканирования "
                        "или текущий прогон неполный.")
        return
    for key, title in (("new", "Новые"), ("reopened", "Повторно появившиеся"),
                       ("resolved", "Устранённые")):
        items = changes.get(key, [])
        markdown.extend([f"### {title}: {len(items)}", ""])
        if items:
            markdown.extend(
                f"- `{_markdown_cell(item.get('rule', '?'))}` — "
                f"`{_markdown_cell(item.get('file', ''))}`:{item.get('line', 0)} "
                f"({item.get('severity', 'info')})"
                for item in items)
        else:
            markdown.append("Нет.")


def _append_markdown_provenance(markdown, provenance):
    markdown.extend(["", "## Воспроизводимость", ""])
    for label, key in (
            ("Commit", "repository_commit"), ("Ref", "repository_ref"),
            ("CodeAudit", "codeaudit_version"), ("Python", "python_version"),
            ("Конфигурация SHA-256", "config_fingerprint"),
            ("Локальные правила SHA-256", "local_rules_fingerprint")):
        markdown.append(f"- **{label}:** `{_markdown_cell(provenance.get(key) or 'не определено')}`")
    markdown.append("- **Версии анализаторов:** " + _markdown_cell(
        ", ".join(f"{name} {version}" for name, version
                  in provenance.get("tool_versions", {}).items()) or "не обнаружены"))


def _append_markdown_suppressions(markdown, suppressed_findings):
    if not suppressed_findings:
        return
    markdown += ["", "## Исключённые находки", "",
                 "Не учитываются в оценке и quality gate; исключение видно для аудита.", "",
                 "| Sev | Категория | Правило | Место | Причина | Действует до |",
                 "|---|---|---|---|---|---|"]
    for item in suppressed_findings:
        finding = item.finding
        values = (finding.severity, finding.category, finding.rule,
                  _finding_location(finding), item.reason, item.expires)
        markdown.append("| " + " | ".join(_markdown_cell(value) for value in values) + " |")


def _write_markdown_report(outdir, report):
    markdown = [f"# Отчёт по качеству и аудиту: `{_markdown_cell(report.root.name)}`", "",
                f"**Оценка:** {report.score}/100  |  **Quality gate:** "
                f"{'ПРОЙДЕН' if report.gate_ok else 'НЕ ПРОЙДЕН'}"
                + (f"  |  Время анализа: {report.elapsed:.1f} с"
                   if report.elapsed is not None else ""), "",
                f"**Сканирование:** {'полное' if report.scan_complete else 'неполное'}", "",
                f"**Совпавших baseline-находок:** {len(report.baseline_findings)}", "",
                "| Критичность | Кол-во |", "|---|---|"]
    markdown += [f"| {severity} | {report.severities.get(severity, 0)} |" for severity in reversed(SEV)]
    markdown += ["", "Категории: " +
                 ", ".join(f"{key}: {value}" for key, value in report.categories.items()), ""]
    markdown.extend([
        "## Охват сканирования",
        "",
        f"Файлов-кандидатов: {report.coverage['files_considered']}; "
        f"сверх лимита размера: {report.coverage['size_limited_files']}; "
        f"ошибок доступа: {report.coverage['errors']}.",
    ])
    if report.coverage["issues"]:
        markdown += ["", "| Файл | Причина | Подробности | Блокирует gate |", "|---|---|---|---|"]
        markdown.extend(
            f"| {_markdown_cell(issue['file'])} | {_markdown_cell(issue['reason'])} | "
            f"{_markdown_cell(issue['detail'])} | {'да' if issue['blocks_gate'] else 'нет'} |"
            for issue in report.coverage["issues"])
    markdown.append("")
    markdown += [f"_{_markdown_cell(note)}_" for note in report.notes]
    _append_markdown_provenance(markdown, report.provenance)
    _append_markdown_history(markdown, report.history, report.delta)
    _append_markdown_changes(markdown, report.finding_changes)
    _append_markdown_findings(markdown, report.findings)
    if report.baseline_findings:
        markdown.extend(["", "## Совпавшие находки baseline", "",
                         "Показаны отдельно; не учитываются в score и quality gate.", "",
                         "| Sev | Категория | Инструмент | Правило | Место | Описание |",
                         "|---|---|---|---|---|---|"])
        for finding in report.baseline_findings:
            values = (finding.severity, finding.category, finding.tool, finding.rule,
                      _finding_location(finding), finding.message)
            markdown.append("| " + " | ".join(_markdown_cell(value) for value in values) + " |")
    _append_markdown_suppressions(markdown, report.suppressed_findings)
    atomic_write_text(outdir / "report.md", "\n".join(markdown))


def _html_finding_row(finding, suppressed, reason, expires, color, baseline=False):
    location = _finding_location(finding)
    status = (f"Исключено до {html.escape(expires)}: {html.escape(reason)}"
              if suppressed else "Baseline (не влияет на score/gate)" if baseline
              else "Активная находка")
    fallback = "Проверьте контекст и исправьте находку либо зафиксируйте обоснованное исключение."
    remediation = ("Учтите исключение в установленный срок."
                   if suppressed else REMEDIATION.get(finding.rule, fallback))
    searchable = " ".join((finding.severity, finding.category, finding.tool, finding.rule,
                           location, finding.message, remediation, reason))
    row_status = "suppressed" if suppressed else "baseline" if baseline else "active"
    row_data = [html.escape(finding.severity), html.escape(finding.category), html.escape(finding.tool),
                html.escape(finding.rule), html.escape(location), html.escape(finding.message),
                html.escape(remediation), html.escape(status)]
    cells_html = "".join(f"<td data-col=\"{i}\">{cell}</td>" for i, cell in enumerate(row_data))
    row_tsv = "\t".join(row_data)
    return (f"<tr data-status=\"{row_status}\" data-file=\"{html.escape(finding.file)}\" "
            f"data-severity=\"{html.escape(finding.severity)}\" "
            f"data-category=\"{html.escape(finding.category)}\" "
            f"data-search=\"{html.escape(searchable)}\" "
            f"data-row-tsv=\"{html.escape(row_tsv)}\">"
            f"<td style='color:{color[finding.severity]};font-weight:bold' data-col=\"0\">{html.escape(finding.severity)}</td>"
            f"{cells_html}"
            f"<td data-col=\"8\"><button type=\"button\" class=\"copy-row\" title=\"Копировать строку\" aria-label=\"Копировать строку\">📋</button></td></tr>")


def _history_html(report):
    if not report.history:
        return ""
    delta_html = (f"<p>К прошлому прогону: <b>{report.delta:+d}</b></p>"
                  if report.delta is not None
                  else "<p>Первый прогон в этой папке отчётов - сравнивать не с чем.</p>")
    rows = []
    for entry in report.history:
        if not isinstance(entry, dict):
            continue
        severities = entry.get("severities", {})
        severities = severities if isinstance(severities, dict) else {}
        high_count = _history_count(severities.get("high")) \
            + _history_count(severities.get("critical"))
        score = html.escape(str(_history_score(entry.get("score"))))
        suppressed = _history_count(entry.get("suppressed"))
        date_str = html.escape(str(entry.get('date', '?')))
        anchor_id = f"history-{date_str}"
        rows.append(
            f"<tr id=\"{anchor_id}\"><td>{date_str}"
            f"{' - текущий' if entry.get('current') else ''}</td><td>{score}</td>"
            f"<td>{high_count}</td><td>{suppressed}</td>"
            f"<td>{'OK' if entry.get('gate') is True else 'FAILED'}</td></tr>")
    return (f"<h2>Динамика проверок</h2>{delta_html}<table>"
            f"<tr><th scope=\"col\">Дата<th scope=\"col\">Оценка<th scope=\"col\">high+critical<th scope=\"col\">Исключено<th scope=\"col\">Gate</tr>"
            f"{''.join(rows)}</table>")


def _html_filters(report):
    categories = set(report.categories) | {item.finding.category
                                           for item in report.suppressed_findings}
    categories.update(finding.category for finding in report.baseline_findings)
    category_options = "".join(
        f"<option value=\"{html.escape(category)}\">{html.escape(category)}</option>"
        for category in sorted(categories))
    status_filter = ""
    if report.suppressed_findings or report.baseline_findings:
        status_filter = (
            "<label>Статус <select id=\"status\"><option value=\"\">Все</option>"
            "<option value=\"active\">Активные</option>"
            "<option value=\"baseline\">Baseline</option>"
            "<option value=\"suppressed\">Исключённые</option></select></label>")
    severity_options = "".join(
        f"<option value=\"{html.escape(severity)}\">{html.escape(severity)}</option>"
        for severity in SEV)
    
    # Column toggle options
    col_titles = ["Категория", "Инструмент", "Правило", "Место", "Описание", "Что проверить", "Статус / причина"]
    col_options = "".join(
        f"<label><input type=\"checkbox\" data-col=\"{i+1}\" checked> {html.escape(title)}</label>"
        for i, title in enumerate(col_titles))
    
    return (
        "<div class=\"filters\">"
        "<label>Поиск <input id=\"search\" type=\"search\" "
        "placeholder=\"Файл, правило или описание\"></label>"
        f"<label>Критичность <select id=\"severity\"><option value=\"\">Все</option>"
        f"{severity_options}</select></label>"
        f"<label>Категория <select id=\"category\"><option value=\"\">Все</option>"
        f"{category_options}</select></label>{status_filter}"
        "<button id=\"copy-table\" type=\"button\" title=\"Копировать видимые строки (TSV)\">Копировать таблицу</button>"
        "<button id=\"export-csv\" type=\"button\" title=\"Экспорт видимых строк (CSV)\">CSV</button>"
        "<button id=\"export-json\" type=\"button\" title=\"Экспорт видимых строк (JSON)\">JSON</button>"
        "<span id=\"result-count\" aria-live=\"polite\"></span></div>"
        f"<details class=\"col-toggle\" id=\"col-toggle\">"
        f"<summary>Колонки <span id=\"col-count\">(8/8)</span></summary>"
        f"<div class=\"col-options\">{col_options}</div>"
        f"</details>")


def _html_table(report):
    color = {"critical": "#b00020", "high": "#d84315", "medium": "#f9a825",
             "low": "#558b2f", "info": "#607d8b"}
    groups = {}

    def add(finding, suppressed, reason, expires, baseline):
        key = finding.file or "(без файла)"
        groups.setdefault(key, []).append((finding, suppressed, reason, expires, baseline))

    for finding in report.findings:
        add(finding, False, "", "", False)
    for finding in report.baseline_findings:
        add(finding, False, "", "", True)
    for item in report.suppressed_findings:
        add(item.finding, True, item.reason, item.expires, False)

    titles = ("Sev", "Категория", "Инструмент", "Правило", "Место",
              "Описание", "Что проверить", "Статус / причина", "")
    headers = "".join(
        f'<th scope="col" data-col="{index}"><button type="button" data-sort="{index}">'
        f"{title} &#8597;</button></th>"
        for index, title in enumerate(titles))
    body_rows = []
    for file_name in sorted(groups):
        rows = groups[file_name]
        body_rows.append(
            f'<tr class="file-header" data-file="{html.escape(file_name)}" '
            f'onclick="toggleFile(this)">{html.escape(file_name)} '
            f'<span class="file-count">({len(rows)})</span> <span class="arrow">&#9660;</span></tr>')
        for finding, suppressed, reason, expires, baseline in rows:
            body_rows.append(_html_finding_row(finding, suppressed, reason, expires, color, baseline))
    return (f'<table id="findings"><thead><tr>{headers}</tr></thead>'
            f"<tbody>{''.join(body_rows)}</tbody></table>")


_HTML_SCRIPT = """<script>
function toggleFile(header){const file=header.dataset.file;const collapsed=header.classList.toggle('collapsed');
header.querySelector('.arrow').textContent=collapsed?'&#9658;':'&#9660;';
let el=header.nextElementSibling;while(el&&!el.classList.contains('file-header')){if(el.dataset.file===file)el.hidden=collapsed;el=el.nextElementSibling;}}
function copyText(text){if(navigator.clipboard&&navigator.clipboard.writeText){return navigator.clipboard.writeText(text);}
const ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();
try{document.execCommand('copy');}finally{ta.remove();}}
function setAriaSort(btn){const dir=btn.dataset.direction;
document.querySelectorAll('[data-sort]').forEach(b=>b.removeAttribute('aria-sort'));
if(dir==='asc')btn.setAttribute('aria-sort','ascending');
else if(dir==='desc')btn.setAttribute('aria-sort','descending');
}
function showToast(btn, msg){const old=btn.textContent;btn.textContent=msg;setTimeout(()=>btn.textContent=old,1500);}
(()=>{const rows=[...document.querySelectorAll('#findings tbody tr:not(.file-header)')];
const headers=[...document.querySelectorAll('#findings tbody tr.file-header')];
const controls=['search','severity','category','status'].map(id=>document.getElementById(id)).filter(Boolean);
const update=()=>{const q=(document.getElementById('search').value||'').toLocaleLowerCase();
let activeFilter=false;controls.forEach(c=>{if(c.id!=='search'&&c.value)activeFilter=true;});
let visible=0;for(const row of rows){const ok=(!q||row.dataset.search.toLocaleLowerCase().includes(q))&&
controls.every(c=>c.id==='search'||!c.value||row.dataset[c.id]===c.value);
row.hidden=!ok;if(ok)visible++;}
for(const header of headers){let hasVisible=false;let el=header.nextElementSibling;
while(el&&!el.classList.contains('file-header')){if(!el.hidden){hasVisible=true;break;}el=el.nextElementSibling;}
if(q||activeFilter){header.hidden=!hasVisible;if(hasVisible)header.classList.remove('collapsed');header.querySelector('.arrow').textContent='&#9660;';}
else{header.hidden=false;}}
document.getElementById('result-count').textContent=`\u041f\u043e\u043a\u0430\u0437\u0430\u043d\u043e ${visible} \u0438\u0437 ${rows.length}`;};
for(const control of controls)control.addEventListener(control.tagName==='SELECT'?'change':'input',update);
for(const button of document.querySelectorAll('[data-sort]'))button.addEventListener('click',()=>{
const column=Number(button.dataset.sort),direction=button.dataset.direction==='asc'?-1:1;
const severityOrder=['critical','high','medium','low','info'];
rows.sort((a,b)=>{const x=a.cells[column].textContent.trim(),y=b.cells[column].textContent.trim();
if(column===0)return (severityOrder.indexOf(x)-severityOrder.indexOf(y))*direction;
return x.localeCompare(y,undefined,{numeric:true,sensitivity:'base'})*direction;});
button.dataset.direction=direction===1?'asc':'desc';
setAriaSort(button);
const tbody=document.querySelector('#findings tbody');
for(const row of rows)tbody.appendChild(row);
update();});
document.getElementById('copy-table').addEventListener('click',()=>{
const visibleRows=rows.filter(r=>!r.hidden);
const header=['Sev','Категория','Инструмент','Правило','Место','Описание','Что проверить','Статус / причина'].join('\\t');
const data=visibleRows.map(r=>r.dataset.rowTsv||'').join('\\n');
copyText(header+'\\n'+data);
showToast(document.getElementById('copy-table'), 'Скопировано!');
});
document.querySelectorAll('.copy-row').forEach(btn=>btn.addEventListener('click',e=>{
e.stopPropagation();
const row=btn.closest('tr');
copyText(row.dataset.rowTsv||'');
showToast(btn, '✓');
}));
// Severity cards click -> filter
document.querySelectorAll('.sev-card').forEach(card=>{
card.addEventListener('click',()=>{
const sev=card.dataset.severity;
const sel=document.getElementById('severity');
if(sel){sel.value=sev;sel.dispatchEvent(new Event('change'));}
});
card.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' ')card.click();});
});
// Column toggle with localStorage
const COL_STORAGE='codeaudit-cols';
const DEFAULT_COLS=[1,2,3,4,5,6,7];
function loadCols(){try{const v=JSON.parse(localStorage.getItem(COL_STORAGE));return Array.isArray(v)?v:DEFAULT_COLS;}catch{return DEFAULT_COLS;}}
function saveCols(cols){localStorage.setItem(COL_STORAGE,JSON.stringify(cols));}
function applyCols(cols){
document.querySelectorAll('th[data-col],td[data-col]').forEach(el=>{
const col=Number(el.dataset.col);
if(col===0||col===8)return; // Sev and copy btn column always visible
el.hidden=!cols.includes(col);
});
const checkboxes=document.querySelectorAll('#col-toggle input[data-col]');
checkboxes.forEach(cb=>{cb.checked=cols.includes(Number(cb.dataset.col));});
updateColCount(cols);
}
function updateColCount(cols){const el=document.getElementById('col-count');if(el)el.textContent=`(${cols.length+1}/8)`;} // +1 for Sev
// Initialize column toggle
const savedCols=loadCols();
applyCols(savedCols);
document.querySelectorAll('#col-toggle input[data-col]').forEach(cb=>{
cb.addEventListener('change',()=>{
const col=Number(cb.dataset.col);
let cols=loadCols();
if(cb.checked){if(!cols.includes(col))cols.push(col);}
else{cols=cols.filter(c=>c!==col);}
cols.sort((a,b)=>a-b);
saveCols(cols);
applyCols(cols);
});
});
// Export CSV
document.getElementById('export-csv').addEventListener('click',()=>{
const visibleRows=rows.filter(r=>!r.hidden);
if(!visibleRows.length){alert('Нет видимых строк для экспорта');return;}
const header=['Sev','Категория','Инструмент','Правило','Место','Описание','Что проверить','Статус / причина'];
const data=visibleRows.map(r=>r.dataset.rowTsv||'');
const csv=header.join('\\t')+'\\n'+data.join('\\n');
copyText(csv);
showToast(document.getElementById('export-csv'), 'CSV скопирован!');
});
// Export JSON
document.getElementById('export-json').addEventListener('click',()=>{
const visibleRows=rows.filter(r=>!r.hidden);
if(!visibleRows.length){alert('Нет видимых строк для экспорта');return;}
const keys=['severity','category','tool','rule','location','message','remediation','status'];
const data=visibleRows.map(r=>{
const vals=(r.dataset.rowTsv||'').split('\\t');
const obj={};
keys.forEach((k,i)=>{obj[k]=vals[i]||'';});
return obj;
});
const json=JSON.stringify(data,null,2);
copyText(json);
showToast(document.getElementById('export-json'), 'JSON скопирован!');
});
// Keyboard navigation for table rows
let focusedIndex=-1;
function focusRow(idx){if(idx<0||idx>=rows.length)return;const row=rows[idx];if(row.hidden)return;
row.focus();focusedIndex=idx;}
document.addEventListener('keydown',e=>{
if(e.target.tagName==='INPUT'||e.target.tagName==='SELECT')return;
if(e.key==='ArrowDown'){e.preventDefault();focusRow(focusedIndex+1);}
else if(e.key==='ArrowUp'){e.preventDefault();focusRow(focusedIndex-1);}
else if(e.key==='Enter'||e.key===' '){const row=rows[focusedIndex];
if(row&&!row.hidden){const btn=row.querySelector('.copy-row');if(btn)btn.click();}}
});
// Make rows focusable
rows.forEach((row,i)=>{row.tabIndex=0;row.addEventListener('focus',()=>{focusedIndex=i;});});
// Initialize aria-sort
document.querySelectorAll('[data-sort]').forEach(setAriaSort);
update();})();
</script>"""


def _write_html_report(report):
    notes_html = ("<h2>Примечания</h2><ul>" +
                  "".join(f"<li>{html.escape(str(note))}</li>" for note in report.notes) +
                  "</ul>") if report.notes else ""
    history_html = _history_html(report)
    chart_html = _score_chart_svg(report)
    coverage_html = _coverage_html(report.coverage)
    changes_html = _changes_html(report.finding_changes)
    provenance_html = _provenance_html(report.provenance)
    severity_summary = ", ".join(
        f"{key}: {value}" for key, value in report.severities.items())
    severity_cards_html = _severity_cards_html(report)
    theme_toggle = ('<button id="theme-toggle" type="button" style="float:right;margin-bottom:0.5em;'
                    'padding:0.4em 0.8em;cursor:pointer">Тёмная тема</button>')
    
    # Wrap sections in <details>
    def wrap_details(content, summary_text, open_by_default=False):
        if not content:
            return ""
        open_attr = " open" if open_by_default else ""
        return f"<details{open_attr}><summary>{summary_text}</summary>{content}</details>"
    
    history_html = wrap_details(history_html, "Динамика проверок")
    provenance_html = wrap_details(provenance_html, "Воспроизводимость")
    coverage_html = wrap_details(coverage_html, "Охват сканирования")
    changes_html = wrap_details(changes_html, "Изменения находок между запусками")
    # Chart stays open by default
    if chart_html:
        chart_html = wrap_details(chart_html, "Динамика оценки", open_by_default=True)

    return "".join((
        f"<!doctype html><meta charset=utf-8><title>Audit</title>"
        f"<style>"
        f":root{{--bg:#ffffff;--fg:#202b36;--muted:#666;--border:#ccc;"
        f"--head-bg:#eef4f8;--row-bg:#ffffff;--accent:#2f6f9f;--hover-bg:#e8f0fe}}"
        f".dark{{--bg:#1e1e1e;--fg:#e8e8e8;--muted:#aaa;--border:#444;"
        f"--head-bg:#2a2a2a;--row-bg:#252525;--hover-bg:#3a3a3a}}"
        f"body{{font:14px sans-serif;margin:2em;color:var(--fg);background:var(--bg)}}"
        f"table{{border-collapse:collapse;width:100%;margin-top:1em}}"
        f"td,th{{border:1px solid var(--border);padding:6px 8px;text-align:left;vertical-align:top;"
        f"background:var(--row-bg)}}"
        f"th{{position:sticky;top:0;background:var(--head-bg);z-index:3}}"
        f".file-header{{position:sticky;top:2.5em;background:var(--head-bg);font-weight:bold;z-index:2}}"
        f".filters{{display:flex;gap:.6em;flex-wrap:wrap;margin:1em 0;align-items:center}}"
        f".filters input,.filters select{{padding:.5em;max-width:22em}}"
        f"th button{{font:inherit;font-weight:bold;border:0;background:transparent;cursor:pointer;padding:0}}"
        f"tr[hidden],.file-header[hidden]{{display:none}}"
        f".file-header{{cursor:pointer}}"
        f".file-header .arrow{{margin-left:.4em}}"
        f"tbody tr:not(.file-header):hover{{background:var(--hover-bg)}}"
        f"tbody tr:focus{{outline:2px solid var(--accent);outline-offset:-2px;background:var(--hover-bg)}}"
        f".copy-row{{font-size:0.9em;padding:0 0.3em;cursor:pointer;border:1px solid var(--border);background:var(--row-bg);border-radius:3px}}"
        f".copy-row:hover{{background:var(--hover-bg)}}"
        f"#copy-table{{padding:0.5em 0.8em;cursor:pointer;border:1px solid var(--border);background:var(--head-bg);border-radius:3px}}"
        f".sev-cards{{display:flex;gap:.5em;flex-wrap:wrap;margin:1em 0}}"
        f".sev-card{{flex:1;min-width:70px;padding:.8em;background:var(--row-bg);border:1px solid var(--border);border-radius:4px;text-align:center;cursor:pointer;transition:transform .1s,box-shadow .1s}}"
        f".sev-card:hover{{transform:translateY(-2px);box-shadow:0 4px 8px rgba(0,0,0,.1)}}"
        f".sev-card:focus{{outline:2px solid var(--accent);outline-offset:2px}}"
        f".sev-count{{display:block;font-size:1.8em;font-weight:bold;color:var(--fg)}}"
        f".sev-label{{font-size:.8em;color:var(--muted);text-transform:capitalize}}"
        f"@media (max-width:600px){{.sev-card{{min-width:calc(50% - .25em)}}}}"
        f".col-toggle{{border:1px solid var(--border);border-radius:4px;background:var(--row-bg);margin:.5em 0}}"
        f".col-toggle summary{{padding:.5em 1em;cursor:pointer;font-weight:bold}}"
        f".col-options{{display:flex;flex-wrap:wrap;gap:.8em;padding:.8em 1em}}"
        f".col-options label{{display:flex;align-items:center;gap:.3em;font-size:.9em;cursor:pointer}}"
        f"th[data-col],td[data-col]{{}}"
        f"th[data-col][hidden],td[data-col][hidden]{{display:none !important}}"
        f"details{{margin:1em 0;border:1px solid var(--border);border-radius:4px}}"
        f"summary{{cursor:pointer;padding:.5em 1em;background:var(--head-bg);font-weight:bold}}"
        f"summary:hover{{background:var(--hover-bg)}}"
        f"details > *:not(summary){{padding:1em}}"
        f"details[open] summary::before{{content:'▼ '}}"
        f"details:not([open]) summary::before{{content:'▶ '}}"
        f"@media print{{"
        f".filters,#theme-toggle,th button,.copy-row,.sev-cards,.col-toggle{{display:none}}"
        f"tbody tr:not(.file-header){{background:transparent !important}}"
        f"th,.file-header{{position:static}}"
        f"table{{page-break-inside:auto}}"
        f"tr{{page-break-inside:avoid;page-break-after:auto}}"
        f"details{{display:block}}"
        f"details > *:not(summary){{display:block}}"
        f"}}"
        f":focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}"
        f"</style>"
        f"{theme_toggle}"
        f"<h1>{html.escape(report.root.name)}: {report.score}/100 - gate "
        f"{'OK' if report.gate_ok else 'FAILED'}</h1>"
        f"<p>{severity_summary}</p>"
        f"{severity_cards_html}"
        f"<p>Сканирование {'полное' if report.scan_complete else 'неполное'}; "
        f"baseline: {len(report.baseline_findings)}; "
        f"исключено с причиной и сроком: {len(report.suppressed_findings)}</p>"
        f"{notes_html}{provenance_html}{history_html}{chart_html}{changes_html}{coverage_html}"
        f"{_html_filters(report)}{_html_table(report)}{_HTML_SCRIPT}"
        f"<script>(()=>{{const btn=document.getElementById('theme-toggle');"
        f"const dark=localStorage.getItem('codeaudit-theme')==='dark'||"
        f"(!localStorage.getItem('codeaudit-theme')&&window.matchMedia('(prefers-color-scheme: dark)').matches);"
        f"if(dark)document.documentElement.classList.add('dark');"
        f"btn.textContent=dark?'Светлая тема':'Тёмная тема';"
        f"btn.addEventListener('click',()=>{{const isDark=document.documentElement.classList.toggle('dark');"
        f"localStorage.setItem('codeaudit-theme',isDark?'dark':'light');"
        f"btn.textContent=isDark?'Светлая тема':'Тёмная тема';}});}})();</script>"))


def _changes_html(changes):
    if not changes.get("available"):
        return "<h2>Изменения находок между запусками</h2><p>Сравнение недоступно: " \
               "нужны два полных сканирования.</p>"
    rows = []
    for key, label in (("new", "Новые"), ("reopened", "Повторно появившиеся"),
                       ("resolved", "Устранённые")):
        for item in changes.get(key, []):
            rows.append(
                f"<tr><td>{label}</td><td>{html.escape(str(item.get('rule', '?')))}</td>"
                f"<td>{html.escape(str(item.get('file', '')))}:{int(item.get('line', 0))}</td>"
                f"<td>{html.escape(str(item.get('severity', 'info')))}</td></tr>")
    table = ("<table><tr><th>Статус<th>Правило<th>Файл<th>Критичность</tr>"
             + "".join(rows) + "</table>") if rows else "<p>Изменений нет.</p>"
    return "<h2>Изменения находок между запусками</h2>" + table


def _provenance_html(provenance):
    rows = [
        ("Commit", provenance.get("repository_commit")),
        ("Ref", provenance.get("repository_ref")),
        ("CodeAudit", provenance.get("codeaudit_version")),
        ("Python", provenance.get("python_version")),
        ("Конфигурация SHA-256", provenance.get("config_fingerprint")),
        ("Локальные правила SHA-256", provenance.get("local_rules_fingerprint")),
        ("Версии анализаторов", ", ".join(
            f"{name} {version}" for name, version in provenance.get("tool_versions", {}).items())
         or "не обнаружены"),
    ]
    return ("<h2>Воспроизводимость</h2><table><tr><th>Параметр<th>Значение</tr>"
            + "".join(f"<tr><td>{html.escape(str(key))}</td><td>{html.escape(str(value or 'не определено'))}</td></tr>"
                      for key, value in rows) + "</table>")


def _coverage_html(coverage):
    rows = "".join(
        f"<tr><td>{html.escape(issue['file'])}</td><td>{html.escape(issue['reason'])}</td>"
        f"<td>{html.escape(issue['detail'])}</td>"
        f"<td>{'Да' if issue['blocks_gate'] else 'Нет'}</td></tr>"
        for issue in coverage["issues"])
    table = (f"<table><tr><th>Файл<th>Причина<th>Подробности<th>Блокирует gate</tr>{rows}</table>"
             if rows else "<p>Пропущенных файлов и ошибок доступа не обнаружено.</p>")
    return (f"<h2>Охват сканирования</h2><p>Файлов-кандидатов: "
            f"{coverage['files_considered']}; сверх лимита размера: {coverage['size_limited_files']}; "
            f"ошибок доступа: {coverage['errors']}.</p>{table}")


def _severity_cards_html(report):
    colors = {"critical": "#b00020", "high": "#d84315", "medium": "#f9a825",
              "low": "#558b2f", "info": "#607d8b"}
    order = ["critical", "high", "medium", "low", "info"]
    cards = []
    for sev in order:
        count = report.severities.get(sev, 0)
        color = colors[sev]
        cards.append(f"""
            <div class="sev-card" data-severity="{sev}" style="border-left: 4px solid {color};" tabindex="0" role="button" aria-label="Фильтр: {sev} ({count})">
                <span class="sev-count">{count}</span>
                <span class="sev-label">{sev.capitalize()}</span>
            </div>""")
    return f'<div class="sev-cards">{"".join(cards)}</div>'


def write_reports(outdir, root, findings, score, gate_ok, notes, history=None, delta=None,
                  elapsed=None, scan_complete=True, suppressed_findings=None, coverage=None,
                  baseline_findings=None, finding_changes=None, provenance=None, fingerprints=None,
                  formats=None):
    outdir.mkdir(parents=True, exist_ok=True)
    suppressed_findings = suppressed_findings or []
    baseline_findings = baseline_findings or []
    finding_changes = finding_changes or {"available": False, "new": [], "reopened": [], "resolved": []}
    provenance = provenance or {}
    fingerprints = fingerprints or {}
    findings = sorted(findings, key=lambda finding: (-SEV.index(finding.severity),
                                                      finding.category, finding.file))
    suppressed_findings = sorted(
        suppressed_findings,
        key=lambda item: (-SEV.index(item.finding.severity), item.finding.category, item.finding.file))
    severities = Counter(finding.severity for finding in findings)
    categories = Counter(finding.category for finding in findings)
    summary = {"repo": str(root), "date": datetime.now().isoformat(timespec="seconds"),
               "score": score, "gate_passed": gate_ok, "scan_complete": scan_complete,
               "by_severity": dict(severities), "by_category": dict(categories),
               "suppressed_count": len(suppressed_findings),
               "baseline_count": len(baseline_findings), "notes": notes,
               "finding_changes": finding_changes, "provenance": provenance}
    coverage = coverage or {"files_considered": 0, "size_limited_files": 0, "errors": 0, "issues": []}
    summary["coverage"] = coverage
    report = _ReportData(root, findings, baseline_findings, suppressed_findings, score, gate_ok, notes,
                         history, delta, elapsed, scan_complete, coverage,
                         finding_changes, provenance, fingerprints, severities, categories)
    if formats is None:
        formats = {"json", "md", "html", "sarif"}
    elif "all" in formats:
        formats = {"json", "md", "html", "sarif", "csv", "junit"}
    if "json" in formats:
        _write_json_report(outdir, report, summary)
    if "md" in formats:
        _write_markdown_report(outdir, report)
    if "html" in formats:
        atomic_write_text(outdir / "report.html", _write_html_report(report))
    if "sarif" in formats:
        atomic_write_text(outdir / "report.sarif", json.dumps(_sarif_document(report), ensure_ascii=False, indent=2))
    if "csv" in formats:
        _write_csv_report(outdir, report)
    if "junit" in formats:
        _write_junit_report(outdir, report)
