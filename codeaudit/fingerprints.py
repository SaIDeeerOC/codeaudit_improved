import hashlib
import json
from collections import defaultdict

from .core import Finding


def _identity(finding: Finding) -> tuple[str, str, str, str, str, str, str]:
    return (
        finding.category,
        finding.tool,
        finding.severity,
        finding.rule,
        finding.file.replace("\\", "/"),
        finding.commit,
        " ".join(finding.message.split()),
    )


def fingerprinted_findings(findings: list[Finding]) -> list[tuple[str, Finding]]:
    groups: dict[tuple[str, str, str, str, str, str, str], list[tuple[int, Finding]]] = defaultdict(list)
    for index, finding in enumerate(findings):
        groups[_identity(finding)].append((index, finding))

    fingerprints: list[str | None] = [None] * len(findings)
    for identity, occurrences in groups.items():
        for ordinal, (index, _) in enumerate(sorted(
                occurrences, key=lambda item: (item[1].line, item[0]))):
            payload = json.dumps([*identity, ordinal], ensure_ascii=False, separators=(",", ":"))
            fingerprints[index] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return [(fingerprint, finding) for fingerprint, finding in zip(fingerprints, findings)
            if fingerprint is not None]
