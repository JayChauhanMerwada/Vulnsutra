"""Semgrep JSON parser (static analysis findings).

Consumes ``semgrep --json`` output; maps ERROR/WARNING/INFO severities to
the VulnSutra scale and treats file paths as the "host".
"""

from __future__ import annotations

import json
from typing import List

from ..models import Finding, coerce_severity

SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "info",
           "INFORMATION": "info"}


def parse(text: str, source_name: str = "") -> List[Finding]:
    data = json.loads(text)
    results = data.get("results") or []
    findings: List[Finding] = []
    for res in results:
        findings.append(_parse_result(res, source_name))
    return findings


def _parse_result(res: dict, source_name: str) -> Finding:
    extra = res.get("extra") or {}
    check_id = res.get("check_id") or res.get("rule_id") or "semgrep-rule"
    message = extra.get("message") or ""
    path = res.get("path") or ""
    start = res.get("start") or {}
    line = start.get("line")

    severity = SEV_MAP.get(str(extra.get("severity", "INFO")).upper(), "info")
    metadata = extra.get("metadata") or {}

    cves = []
    cve_field = metadata.get("cve") or []
    if isinstance(cve_field, str):
        cve_field = [cve_field]
    for c in cve_field or []:
        if c:
            cves.append(str(c).upper())

    tags = ["semgrep"]
    for key in ("owasp", "cwe", "category"):
        val = metadata.get(key)
        if val:
            if isinstance(val, list):
                tags.extend("%s:%s" % (key, v) for v in val)
            else:
                tags.append("%s:%s" % (key, val))

    refs = []
    for key in ("references", "reference", "source"):
        val = metadata.get(key)
        if isinstance(val, str) and val.startswith("http"):
            refs.append(val)
        elif isinstance(val, list):
            refs.extend(v for v in val if isinstance(v, str)
                        and v.startswith("http"))

    name = message.split("\n")[0][:200] or check_id
    return Finding.create(
        name="%s (%s)" % (name, check_id.split(".")[-1]),
        host=path or "source-code",
        severity=coerce_severity(severity),
        url="%s#L%s" % (path, line) if line else path,
        evidence=_snippet(res, extra),
        cves=cves,
        tags=tags,
        references=refs,
        source_tool="semgrep",
        source_file=source_name,
        raw={"check_id": check_id, "line": line},
    )


def _snippet(res: dict, extra: dict) -> str:
    lines = extra.get("lines") or ""
    start = res.get("start") or {}
    end = res.get("end") or {}
    loc = "%s:%s" % (res.get("path", ""), start.get("line", "?"))
    if end.get("line"):
        loc += "-%s" % end["line"]
    return "%s\n%s" % (loc, lines[:400])
