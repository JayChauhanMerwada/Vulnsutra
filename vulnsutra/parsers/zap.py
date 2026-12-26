"""OWASP ZAP JSON report parser.

Consumes the JSON report exported from OWASP ZAP (``site`` -> ``alerts``
structure, riskdesc values like ``High (Well Designed)``).
"""

from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from ..models import Finding, coerce_severity


def parse(text: str, source_name: str = "") -> List[Finding]:
    data = __import__("json").loads(text)
    sites = data.get("site") or []
    if not isinstance(sites, list):
        sites = [sites]

    findings: List[Finding] = []
    for site in sites:
        site_name = site.get("@name") or site.get("name") or ""
        for alert in site.get("alerts") or []:
            findings.extend(_parse_alert(alert, site_name, source_name))
    return findings


def _parse_alert(alert: dict, site_name: str, source_name: str) -> List[Finding]:
    name = alert.get("name") or alert.get("pluginid") or "ZAP alert"
    risk = (alert.get("riskdesc") or alert.get("riskcode")
            or alert.get("risk") or "info")
    severity = coerce_severity(str(risk).split("(")[0].strip())

    desc = alert.get("desc") or alert.get("description") or ""
    solution = alert.get("solution") or ""
    refs = alert.get("reference") or ""
    if isinstance(refs, str):
        refs = [r for r in refs.split() if r.startswith("http")]
    cwe = alert.get("cweid") or ""

    tags = ["zap"]
    if cwe and str(cwe) not in ("0", "-1", ""):
        tags.append("cwe-%s" % cwe)

    instances = alert.get("instances") or alert.get("instances")
    if not instances and alert.get("uri"):
        instances = [{"uri": alert.get("uri")}]

    out: List[Finding] = []
    for inst in instances or [{}]:
        uri = inst.get("uri") or ""
        parsed = urlparse(uri)
        host = parsed.hostname or site_name or ""
        try:
            port = parsed.port
        except ValueError:
            port = None
        out.append(Finding.create(
            name=name,
            host=host,
            port=port,
            severity=severity,
            url=uri,
            evidence=_evidence(desc, inst),
            tags=tags,
            references=refs,
            source_tool="zap",
            source_file=source_name,
            raw={"pluginid": alert.get("pluginid", ""), "cweid": cwe,
                 "solution": solution[:400]},
        ))
    return out


def _evidence(desc: str, inst: dict) -> str:
    parts = [desc.strip()[:400]]
    for key in ("param", "evidence", "attack", "method"):
        val = inst.get(key)
        if val:
            parts.append("%s: %s" % (key, val))
    return "\n".join(p for p in parts if p)
