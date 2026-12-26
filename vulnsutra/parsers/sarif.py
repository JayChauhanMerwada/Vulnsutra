"""SARIF 2.1.0 parser (ingest findings from any SARIF producer).

Also powers round-tripping: VulnSutra's own ``report.sarif`` output can be
re-ingested.
"""

from __future__ import annotations

import json
from typing import List
from urllib.parse import urlparse

from ..models import Finding, coerce_severity

LEVEL_MAP = {"error": "high", "warning": "medium", "note": "low",
             "none": "info"}


def parse(text: str, source_name: str = "") -> List[Finding]:
    data = json.loads(text)
    findings: List[Finding] = []
    for run in data.get("runs") or []:
        tool = ((run.get("tool") or {}).get("driver") or {})
        tool_name = tool.get("name", "sarif")
        rules = _rule_index(run)
        for result in run.get("results") or []:
            findings.append(_parse_result(result, rules, tool_name,
                                          source_name))
    return findings


def _rule_index(run: dict) -> dict:
    """ruleId -> {name, tags, uris} from tool.driver.rules[]."""
    driver = ((run.get("tool") or {}).get("driver") or {})
    index = {}
    for rule in driver.get("rules") or []:
        rid = rule.get("id")
        if not rid:
            continue
        tags = []
        props = (rule.get("properties") or {})
        for t in props.get("tags") or rule.get("tags") or []:
            tags.append(str(t))
        uris = []
        for u in (rule.get("helpUri"),) or ():
            if u:
                uris.append(u)
        index[rid] = {"name": rule.get("name") or rid,
                      "short": (rule.get("shortDescription") or {}).get("text", ""),
                      "tags": tags, "uris": uris,
                      "security_sev": props.get("security-severity")}
    return index


def _parse_result(result: dict, rules: dict, tool_name: str,
                  source_name: str) -> Finding:
    rule_id = result.get("ruleId") or "unknown-rule"
    rule = rules.get(rule_id) or {}
    name = (rule.get("short") or rule.get("name") or rule_id)

    level = str(result.get("level", "note")).lower()
    severity = coerce_severity(LEVEL_MAP.get(level, "info"))
    if rule.get("security_sev"):
        try:
            sev_num = float(rule["security_sev"])
            severity = coerce_severity(sev_num)
        except (TypeError, ValueError):
            pass

    message = (result.get("message") or {}).get("text", "")
    host, port, url = _location(result)

    tags = ["sarif", tool_name] + rule.get("tags", [])
    return Finding.create(
        name=name,
        host=host,
        port=port,
        severity=severity,
        url=url,
        evidence=message[:800],
        tags=tags,
        references=rule.get("uris") or [],
        source_tool=tool_name,
        source_file=source_name,
        raw={"rule_id": rule_id},
    )


def _location(result: dict):
    locs = result.get("locations") or []
    if not locs:
        return "", None, ""
    phys = (locs[0].get("physicalLocation") or {})
    artifact = ((phys.get("artifactLocation") or {}).get("uri", ""))
    region = phys.get("region") or {}
    start_line = region.get("startLine")

    parsed = urlparse(artifact or "")
    host = parsed.hostname or artifact or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    url = artifact
    if start_line:
        url = "%s#L%s" % (artifact, start_line)
    return host, port, url
