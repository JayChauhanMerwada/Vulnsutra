"""Nikto JSON output parser.

Consumes ``nikto -o out.json -Format json`` (an array of per-target
objects with a ``vulnerabilities`` list) as well as the equivalent
top-level array form.
"""

from __future__ import annotations

import json
import re
from typing import List
from urllib.parse import urlparse

from ..models import Finding, coerce_severity

PORT_RE = re.compile(r":(\d{2,5})(?:/|$)")


def parse(text: str, source_name: str = "") -> List[Finding]:
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("nikto JSON: expected array of target objects")

    findings: List[Finding] = []
    for target in data:
        if not isinstance(target, dict):
            continue
        findings.extend(_parse_target(target, source_name))
    return findings


def _parse_target(target: dict, source_name: str) -> List[Finding]:
    host = (target.get("host") or target.get("hostname")
            or target.get("ip") or "")
    port = target.get("port")
    try:
        port = int(port) if port else None
    except (TypeError, ValueError):
        port = None
    if not host:  # nikto puts the URL in "request" sometimes
        request = target.get("request") or ""
        host = urlparse(request).hostname or ""

    items = target.get("vulnerabilities") or target.get("findings") or []
    out: List[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(_parse_item(item, host, port, source_name))
    return out


def _parse_item(item: dict, host: str, port, source_name: str) -> Finding:
    msg = item.get("msg") or item.get("finding") or item.get("name") or ""
    osvdb = item.get("OSVDB") or item.get("osvdb") or ""
    item_id = item.get("id") or item.get("item") or ""

    name = msg
    if osvdb and str(osvdb) not in ("0", ""):
        name = "%s (OSVDB-%s)" % (msg, osvdb)

    sev = item.get("severity")
    if sev in (None, "", "0"):
        sev = _guess_severity(msg, osvdb, item_id)

    url = item.get("url") or item.get("request") or ""
    return Finding.create(
        name=name.strip()[:300] or "nikto finding",
        host=host,
        port=port,
        severity=coerce_severity(sev),
        url=url,
        evidence=msg[:800],
        tags=["nikto"] + (["osvdb"] if osvdb else []),
        references=(["https://cve.mitre.org/"] if "CVE-" in msg.upper() else []),
        source_tool="nikto",
        source_file=source_name,
    )


def _guess_severity(msg: str, osvdb, item_id) -> str:
    text = " ".join(str(x) for x in (msg, osvdb, item_id)).lower()
    for kw in ("admin", "login", "password", "sql", "inject", "rce",
               "remote code", "exec", "upload", "shell"):
        if kw in text:
            return "high"
    for kw in ("found", "exposed", "directory", "backup", "config",
               "readable", "title", "cookie"):
        if kw in text:
            return "medium" if kw in ("exposed", "backup", "config",
                                      "readable") else "info"
    return "info"
