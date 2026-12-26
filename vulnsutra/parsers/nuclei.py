"""ProjectDiscovery nuclei JSONL output parser.

Consumes ``nuclei -jsonl`` output: one JSON object per line with
``template-id``, ``info``, ``host`` and ``matched-at`` fields.
"""

from __future__ import annotations

import json
from typing import List

from ..models import Finding, coerce_severity


def parse(text: str, source_name: str = "") -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        findings.extend(_parse_item(item, source_name, lineno))
    return findings


def _parse_item(item: dict, source_name: str, lineno: int) -> List[Finding]:
    info = item.get("info") or {}
    template_id = item.get("template-id") or item.get("templateID") or ""
    name = info.get("name") or template_id or "nuclei finding"

    severity = info.get("severity", "info")
    tags = _tags(info)
    references = _references(info)
    cves = _cves(info)

    matched_at = item.get("matched-at") or item.get("matched") or ""
    host = item.get("host") or ""
    host, port, url = _split_location(matched_at, host)

    extractor = item.get("extracted-results") or []
    evidence = matched_at
    if extractor:
        evidence = "%s => %s" % (matched_at, ", ".join(map(str, extractor[:3])))

    cvss = None
    classification = info.get("classification") or {}
    try:
        cvss = float(classification.get("cvss-score") or info.get(
            "classification", {}).get("cvss-score") or 0) or None
    except (TypeError, ValueError):
        cvss = None

    f = Finding.create(
        name="%s" % name,
        host=host,
        port=port,
        severity=coerce_severity(severity),
        url=url,
        evidence=evidence[:1000],
        cves=cves,
        tags=tags,
        references=references,
        cvss=cvss,
        source_tool="nuclei",
        source_file=source_name,
        raw={"template_id": template_id, "line": lineno},
    )
    return [f]


def _tags(info: dict) -> List[str]:
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t for t in tags.split(",") if t]
    return [str(t) for t in tags]


def _references(info: dict) -> List[str]:
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    return [str(r) for r in refs if r]


def _cves(info: dict) -> List[str]:
    classification = info.get("classification") or {}
    cves = classification.get("cve-id") or []
    if isinstance(cves, str):
        cves = [cves]
    out = [str(c).upper() for c in cves if c]
    for tag in _tags(info):
        if tag.upper().startswith("CVE-"):
            out.append(tag.upper())
    return list(dict.fromkeys(out))


def _split_location(matched_at: str, host: str):
    """Split nuclei host/matched-at into (host, port, url).

    Ports default to 80/443 from the URL scheme when not explicitly
    present, so findings merge correctly across scanners.
    """
    url = matched_at or host
    rest = matched_at or host
    scheme = ""
    for s in ("https://", "http://"):
        if rest.startswith(s):
            scheme = s
            rest = rest[len(s):]
            break
    # strip path
    authority = rest.split("/", 1)[0]
    if authority.startswith("["):  # ipv6 literal
        end = authority.find("]")
        host_part = authority[:end + 1]
        port_part = authority[end + 1:]
    else:
        host_part, _, port_part = authority.partition(":")
    try:
        port = int(port_part.lstrip(":")) if port_part else None
    except ValueError:
        port = None
    if port is None and scheme == "http://":
        port = 80
    elif port is None and scheme == "https://":
        port = 443
    if not host_part:
        host_part = host or ""
    return host_part, port, url
