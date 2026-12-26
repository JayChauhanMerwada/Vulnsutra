"""VulnSutra native JSON parser.

Lets you re-ingest VulnSutra's own ``report.json`` / ``baseline.json``
outputs - useful for CI pipelines that stage multiple runs.
"""

from __future__ import annotations

import json
from typing import List

from ..models import Finding


def parse(text: str, source_name: str = "") -> List[Finding]:
    data = json.loads(text)
    if isinstance(data, dict):
        findings = data.get("findings") or []
    elif isinstance(data, list):
        findings = data
    else:
        raise ValueError("vulnsutra-json: expected object or array")

    out: List[Finding] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        out.append(Finding.from_dict(item))
    return out
