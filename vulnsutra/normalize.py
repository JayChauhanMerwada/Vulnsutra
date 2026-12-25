"""Normalization + de-duplication across scanners.

The same vulnerability is usually reported by several tools with
different names, severities and CVE references.  This module merges
logical duplicates into single findings while keeping every source as
collateral evidence.
"""

from __future__ import annotations

from typing import Dict, List

from .models import Finding, SEVERITY_RANK


def merge_findings(findings: List[Finding]) -> List[Finding]:
    """De-duplicate findings by logical key and merge their metadata.

    Merge policy:
      * key = first CVE (host+port scoped) when a CVE exists,
        otherwise scanner-stable name slug + host + port
      * severity  -> the worst of the duplicates
      * cvss      -> the max score
      * tags/cves/references -> union, order preserved
      * evidence  -> kept from the highest-severity source
    """
    groups: Dict[str, List[Finding]] = {}
    order: List[str] = []
    for f in findings:
        f.compute_fingerprint()
        key = f.key()
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged: List[Finding] = []
    duplicates = 0
    for key in order:
        group = groups[key]
        if len(group) == 1:
            merged.append(group[0])
            continue
        duplicates += len(group) - 1
        merged.append(_merge_group(group))
    merged.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.host, f.name))
    return merged


def _merge_group(group: List[Finding]) -> Finding:
    # sort: worst severity first, then richer evidence
    ordered = sorted(
        group,
        key=lambda f: (-SEVERITY_RANK[f.severity], -len(f.evidence or "")))
    primary = ordered[0]
    for other in ordered[1:]:
        if SEVERITY_RANK[other.severity] > SEVERITY_RANK[primary.severity]:
            primary.severity = other.severity
        if (other.cvss or 0) > (primary.cvss or 0):
            primary.cvss = other.cvss
        primary.tags = list(dict.fromkeys(primary.tags + other.tags))
        primary.cves = list(dict.fromkeys(primary.cves + other.cves))
        primary.references = list(dict.fromkeys(primary.references + other.references))
        if other.category != "uncategorized" and primary.category == "uncategorized":
            primary.category = other.category
        if other.service and not primary.service:
            primary.service = other.service
        if other.url and not primary.url:
            primary.url = other.url
        if other.evidence and len(other.evidence) > len(primary.evidence or ""):
            primary.evidence = other.evidence
        # remember which scanners reported this
        tag = "also:" + other.source_tool
        if tag not in primary.tags:
            primary.tags.append(tag)
    return primary


def stats(findings: List[Finding]) -> Dict[str, int]:
    """Basic severity distribution used by reports."""
    out = {"total": len(findings), "info": 0, "low": 0, "medium": 0,
           "high": 0, "critical": 0}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out
