"""Risk scoring and prioritization (the P0..P3 queue).

Severity tells you how bad a bug class is; the priority score tells you
what to look at *first on this engagement*.  Inputs:

* base severity / CVSS
* exposure context (internet-facing vs internal)
* membership in attack paths (chains)
* sensitive technology (admin consoles, brokers, containers, DBs)
* real-world exploitation likelihood (CISA KEV, FIRST EPSS)

Score is 0-100 and maps onto P0 (act now) .. P3 (informational).
"""

from __future__ import annotations

from typing import Dict, List

from .models import AttackPath, Finding, SEVERITY_RANK

BASE_SCORES = {"info": 10, "low": 30, "medium": 55, "high": 78,
               "critical": 95}

EXPOSURE_MULTIPLIER = {"internet": 1.15, "internal": 0.9, "mixed": 1.0}
CHAIN_BONUS = 8          # per attack path the finding participates in
CHAIN_BONUS_CAP = 16
SENSITIVE_TECH_BONUS = 6
CVE_BONUS = 3
KEV_BONUS = 15           # CISA known-exploited vulnerability
EPSS_BONUS = 12          # multiplied by the EPSS probability (0..12)

BANDS = ((80, "P0"), (60, "P1"), (35, "P2"), (10, "P3"), (0, "P3"))
BAND_LABELS = {
    "P0": "P0 - act now",
    "P1": "P1 - fix this sprint",
    "P2": "P2 - plan the fix",
    "P3": "P3 - informational",
}


def score_findings(findings: List[Finding],
                   ctx: str = "auto",
                   private_hosts=None) -> List[Finding]:
    """Attach ``score`` and ``priority`` to every finding (in place)."""
    private_hosts = private_hosts or set()
    for f in findings:
        f.score = score_finding(f, ctx, private_hosts)
        f.priority = priority_band(f.score)
    findings.sort(key=lambda x: (-x.score, x.host_key, x.name))
    return findings


def score_finding(f: Finding, ctx: str = "auto", private_hosts=None) -> float:
    private_hosts = private_hosts or set()
    # 1) base from severity, upgraded by CVSS when available
    score = float(BASE_SCORES.get(f.severity, 10))
    if f.cvss:
        score = max(score, float(f.cvss) * 10.0)

    # 2) exposure context
    if ctx == "auto":
        eff = "internal" if f.host_key in private_hosts else "internet"
    else:
        eff = ctx if ctx in EXPOSURE_MULTIPLIER else "mixed"
    score *= EXPOSURE_MULTIPLIER.get(eff, 1.0)

    # 3) additive bonuses
    if f.cves:
        score += CVE_BONUS
    if f.is_sensitive_tech():
        score += SENSITIVE_TECH_BONUS
    if f.chain_ids:
        score += min(CHAIN_BONUS * len(f.chain_ids), CHAIN_BONUS_CAP)

    # 4) real-world exploitation likelihood (KEV / EPSS)
    if f.kev:
        score += KEV_BONUS
    if f.epss:
        score += EPSS_BONUS * min(f.epss, 1.0)

    return round(max(0.0, min(score, 100.0)), 1)


def priority_band(score: float) -> str:
    for threshold, label in BANDS:
        if score >= threshold:
            return label
    return "P3"


def priority_counts(findings: List[Finding]) -> Dict[str, int]:
    out = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        out[f.priority[:2]] = out.get(f.priority[:2], 0) + 1
    return out


def attack_path_scores(paths: List[AttackPath]) -> List[AttackPath]:
    """Sort attack paths by their strongest member finding."""
    paths.sort(key=lambda p: (-p.score, p.rule_id))
    return paths
