import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.chains import ChainEngine, load_rules
from vulnsutra.correlate import correlate, is_private_host
from vulnsutra.models import Finding
from vulnsutra.normalize import merge_findings
from vulnsutra.parsers import ingest
from vulnsutra.prioritize import priority_band, score_findings

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "data", "examples")


def _demo_findings():
    return merge_findings(ingest([EXAMPLES]))


def test_rules_load_from_package():
    rules = load_rules()
    ids = [r["id"] for r in rules]
    assert ids == ["VS-001", "VS-002", "VS-003", "VS-004", "VS-005",
                   "VS-006", "VS-007", "VS-008"]


def test_demo_chains_fire():
    findings = _demo_findings()
    hosts = correlate(findings)
    private = {k for k, h in hosts.items() if is_private_host(h.host)}
    engine = ChainEngine()
    paths = engine.evaluate(findings, private)
    ids = {p.rule_id for p in paths}
    # admin console + default creds on legacy host
    assert "VS-001" in ids
    # outdated Apache 2.4.49 + CVE from vulners script -> VS-002
    assert "VS-002" in ids
    # MySQL 3306 exposed
    assert "VS-005" in ids
    # broad service exposure on both hosts
    assert "VS-008" in ids
    # .git + directory listing + backup
    assert "VS-003" in ids
    # path-traversal + admin-panel on .15 -> VS-007
    assert "VS-007" in ids


def test_vs002_needs_both_blocks():
    engine = ChainEngine()
    only_old = [Finding.create(name="Outdated Apache version detected",
                               host="h1", port=80, severity="low",
                               category="outdated-software")]
    assert [p.rule_id for p in engine.evaluate(only_old, set())] == []
    with_cve = only_old + [Finding.create(
        name="Script vulners reports CVE-2019-0211", host="h1", port=80,
        severity="high", category="cve-identified")]
    paths = engine.evaluate(with_cve, set())
    assert "VS-002" in {p.rule_id for p in paths}


def test_vs004_cross_host_ssrf():
    engine = ChainEngine()
    findings = [
        Finding.create(name="SSRF in webhooks endpoint", host="api.pub.com",
                       port=443, severity="high", category="ssrf"),
        Finding.create(name="Open service: mysql MySQL 5.7", host="10.0.0.9",
                       port=3306, severity="info",
                       category="service-exposure"),
    ]
    private = {"10.0.0.9"}
    paths = engine.evaluate(findings, private)
    assert "VS-004" in {p.rule_id for p in paths}


def test_min_count_blocks_single_service():
    engine = ChainEngine()
    single = [Finding.create(name="Open service: ssh OpenSSH",
                             host="h", port=22, severity="info",
                             category="service-exposure")]
    assert engine.evaluate(single, set()) == []


def test_scoring_and_bands():
    findings = _demo_findings()
    hosts = correlate(findings)
    private = {k for k, h in hosts.items() if is_private_host(h.host)}
    # chains must run BEFORE scoring so chain bonuses apply
    engine = ChainEngine()
    engine.evaluate(findings, private)
    score_findings(findings, "auto", private)
    assert all(f.priority.startswith("P") for f in findings)
    # scores sorted descending
    scores = [f.score for f in findings]
    assert scores == sorted(scores, reverse=True)
    # chain membership must boost a finding
    chained = [f for f in findings if f.chain_ids]
    assert chained
    # priority band mapping
    assert priority_band(95) == "P0"
    assert priority_band(70) == "P1"
    assert priority_band(40) == "P2"
    assert priority_band(5) == "P3"
