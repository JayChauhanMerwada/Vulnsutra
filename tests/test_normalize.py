import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.models import Finding
from vulnsutra.normalize import merge_findings, stats


def _dup_pair():
    a = Finding.create(
        name="Apache Path Traversal CVE-2021-41773", host="10.0.0.1",
        port=80, severity="critical", source_tool="nuclei", tags=["cve"],
        cves=["CVE-2021-41773"], evidence="short")
    b = Finding.create(
        name="Apache 2.4.49 Path Traversal & RCE (CVE-2021-41773)",
        host="10.0.0.1", port=80, severity="high", source_tool="nmap",
        cves=["CVE-2021-41773"], evidence="much longer evidence line")
    return a, b


def test_merge_same_cve_across_scanners():
    a, b = _dup_pair()
    merged = merge_findings([a, b])
    assert len(merged) == 1
    m = merged[0]
    # worst severity wins
    assert m.severity == "critical"
    # both scanners recorded
    assert m.source_tool in ("nuclei", "nmap")
    assert any(t.startswith("also:") for t in m.tags)


def test_merge_keeps_distinct_findings():
    a, _ = _dup_pair()
    other = Finding.create(name="XSS reflected", host="10.0.0.1", port=80,
                           severity="high")
    merged = merge_findings([a, other])
    assert len(merged) == 2


def test_merge_sorted_by_severity():
    items = [
        Finding.create(name="Low thing", host="h", port=1, severity="low"),
        Finding.create(name="Crit thing", host="h", port=2,
                       severity="critical"),
        Finding.create(name="Mid thing", host="h", port=3, severity="medium"),
    ]
    merged = merge_findings(items)
    assert [f.severity for f in merged] == ["critical", "medium", "low"]


def test_stats():
    items = [
        Finding.create(name="a", host="h", severity="low"),
        Finding.create(name="b", host="h", severity="low"),
        Finding.create(name="c", host="h", severity="critical"),
    ]
    s = stats(items)
    assert s["total"] == 3
    assert s["low"] == 2
    assert s["critical"] == 1
