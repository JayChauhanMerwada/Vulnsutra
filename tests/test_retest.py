import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.models import Finding
from vulnsutra.normalize import merge_findings
from vulnsutra.retest import (NEW, OPEN, REGRESSED, FIXED, diff,
                              load_baseline, save_baseline)


def _base_findings():
    return [
        Finding.create(name="SQL Injection", host="h1", port=80,
                       severity="high", cves=["CVE-2019-1234"]),
        Finding.create(name="Directory Listing", host="h1", port=80,
                       severity="medium"),
        Finding.create(name="XSS reflected", host="h2", port=80,
                       severity="medium"),
    ]


def test_fixed_open_new():
    baseline = _base_findings()
    current = merge_findings([
        # sqli still present (re-reported by another scanner)
        Finding.create(name="SQL Injection Vulnerability",
                       host="h1", port=80, severity="high",
                       cves=["CVE-2019-1234"], source_tool="zap"),
        # directory listing gone (fixed)
        # xss gone (fixed)
        # new finding
        Finding.create(name="Open service: redis", host="h3", port=6379,
                       severity="info", category="service-exposure"),
    ])
    result = diff(baseline, current)
    assert len(result[OPEN]) == 1
    assert len(result[FIXED]) == 2
    assert len(result[NEW]) == 1
    assert result[NEW][0].port == 6379


def test_regressed_on_severity_bump():
    baseline = _base_findings()
    current = [
        Finding.create(name="SQL Injection", host="h1", port=80,
                       severity="critical", cves=["CVE-2019-1234",
                                                  "CVE-2020-5678"]),
    ]
    result = diff(baseline, current)
    assert len(result[REGRESSED]) == 1
    assert len(result[OPEN]) == 0


def test_baseline_roundtrip(tmp_path):
    findings = _base_findings()
    path = os.path.join(str(tmp_path), "baseline.json")
    save_baseline(path, findings, {"note": "engagement day 1"})
    loaded = load_baseline(path)
    assert len(loaded) == 3
    assert loaded[0].name == findings[0].name
    keys_loaded = sorted(f.key() for f in loaded)
    keys_orig = sorted(f.key() for f in findings)
    assert keys_loaded == keys_orig
