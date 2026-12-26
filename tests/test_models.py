import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.models import (Finding, categorize, coerce_severity,
                              extract_cves)


def test_coerce_severity_aliases():
    assert coerce_severity("CRITICAL") == "critical"
    assert coerce_severity("Warn") == "medium"
    assert coerce_severity("3") == "high"
    assert coerce_severity("") == "info"
    assert coerce_severity(None) == "info"
    assert coerce_severity("High (Medium)") == "high"


def test_categorize():
    assert categorize("Apache 2.4.49 Path Traversal") == "path-traversal"
    assert categorize("Git Repository Exposure", ["exposure"]) == "vcs-exposure"
    assert categorize("SQL Injection in search", []) == "sqli"
    assert categorize("Some random thing") == "uncategorized"
    assert categorize("Vulners: CVE-2021-41773") == "cve-identified"


def test_extract_cves():
    out = extract_cves("affected by cve-2021-41773 and CVE-2021-42013",
                       "CVE-2021-41773")
    assert out == ["CVE-2021-41773", "CVE-2021-42013"]


def test_finding_create_auto_category_and_cves():
    f = Finding.create(name="Apache Path Traversal CVE-2021-41773",
                       host="10.10.10.15", port=80, severity="critical")
    assert f.category == "path-traversal"
    assert "CVE-2021-41773" in f.cves
    assert f.fingerprint
    assert f.key().startswith("cve:")


def test_finding_key_slug_fallback():
    f = Finding.create(name="Directory Listing Detected", host="h", port=80)
    assert f.key().startswith("slug:directory-listing-detected@h:80")


def test_roundtrip_dict():
    f = Finding.create(name="XSS in q param", host="h1", port=80,
                       severity="high")
    f.chain_ids.append("VS-007")
    d = f.to_dict()
    f2 = Finding.from_dict(d)
    assert f2.name == f.name
    assert f2.chain_ids == ["VS-007"]
    assert f2.fingerprint == f.fingerprint
