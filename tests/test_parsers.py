import json
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
EXAMPLES = os.path.join(HERE, "..", "data", "examples")

from vulnsutra.parsers import detect_format, ingest, parse_text


def _read(name):
    with open(os.path.join(EXAMPLES, name), "r", encoding="utf-8") as fh:
        return fh.read()


def test_detect_formats():
    assert detect_format(_read("nuclei-sample.jsonl")) == "nuclei-jsonl"
    assert detect_format(_read("nmap-sample.xml")) == "nmap-xml"
    assert detect_format(_read("zap-sample.json")) == "zap-json"


def test_parse_nuclei():
    findings = parse_text(_read("nuclei-sample.jsonl"))
    assert len(findings) == 8
    by_name = {f.name: f for f in findings}
    traversal = by_name["Apache 2.4.49/2.4.50 Path Traversal & RCE"]
    assert traversal.severity == "critical"
    assert "CVE-2021-41773" in traversal.cves
    assert traversal.host == "10.10.10.15"
    assert traversal.port == 80
    assert traversal.source_tool == "nuclei"
    git = by_name["Git Repository Source Code Disclosure"]
    assert git.category == "vcs-exposure"


def test_parse_nmap():
    findings = parse_text(_read("nmap-sample.xml"))
    assert len(findings) >= 15
    hosts = {f.host for f in findings}
    # host identity is the IP so findings merge with nuclei/ZAP output
    assert "10.10.10.15" in hosts
    assert "10.10.10.16" in hosts
    # DNS aliases preserved as tags
    assert any("hostname:legacy-app.corp.local" in f.tags for f in findings)
    mysql = [f for f in findings if f.port == 3306]
    assert mysql, "mysql port should be present"
    assert any("db" in f.tags for f in mysql)
    # vulners script output -> cve findings
    cves = [f for f in findings if f.category == "cve-identified"]
    assert cves and any("CVE-2021-41773" in f.cves for f in cves)


def test_parse_zap():
    findings = parse_text(_read("zap-sample.json"))
    assert len(findings) == 4
    sqli = [f for f in findings if f.name == "SQL Injection"]
    assert len(sqli) == 1
    assert sqli[0].severity == "high"
    assert sqli[0].host == "10.10.10.16"
    assert "cwe-89" in sqli[0].tags
    assert sqli[0].category == "sqli"


def test_ingest_directory():
    findings = ingest([EXAMPLES])
    # nuclei 8 + nmap ~17 + zap 4
    assert len(findings) >= 20


def test_sarif_roundtrip(tmp_path):
    # generate a sarif doc from nuclei findings, then re-ingest it
    findings = parse_text(_read("nuclei-sample.jsonl"))
    from vulnsutra.models import AttackPath
    from vulnsutra.report import write_sarif
    out = os.path.join(str(tmp_path), "report.sarif")
    write_sarif(out, findings, [])
    with open(out, "r", encoding="utf-8") as fh:
        text = fh.read()
    assert detect_format(text) == "sarif"
    re_ingested = parse_text(text)
    assert len(re_ingested) == len(findings)


def test_nikto_json():
    sample = json.dumps([{
        "host": "10.10.10.15",
        "ip": "10.10.10.15",
        "port": 80,
        "vulnerabilities": [
            {"id": "999103", "msg": "/admin: Admin login page found",
             "severity": "2"},
            {"id": "000076", "msg": "OSVDB-3092: /static/: Directory "
             "index found", "OSVDB": "3092"},
        ],
    }])
    findings = parse_text(sample)
    assert len(findings) == 2
    assert findings[0].host == "10.10.10.15"
    assert findings[0].port == 80
    assert "OSVDB-3092" in findings[1].name


def test_semgrep_json():
    sample = json.dumps({
        "results": [{
            "check_id": "python.sql.injection",
            "path": "app/search.py",
            "start": {"line": 42, "col": 5},
            "end": {"line": 42, "col": 60},
            "extra": {
                "message": "Possible SQL injection via string formatting.",
                "severity": "ERROR",
                "lines": "cursor.execute('SELECT %s' % user_input)",
                "metadata": {"cwe": "CWE-89", "owasp": "A03:2021"},
            },
        }],
        "errors": [],
    })
    findings = parse_text(sample)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "high"
    assert f.host == "app/search.py"
    assert "cwe:CWE-89" in f.tags
