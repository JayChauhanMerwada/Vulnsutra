import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.cli import main, run_pipeline
from vulnsutra.report import write_html, write_json, write_markdown, write_sarif

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "data", "examples")


def _pipeline_result():
    return run_pipeline([EXAMPLES], ctx="auto")


def test_full_report_generation(tmp_path):
    result = _pipeline_result()
    assert result is not None
    out = str(tmp_path)

    md = os.path.join(out, "report.md")
    html = os.path.join(out, "report.html")
    sarif = os.path.join(out, "report.sarif")
    js = os.path.join(out, "report.json")

    write_markdown(md, result["findings"], result["hosts"],
                   result["paths"], result["sources"], result["ctx"])
    write_html(html, result["findings"], result["hosts"], result["paths"],
               result["sources"], result["ctx"])
    write_sarif(sarif, result["findings"], result["paths"])
    write_json(js, result["findings"], result["hosts"], result["paths"],
               result["sources"], result["ctx"])

    for path, min_size in ((md, 2000), (html, 4000), (sarif, 2000),
                           (js, 3000)):
        assert os.path.getsize(path) > min_size, path

    with open(md, encoding="utf-8") as fh:
        md_text = fh.read()
    assert "Attack paths" in md_text
    assert "Executive summary" in md_text
    assert "10.10.10.15" in md_text
    # DNS aliases surface as host technologies
    assert "legacy-app.corp.local" in md_text

    with open(html, encoding="utf-8") as fh:
        html_text = fh.read()
    assert "Vulnerability Assessment Report" in html_text
    assert "VS-001" in html_text or "Attack paths" in html_text

    with open(sarif, encoding="utf-8") as fh:
        sarif_text = fh.read()
    assert '"version": "2.1.0"' in sarif_text

    with open(js, encoding="utf-8") as fh:
        import json
        doc = json.load(fh)
    assert doc["summary"]["hosts"] == 2
    assert doc["summary"]["attack_paths"] >= 3
    # KEV/EPSS enrichment present in the demo data
    assert any(f.get("kev") or f.get("epss") for f in doc["findings"])


def test_cli_run_and_retest(tmp_path):
    out_dir = os.path.join(str(tmp_path), "run1")
    rc = main(["run", "-i", EXAMPLES, "-o", out_dir])
    assert rc == 0
    assert os.path.isfile(os.path.join(out_dir, "report.md"))
    assert os.path.isfile(os.path.join(out_dir, "report.html"))
    assert os.path.isfile(os.path.join(out_dir, "report.sarif"))
    assert os.path.isfile(os.path.join(out_dir, "report.json"))

    baseline = os.path.join(str(tmp_path), "baseline.json")
    rc = main(["baseline", "-i", EXAMPLES, "-o", baseline,
               "--note", "day 1"])
    assert rc == 0
    assert os.path.isfile(baseline)

    retest_dir = os.path.join(str(tmp_path), "retest")
    rc = main(["retest", "-b", baseline, "-i", EXAMPLES, "-o", retest_dir])
    assert rc == 0
    assert os.path.isfile(os.path.join(retest_dir, "retest.md"))
    with open(os.path.join(retest_dir, "retest.md"), encoding="utf-8") as fh:
        text = fh.read()
    assert "Still open" in text
    # everything should still be open (same scan)
    assert "Fixed (0)" in text


def test_cli_rules_and_version(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "VS-001" in out
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "vulnsutra" in out
