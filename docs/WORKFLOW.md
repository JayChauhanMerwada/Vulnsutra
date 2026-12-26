# The VulnSutra engagement workflow

A complete walkthrough of a two-round engagement (initial test ->
remediation -> retest) using the bundled example data, so you can run
every command yourself.

---

## Phase 0 - Try it safely

```bash
git clone https://github.com/JayChauhanMerwada/Vulnsutra.git
cd Vulnsutra
pip install .[dev]
vulnsutra demo        # or: python -m vulnsutra demo
```

Output lands in `./vulnsutra-demo/`:

```
vulnsutra-demo/
├── report.md      # exec summary, attack paths, findings by host
├── report.html    # dark self-contained HTML (open in a browser)
├── report.sarif   # SARIF 2.1.0 for code scanning
└── report.json    # full normalized data
```

The demo data is synthetic (RFC1918 documentation ranges) and crafted so
that dedupe, KEV/EPSS enrichment, five+ attack paths and the retest diff
all have something to show.

## Phase 1 - Initial assessment

Collect scans exactly as you always do — VulnSutra never touches
targets:

```bash
nmap -sV -p- -oX nmap-full.xml 10.10.10.0/24
nuclei -l web-alive.txt -jsonl -irr -o nuclei.jsonl
# ... zap/nikto/semgrep as applicable
```

Then run the pipeline and snapshot the baseline:

```bash
vulnsutra run -i nmap-full.xml -i nuclei.jsonl -o report/ -v
vulnsutra baseline -i nmap-full.xml -i nuclei.jsonl \
    -o baseline.json --note "initial test 2026-12-20"
```

Read the reports in this order:

1. `report.md` — **Attack paths** section first: these are your demo
   stories for the client meeting.
2. The P0/P1 findings in **Findings by host** — your fix-first list.
3. `report.html` — what you send the client.

## Phase 2 - Remediation support

Share the report; optionally commit `baseline.json` and `report.json`
to the engagement repo. When the client asks "what's left?", re-run:

```bash
vulnsutra retest -b baseline.json -i fresh-scan/ -o retest/
```

Fixed / still-open / regressed / new — no spreadsheet archaeology.

## Phase 3 - The retest round

```bash
# after the client's fixes
nmap -sV -oX nmap2.xml 10.10.10.0/24
nuclei -l web-alive.txt -jsonl -irr -o nuclei2.jsonl

vulnsutra retest -b baseline.json -i nmap2.xml -i nuclei2.jsonl -o retest-final/
```

* `retest/retest.md` — the deliverable: per-finding fixed/open status.
* Regressions (severity bump or new CVEs on a known finding) are
  highlighted separately — these are usually the retest round's real
  findings.
* New findings that the first scan missed get their own section, so
  nothing hides in the diff.

## CI variant (continuous testing)

```yaml
- run: vulnsutra run -i scans/ -o report/ --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: report/report.sarif
```

Keep the last run's `baseline.json` as an artifact and every build can
also produce a burn-down diff.
