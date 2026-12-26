# VulnSutra usage scenarios

The same post-scan lifecycle — ingest, dedupe, enrich, chain, prioritize,
report, retest — serves very different users. This page walks each
scenario with concrete commands.

---

## 1. Bug bounty hunter

**Your reality:** nuclei + httpx + katana all day, hundreds of template
hits per run, most of them noise, triage eating the evening — and
programs increasingly paying for *impact*, not single low findings.

```bash
# evening recon
nuclei -l alive.txt -jsonl -irr -o tonight.jsonl
nmap -sV -iL alive.txt -oX tonight.xml

# triage: what actually matters tonight?
vulnsutra run -i tonight.jsonl -i tonight.xml -o tonight-report/
```

* The **P0/P1 section of report.md is tonight's TODO list**.
* **Chains turn "boring" findings into stories**: directory listing +
  .git + backup file = "source code disclosure" reads much better in a
  report than three separate infos.
* **Dedupe across runs**: re-ingest yesterday's `report.json` alongside
  tonight's scan and only look at what's new.
* Wire it into a cron and let it alert you:

```bash
vulnsutra run -i tonight.jsonl -o r/ --fail-on high \
  && echo "nothing high+" || notify-send "new high findings!"
```

## 2. Pentest consultant

**Your reality:** engagement ends, reporting week begins. Seven tool
outputs, one client report, and a retest promised in three weeks.

```bash
# during the engagement, collect as usual. Then:
vulnsutra baseline -i scans-day1/ -o baseline.json --note "initial test"

# the report skeleton is ready:
#   report/report.md  - exec summary, attack paths, findings by host
#   report/report.html - client-ready dark HTML, self-contained
#   report/report.sarif - for the client's GitHub/code scanning

# retest after remediation - days of work become minutes:
vulnsutra retest -b baseline.json -i scans-day20/ -o retest/
```

The retest report's **Fixed / Still open / Regressed / New** sections map
1:1 to what the client asks: "what did we fix, what's left, did anything
get worse?"

## 3. SOC / blue team

**Your reality:** 900 CVEs on the asset inventory, patch windows are
contested, and "critical" in the scanner rarely means exploited in the
wild.

```bash
vulnsutra update-data        # live CISA KEV + FIRST EPSS catalogs
vulnsutra run -i nessus-export/ -o report/    # (parser on roadmap; SARIF/CSV today)
```

* **KEV findings (+15) and high-EPSS findings outrank lazy CVSS-10s** —
  your patch queue starts matching reality.
* Attack paths show *where* exposure chains into compromise, not just
  that a CVE exists.
* Feed `report.sarif` into GitHub code scanning for ticket-level
  tracking.

## 4. DevSecOps / CI-CD

**Your reality:** the pipeline generates findings, but they rot as
console logs.

```yaml
# .github/workflows/security.yml
- run: |
    semgrep --json --config auto -o semgrep.json || true
    vulnsutra run -i semgrep.json -o report/ --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: report/report.sarif
```

* `--fail-on high` gives a clean gate: exit 0 = pass, 2 = findings.
* Commit `report/report.json` per build and you have a **vulnerability
  burn-down trend** for free (`vulnsutra retest` between any two).
* Zero dependencies = no supply-chain surface in the pipeline itself.

## 5. Compliance & audits

**Your reality:** evidence needs to be reproducible, dated, and in a
format auditors accept.

* Every run emits a full normalized snapshot (`report.json`) with
  sources, context and scores — stable, diffable evidence.
* Baselines (`--note "Q3 external test"`) create the audit trail.
* The scoring methodology is documented and deterministic — same input,
  same output, no vendor black box.

## 6. CTF & training

**Your reality:** boxes full of intentional misconfigurations.

```bash
vulnsutra run -i box-scan/ -o report/
```

* Attack paths are **hint systems**: "VS-001 admin console + weak auth"
  tells a student what to combine without handing over the exploit.
* Instructors can drop a custom `--rules` file so the chains teach the
  specific lesson of the box.

---

## Choosing your context flag

| Flag | When |
|---|---|
| `--ctx auto` (default) | mixed scope — per-host RFC1918 detection decides exposure |
| `--ctx internet` | external/bug-bounty scope — everything gets the 1.15x multiplier |
| `--ctx internal` | internal network test — calms scores for internal-only hosts |
| `--ctx mixed` | don't guess, flat 1.0 |
