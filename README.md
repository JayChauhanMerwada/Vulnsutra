# VulnSutra

**Weave scattered scanner findings into attack paths, risk scores, reports and retest diffs.**

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)](#) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](#) [![Zero dependencies](https://img.shields.io/badge/dependencies-0-success)](#) [![Tests](https://img.shields.io/badge/tests-35%20passing-brightgreen)](#)

> *Sutra* (Sanskrit: **thread**) — every VAPT engagement produces hundreds of loose findings from half a dozen scanners. VulnSutra threads them together into complete attack stories.

---

## The problem

A typical engagement ends with a pile of tool output:

| Tool | Output | Format |
|---|---|---|
| nmap | `scan.xml` | XML |
| nuclei | `hits.jsonl` | JSONL |
| Nikto / ZAP | web scans | JSON |
| semgrep | code audit | JSON |

Then a human has to: merge duplicates across tools, mentally connect "exposed `.git`" + "directory listing" + "backup file" into *source code disclosure*, guess what to fix first, write the report — and weeks later, do the whole thing again for the retest.

**Nobody owns the post-scan lifecycle.** Scanners scan. VulnSutra does everything after that.

## The pipeline

```
 ingest ──► normalize ──► enrich ──► correlate ──► chain ──► prioritize
 (any tool)  (dedupe)     (KEV/EPSS) (by host)   (attack   (P0..P3 score)
                                                       paths)
                                                                  │
              ┌───────────────────┬────────────────┬──────────────┴──┐
              ▼                   ▼                ▼                 ▼
          report.md          report.html      report.sarif     baseline.json
                                                                + retest diff
```

## Quickstart

```bash
git clone https://github.com/JayChauhanMerwada/Vulnsutra.git
cd Vulnsutra
pip install .            # zero dependencies, installs in seconds

# try it on the bundled demo data (nuclei + nmap + zap samples)
vulnsutra demo

# your own scans - format auto-detected per file
nuclei -l targets.txt -jsonl -o nuclei.jsonl
nmap -sV -oX nmap.xml 10.10.10.0/24
vulnsutra run -i nuclei.jsonl -i nmap.xml -o report/
```

Output:

```
==========================================================
  VulnSutra summary
==========================================================
  findings : 28 (after dedupe) across 2 hosts
  severity : critical=1 high=3 medium=5 low=2 info=17
  priority : P0=2 P1=2 P2=5 P3=19
  chains   : 6 attack path(s) detected
    - [CRITICAL] Full web compromise path: injection + weak access control
    - [HIGH] Outdated software with a known exploitable CVE
    - [HIGH] Exposed admin console with weak authentication
    ...
==========================================================
```

`report/` then contains:

| File | What it is |
|---|---|
| `report.md` | Markdown report — exec summary, attack paths, findings by host |
| `report.html` | Self-contained dark HTML report with filter boxes (send to the client) |
| `report.sarif` | SARIF 2.1.0 — upload to GitHub code scanning |
| `report.json` | Full normalized data — scriptable, re-ingestible |

## What makes it different

| Capability | Scanners (nuclei/nmap/...) | VulnSutra |
|---|---|---|
| Find vulnerabilities | yes | no (uses their output) |
| Merge duplicates across tools | — | yes (CVE-scoped + slug keys) |
| Correlate findings into attack paths | — | yes (chain rule engine) |
| KEV / EPSS exploitation scoring | — | yes (bundled seeds, `update-data` for live) |
| P0-P3 priority queue | — | yes |
| Client-ready reports | — | md + html + sarif + json |
| Retest diff (fixed/open/new/regressed) | — | yes (baseline snapshots) |
| CI gate | — | `--fail-on high` exit codes |
| Dependencies | — | **zero** (pure stdlib, offline-first) |

Similar-sounding tools focus on *scan management* (DefectDojo: hosting, dedupe, workflows) or *report templating* (Serpico, Pwndoc). VulnSutra focuses on **correlation and prioritization intelligence**: attack-path chaining, real-world exploitation likelihood, and the retest loop — in one file-driven, offline, pipe-friendly CLI.

## Attack paths (the core idea)

A single finding says *what is weak*. A chain rule says *how far an attacker gets* by combining findings:

```
VS-001  Exposed admin console + weak/default credentials   -> HIGH
VS-002  Outdated software + attached CVE (public exploit)  -> HIGH
VS-003  .git / backup / directory listing = source leak    -> MEDIUM
VS-004  SSRF + internal services = pivot into the network  -> HIGH (cross-host)
VS-005  Database listener directly reachable               -> HIGH
VS-006  User enumeration + weak auth = account takeover    -> MEDIUM
VS-007  Injection + weak access control = full compromise  -> CRITICAL
VS-008  3+ services exposed = broad attack surface         -> MEDIUM
```

Rules are plain JSON — write your own and pass `--rules my-rules.json`. See [docs/RULES.md](docs/RULES.md) for the authoring guide.

## Scoring

```
score = base(severity | CVSS)
      x exposure (internet 1.15 / internal 0.9 / auto via RFC1918 detection)
      + CVE bonus
      + sensitive-technology bonus (tomcat/jenkins/k8s/db consoles...)
      + attack-path bonus (per chain, capped)
      + KEV bonus (CISA known-exploited, +15)
      + EPSS bonus (probability of exploitation x 12)
      -> banded P0 (act now) / P1 (this sprint) / P2 (plan) / P3 (info)
```

A "medium" finding on an internet host that is CISA-KEV listed, EPSS 0.9 and part of two chains outranks a lazy "high". That is what prioritization should do.

```bash
# refresh the live KEV + EPSS catalogs (offline seeds ship in the box)
vulnsutra update-data
```

## Retest workflow

```bash
# engagement day 1
vulnsutra baseline -i scan1/ -o baseline.json --note "initial test"

# after remediation
vulnsutra retest -b baseline.json -i scan2/ -o retest/
```

The retest report classifies every finding as **fixed**, **still open**, **regressed** (severity worsened / new CVEs) or **new** — matching is CVE- and slug-scoped, so findings re-reported by a *different* scanner still match. The retest week goes from days to minutes.

## CI / DevSecOps

```yaml
- run: vulnsutra run -i scans/ -o report/ --fail-on high   # exit 2 = gate fails
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: report/report.sarif }
```

## Usage scenarios

One pipeline, many jobs — see [docs/SCENARIOS.md](docs/SCENARIOS.md):

* **Bug bounty** — nightly triage queue, dedupe across runs, impact stories worth reporting
* **Pentest consultants** — cross-scanner dedupe, report skeleton, automated retest diff
* **SOC / blue team** — SARIF into code scanning, KEV/EPSS-driven patch priority
* **DevSecOps** — CI gate on merge, trend tracking via baselines
* **Compliance / audits** — stable evidence trail (report.json snapshots)
* **CTF / training** — attack-path hints on purpose-built vulnerable VMs

## Supported inputs (auto-detected)

| Format | Producer | Notes |
|---|---|---|
| `nuclei-jsonl` | `nuclei -jsonl` | CVEs, CVSS, tags, references, extractors |
| `nmap-xml` | `nmap -oX` | services, banners, script output CVEs (vulners), DNS aliases |
| `zap-json` | OWASP ZAP JSON export | riskdesc, CWE, instances |
| `nikto-json` | `nikto -Format json` | OSVDB, msg parsing |
| `semgrep-json` | `semgrep --json` | CWE/OWASP metadata |
| `sarif` | any SARIF 2.1.0 producer | round-trips with VulnSutra's own SARIF |
| `vulnsutra-json` | VulnSutra `report.json` | stage multi-step pipelines |

Details and how to add your own parser: [docs/PARSERS.md](docs/PARSERS.md).

## CLI reference

```
vulnsutra run       -i INPUT... -o OUT_DIR [--ctx auto|internet|internal|mixed]
                    [--rules PATH] [--min-severity X] [--fail-on X]
                    [--json-only] [-v]
vulnsutra baseline  -i INPUT... -o baseline.json [--note TEXT]
vulnsutra retest    -b baseline.json -i INPUT... -o OUT_DIR
vulnsutra rules     [--rules PATH]        # list chain rules
vulnsutra demo                            # run bundled example data
vulnsutra update-data                     # refresh KEV + EPSS catalogs
vulnsutra version
```

Input paths can be files **or directories** (every file inside is sniffed and parsed).

## Project layout

```
vulnsutra/
├── models.py        # Finding / Host / AttackPath + categorization
├── parsers/         # nuclei, nmap, nikto, zap, semgrep, sarif, generic
├── normalize.py     # cross-scanner dedupe & merge
├── enrich.py        # CISA KEV + FIRST EPSS
├── correlate.py     # host/service grouping
├── chains.py        # attack-path rule engine
├── prioritize.py    # P0..P3 scoring
├── report.py        # md / html / sarif / json writers
├── retest.py        # baseline + diff
├── cli.py           # argparse CLI
└── data/            # rules/chains.json + kev/epss seeds (ship with the package)
data/examples/       # runnable demo scanner output
tests/               # 35 tests, run with: pip install .[dev] && pytest
```

## Roadmap

- [ ] More parsers: Burp Suite XML, Nessus, OpenVAS/GVM, Trivy, Grype, Nuclei v3 tagged
- [ ] Attack-graph export (Graphviz/Mermaid) of chained findings
- [ ] `vulnsutra tui` — interactive triage over `report.json`
- [ ] Trend dashboards across multiple baselines (vuln burn-down)
- [ ] Community rule packs per stack (WordPress, Kubernetes, Active Directory...)

## Contributing

PRs welcome — parser additions and chain rules are the easiest high-value contributions. See [CONTRIBUTING.md](CONTRIBUTING.md). Run tests with `pip install -e ".[dev]" && pytest`.

## Author

**Jaydeep Chauhan** — [github.com/JayChauhanMerwada](https://github.com/JayChauhanMerwada)

## License

[MIT](LICENSE)
