# Supported inputs & writing parsers

VulnSutra ingests raw output from the scanners you already run. Every
input file is sniffed and routed automatically — point `-i` at files or
whole directories.

## Supported formats

| Format key | Producer command | Notes |
|---|---|---|
| `nuclei-jsonl` | `nuclei -jsonl` | template info, severity, tags, CVEs, CVSS, matched-at, extractors |
| `nmap-xml` | `nmap -sV -oX` | one service-exposure + one tech-detect finding per open port; script output (e.g. `vulners`) parsed for CVEs; DNS hostnames preserved as `hostname:` tags and host technologies |
| `zap-json` | OWASP ZAP (JSON export) | riskdesc mapped to severity, CWE tags, per-instance findings |
| `nikto-json` | `nikto -o out.json -Format json` | `vulnerabilities` array or top-level list; OSVDB refs; severity guessed from message content when absent |
| `semgrep-json` | `semgrep --json` | ERROR/WARNING/INFO -> high/medium/info; CWE/OWASP metadata into tags |
| `sarif` | any SARIF 2.1.0 producer | rule index, levels, `security-severity` respected; round-trips with VulnSutra's own `report.sarif` |
| `vulnsutra-json` | VulnSutra `report.json` / `baseline.json` | lets you re-ingest earlier runs (staged pipelines, merge two engagements) |

## Auto-detection

`vulnsutra/parsers/__init__.py` runs cheap sniffers in order:

1. text starts with `<?xml` or contains `<nmaprun` -> `nmap-xml`
2. first JSON value is an object:
   * has `template-id` (or `type` + `matched-at`) -> `nuclei-jsonl`
   * has `site` + `alerts` -> `zap-json`
   * has `results` + `errors` -> `semgrep-json`
   * has `$schema` + `runs` -> `sarif`
   * has `vulnerabilities` / `nikto` -> `nikto-json`
   * has `findings` whose items carry `fingerprint` -> `vulnsutra-json`
3. anything else -> error naming the supported formats (file is skipped
   with a warning in `-v` mode; the run continues)

Unparseable or empty files never kill a run — a multi-tool directory
ingests whatever it recognizes.

## The Finding contract

Every parser returns `List[Finding]` (see `vulnsutra/models.py`). Use
`Finding.create(...)` — it auto-categorizes by keywords, extracts CVEs
from free text, coerces severity aliases (`"High (Medium)"`, `"WARN"`,
`3`, ...) and computes the fingerprint.

Fields you should always fill when available: `name`, `host`, `port`,
`severity`, `url`, `evidence`, `tags`, `cves`, `references`, `cvss`,
`source_tool`.

Host identity matters for dedupe and chaining: prefer IPs (nuclei, ZAP
style); if your tool reports DNS names, ALSO emit a `hostname:<name>` tag
(see `parsers/nmap.py`) so the correlate step can surface aliases.

## Adding a parser — checklist

1. Create `vulnsutra/parsers/<tool>.py` with:
   ```python
   def parse(text: str, source_name: str = "") -> List[Finding]:
       ...
   ```
   Raise `ValueError` with a clear message for malformed input.
2. Add a `_sniff_<tool>` predicate and register both in `PARSERS`
   (`parsers/__init__.py`). Order matters: put specific sniffers before
   generic ones.
3. Add a realistic fixture under `tests/` (or `data/examples/` if it is
   nice for the demo) and tests for: detection, field mapping, severity
   coercion, and at least one tricky case (empty results, weird encoding).
4. Document the format in this file's table.

Keep parsers dependency-free and tolerant: real-world scanner output is
full of missing fields, legacy shapes and mixed encodings
(`errors="replace"` when reading).
