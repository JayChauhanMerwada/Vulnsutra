"""VulnSutra command line interface.

Pipeline::

    ingest -> normalize -> correlate -> chain -> prioritize
           -> report (md / html / sarif / json) -> baseline -> retest diff

Commands
--------
run        full pipeline over scanner outputs
baseline   run the pipeline but store a snapshot for later retests
retest     compare a new scan against a stored baseline
rules      print the attack-chain rule catalog
version    print version info
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List

from . import __version__
from .chains import ChainEngine, load_rules
from .correlate import correlate, is_private_host
from .enrich import Enrichment, update_data
from .models import AttackPath, Finding, Host
from .normalize import merge_findings
from .parsers import ingest
from .prioritize import priority_counts, score_findings
from .retest import (diff, load_baseline, save_baseline,
                     write_retest_json, write_retest_markdown)
from .report import write_html, write_json, write_markdown, write_sarif


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="vulnsutra",
        description="Weave scattered scanner findings into attack paths, "
                    "risk scores, reports and retest diffs.")
    sub = ap.add_subparsers(dest="command")

    # ---- run / baseline share options ----
    def add_scan_options(sp, extra_help=""):
        sp.add_argument("-i", "--input", action="append", required=True,
                        metavar="PATH",
                        help="scanner output file or directory "
                             "(repeatable; format auto-detected)")
        sp.add_argument("-o", "--output", required=True, metavar="PATH",
                        help="output file (baseline) or directory (run)")
        sp.add_argument("--ctx", choices=["auto", "internet", "internal",
                                          "mixed"], default="auto",
                        help="exposure context used for scoring "
                             "(default: auto-detect per host)")
        sp.add_argument("--rules", metavar="PATH",
                        help="custom chain rules JSON (default: built-in)")
        sp.add_argument("--min-severity", default="info",
                        choices=["info", "low", "medium", "high", "critical"],
                        help="drop findings below this severity")
        sp.add_argument("--json-only", action="store_true",
                        help="emit only report.json (fast, for scripting)")
        sp.add_argument("-v", "--verbose", action="store_true",
                        help="show per-file ingestion progress")
        if extra_help:
            sp.add_argument("--note", default="",
                            help=extra_help)

    sp_run = sub.add_parser("run", help="full pipeline -> reports")
    add_scan_options(sp_run, "note stored in report metadata")
    sp_run.add_argument("--fail-on", default=None,
                        choices=["info", "low", "medium", "high",
                                 "critical"],
                        help="exit code 2 if any finding is at/above this "
                             "severity (CI gate)")

    sp_base = sub.add_parser("baseline", help="run + save baseline snapshot")
    add_scan_options(sp_base, "note stored inside the baseline")

    sp_retest = sub.add_parser("retest", help="diff new scan vs baseline")
    sp_retest.add_argument("-b", "--baseline", required=True,
                           help="baseline.json produced earlier")
    sp_retest.add_argument("-i", "--input", action="append", required=True,
                           metavar="PATH", help="current scanner outputs")
    sp_retest.add_argument("-o", "--output", required=True,
                           help="output directory for retest reports")
    sp_retest.add_argument("--min-severity", default="info",
                           choices=["info", "low", "medium", "high",
                                    "critical"])
    sp_retest.add_argument("-v", "--verbose", action="store_true")

    sp_rules = sub.add_parser("rules", help="list attack-chain rules")
    sp_rules.add_argument("--rules", metavar="PATH",
                          help="custom rules JSON to inspect")

    sub.add_parser("demo", help="run the bundled demo on example data")
    sub.add_parser("update-data",
                   help="refresh live KEV + EPSS catalogs into ~/.vulnsutra")

    sub.add_parser("version", help="print version")
    return ap


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def run_pipeline(inputs: List[str], ctx: str = "auto",
                 rules_path=None, min_severity: str = "info",
                 verbose: bool = False):
    """ingest -> normalize -> enrich -> correlate -> chain -> prioritize."""
    raw = ingest(inputs, verbose=verbose)
    if not raw:
        return None

    merged = merge_findings(raw)
    enrichment = Enrichment.load()
    enriched = enrichment.apply(merged)
    if verbose:
        print("[+] enrichment: %d finding(s) tagged with KEV/EPSS data"
              % enriched)

    if min_severity and min_severity != "info":
        merged = [f for f in merged
                  if SEV_ORDER[f.severity] >= SEV_ORDER[min_severity]]

    hosts = correlate(merged)
    private_hosts = {h for h, host in hosts.items()
                     if is_private_host(host.host)}
    if ctx != "auto":
        private_hosts = private_hosts if ctx == "internal" else set()

    engine = ChainEngine(load_rules(rules_path))
    paths = engine.evaluate(merged, private_hosts)
    score_findings(merged, ctx, private_hosts)
    return {"findings": merged, "hosts": hosts, "paths": paths,
            "sources": inputs, "ctx": ctx}


def _write_reports(result, out_dir: str, json_only: bool = False) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    written = []
    out_json = os.path.join(out_dir, "report.json")
    write_json(out_json, result["findings"], result["hosts"],
               result["paths"], result["sources"], result["ctx"])
    written.append(out_json)
    if json_only:
        return written
    out_md = os.path.join(out_dir, "report.md")
    write_markdown(out_md, result["findings"], result["hosts"],
                   result["paths"], result["sources"], result["ctx"])
    written.append(out_md)
    out_html = os.path.join(out_dir, "report.html")
    write_html(out_html, result["findings"], result["hosts"],
               result["paths"], result["sources"], result["ctx"])
    written.append(out_html)
    out_sarif = os.path.join(out_dir, "report.sarif")
    write_sarif(out_sarif, result["findings"], result["paths"])
    written.append(out_sarif)
    return written


def _print_summary(result) -> None:
    findings = result["findings"]
    sev = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1
    prio = priority_counts(findings)
    print()
    print("=" * 58)
    print("  VulnSutra summary")
    print("=" * 58)
    print("  findings : %d (after dedupe) across %d hosts"
          % (len(findings), len(result["hosts"])))
    print("  severity : critical=%d high=%d medium=%d low=%d info=%d"
          % (sev["critical"], sev["high"], sev["medium"], sev["low"],
             sev["info"]))
    print("  priority : P0=%d P1=%d P2=%d P3=%d"
          % (prio["P0"], prio["P1"], prio["P2"], prio["P3"]))
    print("  chains   : %d attack path(s) detected"
          % len(result["paths"]))
    for p in result["paths"][:5]:
        print("    - [%s] %s (%d findings)"
              % (p.severity.upper(), p.name, len(p.findings)))
    if len(result["paths"]) > 5:
        print("    ... and %d more" % (len(result["paths"]) - 5))
    print("=" * 58)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_run(args) -> int:
    result = run_pipeline(args.input, args.ctx, args.rules,
                          args.min_severity, args.verbose)
    if result is None:
        print("[!] no findings ingested - nothing to report", file=sys.stderr)
        return 1
    written = _write_reports(result, args.output, args.json_only)
    _print_summary(result)
    print()
    for w in written:
        print("  wrote %s" % w)
    if args.fail_on:
        threshold = SEV_ORDER[args.fail_on]
        worst = max((SEV_ORDER[f.severity] for f in result["findings"]),
                    default=0)
        if worst >= threshold:
            print("[!] CI gate: findings at/above '%s' severity - failing "
                  "(exit 2)" % args.fail_on, file=sys.stderr)
            return 2
    return 0


def cmd_baseline(args) -> int:
    result = run_pipeline(args.input, args.ctx, args.rules,
                          args.min_severity, args.verbose)
    if result is None:
        print("[!] no findings ingested - nothing to baseline",
              file=sys.stderr)
        return 1
    meta = {"note": getattr(args, "note", ""),
            "sources": args.input, "context": args.ctx}
    save_baseline(args.output, result["findings"], meta)
    _print_summary(result)
    print()
    print("  baseline written to %s (%d findings)"
          % (args.output, len(result["findings"])))
    return 0


def cmd_retest(args) -> int:
    baseline = load_baseline(args.baseline)
    current = ingest(args.input, verbose=args.verbose)
    if not current:
        print("[!] no findings in current scan", file=sys.stderr)
        return 1
    current = merge_findings(current)
    if args.min_severity != "info":
        current = [f for f in current
                   if SEV_ORDER[f.severity] >= SEV_ORDER[args.min_severity]]

    result = diff(baseline, current)
    os.makedirs(args.output, exist_ok=True)
    md = os.path.join(args.output, "retest.md")
    js = os.path.join(args.output, "retest.json")
    write_retest_markdown(md, result, args.baseline, args.input)
    write_retest_json(js, result, args.baseline, args.input)

    print()
    print("=" * 58)
    print("  Retest summary (vs %s)" % os.path.basename(args.baseline))
    print("=" * 58)
    print("  fixed    : %d" % len(result["fixed"]))
    print("  open     : %d" % len(result["open"]))
    print("  regressed: %d" % len(result["regressed"]))
    print("  new      : %d" % len(result["new"]))
    print("=" * 58)
    print()
    print("  wrote %s" % md)
    print("  wrote %s" % js)
    return 0


def cmd_rules(args) -> int:
    rules = load_rules(getattr(args, "rules", None))
    print("VulnSutra attack-chain rules (%d)" % len(rules))
    print("=" * 58)
    for r in rules:
        print("%-8s %-7s scope=%-6s %s"
              % (r.get("id", "?"), r.get("severity", "?"),
                 r.get("scope", "host"), r.get("name", "?")))
        req = r.get("requires") or []
        print("         requires %d condition group(s)" % len(req))
    return 0


def cmd_demo(args) -> int:
    import os
    examples = os.path.join(os.path.dirname(__file__), "..", "data",
                            "examples")
    if not os.path.isdir(examples):
        # installed package - examples not shipped
        print("[!] bundled examples not found in installed package; "
              "clone the repository instead", file=sys.stderr)
        return 1
    out = os.path.join(os.getcwd(), "vulnsutra-demo")
    result = run_pipeline([examples], ctx="auto", verbose=True)
    if result is None:
        print("[!] demo data missing", file=sys.stderr)
        return 1
    written = _write_reports(result, out)
    _print_summary(result)
    print()
    for w in written:
        print("  wrote %s" % w)
    return 0


def cmd_update_data(args) -> int:
    update_data(verbose=True)
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    handlers = {"run": cmd_run, "baseline": cmd_baseline,
                "retest": cmd_retest, "rules": cmd_rules,
                "demo": cmd_demo, "update-data": cmd_update_data}
    if args.command == "version":
        print("vulnsutra %s" % __version__)
        return 0
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
