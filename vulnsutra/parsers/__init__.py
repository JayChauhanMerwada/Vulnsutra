"""Parser registry with automatic format detection.

Every parser exposes ``parse(text, source_name) -> List[Finding]`` and the
registry maps a cheap ``sniff`` predicate to it.  :func:`ingest`
auto-detects the format of every input file (or directory) and returns
one flat finding list.
"""

from __future__ import annotations

import json
import os
from typing import List

from ..models import Finding


# --------------------------------------------------------------------------
# Sniffing helpers
# --------------------------------------------------------------------------

def _first_json_object(text):
    """Return the first JSON object/array found in ``text`` (None on fail)."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            return json.loads(line)
        except ValueError:
            return None
    return None


def _sniff_nmap(text):
    head = text.lstrip()[:200]
    return head.startswith("<?xm") or "<nmaprun" in text[:5000]


def _sniff_nuclei(text):
    first = _first_json_object(text)
    if isinstance(first, dict):
        return ("template-id" in first or "templateID" in first
                or ("type" in first and "matched-at" in first))
    return False


def _sniff_zap(text):
    first = _first_json_object(text)
    if isinstance(first, dict):
        return "site" in first and "alerts" in json.dumps(first)[:2000]
    return False


def _sniff_semgrep(text):
    first = _first_json_object(text)
    if isinstance(first, dict):
        return "results" in first and "errors" in first
    return False


def _sniff_sarif(text):
    first = _first_json_object(text)
    if isinstance(first, dict):
        return "$schema" in first and "runs" in first
    return False


def _sniff_nikto(text):
    stripped = text.lstrip()
    first = _first_json_object(text)
    if isinstance(first, dict):
        return "vulnerabilities" in first or "nikto" in first
    if isinstance(first, list) and first and isinstance(first[0], dict):
        head = json.dumps(first[0])
        return "msg" in first[0] or "OSVDB" in head
    return stripped.startswith('[{"host"')


def _sniff_generic(text):
    first = _first_json_object(text)
    if isinstance(first, dict):
        findings = first.get("findings")
        return isinstance(findings, list) and bool(findings) and all(
            isinstance(f, dict) and "fingerprint" in f for f in findings[:5])
    return False


# --------------------------------------------------------------------------
# Parser registry (defined AFTER sniffers)
# --------------------------------------------------------------------------

def _make_entry(name, module_name, sniff):
    def parse_fn(text, source_name, _module=module_name):
        from importlib import import_module
        mod = import_module(".%s" % _module, __name__)
        return mod.parse(text, source_name)
    return (name, sniff, parse_fn)


PARSERS = [
    _make_entry("nmap-xml", "nmap", _sniff_nmap),
    _make_entry("nuclei-jsonl", "nuclei", _sniff_nuclei),
    _make_entry("zap-json", "zap", _sniff_zap),
    _make_entry("semgrep-json", "semgrep", _sniff_semgrep),
    _make_entry("sarif", "sarif", _sniff_sarif),
    _make_entry("nikto", "nikto", _sniff_nikto),
    _make_entry("vulnsutra-json", "generic", _sniff_generic),
]


def detect_format(text: str) -> str:
    for name, sniff, _ in PARSERS:
        try:
            if sniff(text):
                return name
        except Exception:
            continue
    return "unknown"


def parse_text(text: str, source_name: str = "") -> List[Finding]:
    """Parse one blob of text with auto-detection."""
    fmt = detect_format(text)
    for name, _, parse_fn in PARSERS:
        if name == fmt:
            return parse_fn(text, source_name)
    raise ValueError(
        "Could not detect scanner format for %r. Supported: %s. "
        "See docs/PARSERS.md." % (source_name or "<stdin>",
                                  ", ".join(n for n, _, _ in PARSERS)))


def _iter_input_files(path):
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for fn in sorted(files):
                yield os.path.join(root, fn)
    else:
        yield path


def ingest(inputs: List[str], verbose: bool = False) -> List[Finding]:
    """Ingest one or more files/directories into a flat finding list."""
    findings: List[Finding] = []
    for user_path in inputs:
        for fp in _iter_input_files(user_path):
            if not os.path.isfile(fp):
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError as exc:
                if verbose:
                    print("[!] cannot read %s: %s" % (fp, exc))
                continue
            if not text.strip():
                continue
            try:
                part = parse_text(text, os.path.basename(fp))
            except ValueError as exc:
                if verbose:
                    print("[!] skipping %s (%s)" % (fp, exc))
                continue
            for f in part:
                f.source_file = f.source_file or fp
            findings.extend(part)
            if verbose:
                print("[+] %-40s %-14s %d findings"
                      % (os.path.basename(fp), detect_format(text), len(part)))
    return findings
