"""Attack-path correlation engine.

A chain rule says: *when these kinds of findings appear together (on the
same host, or across the whole scope), the risk is bigger than the sum of
its parts.*  The engine takes normalized findings, evaluates every rule
and returns :class:`AttackPath` objects that reports surface as
"attack stories".

Rules live in ``vulnsutra/data/rules/chains.json`` (shipped with the
package, overridable with ``--rules``).  Identical defaults are embedded
below so the engine also works from a bare wheel without the data file.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional

from .models import AttackPath, Finding, SEVERITY_RANK

RULES_FILENAME = os.path.join(os.path.dirname(__file__), "data", "rules",
                              "chains.json")

# --------------------------------------------------------------------------
# Built-in rule catalog (mirrors data/rules/chains.json)
# --------------------------------------------------------------------------

DEFAULT_CHAIN_RULES: List[Dict] = [
    {
        "id": "VS-001",
        "name": "Exposed admin console with weak authentication",
        "story": ("An administrative interface is internet-facing and its "
                  "authentication is weak or default. An attacker can log in "
                  "and take over the application or the underlying host."),
        "severity": "high",
        "phases": ["Initial Access"],
        "scope": "host",
        "requires": [
            {"any": [{"category": "admin-panel"},
                     {"name_re": "(?i)\\badmin|manager|phpmyadmin|cpanel|"
                                 "adminer|jenkins|kibana|grafana"}]},
            {"any": [{"category": "default-creds"},
                     {"category": "auth-weak"},
                     {"name_re": "(?i)default.?cred|weak.?pass|admin.?admin|"
                                 "auth.?bypass"}]},
        ],
    },
    {
        "id": "VS-002",
        "name": "Outdated software with a known exploitable CVE",
        "story": ("An outdated component is running and a CVE is attached to "
                  "the finding, i.e. a public exploit path likely exists. "
                  "Patch or isolate the service before it is weaponized."),
        "severity": "high",
        "phases": ["Initial Access", "Execution"],
        "scope": "host",
        "requires": [
            {"any": [{"category": "outdated-software"},
                     {"name_re": "(?i)outdated|obsolete|old version"}]},
            {"any": [{"category": "cve-identified"},
                     {"has_cve": True},
                     {"name_re": "(?i)CVE-\\d{4}-\\d{4,7}"},
                     {"tags": ["exploit"]}]},
        ],
    },
    {
        "id": "VS-003",
        "name": "Source code and configuration disclosure",
        "story": ("Version-control artifacts, backup files and/or directory "
                  "listings are exposed. Chaining them usually leaks source "
                  "code, credentials and internal paths - a direct foothold "
                  "for deeper attacks."),
        "severity": "medium",
        "phases": ["Reconnaissance"],
        "scope": "host",
        "requires": [
            {"any": [{"category": "vcs-exposure"},
                     {"category": "backup-file"},
                     {"category": "info-disclosure"}]},
            {"min_count": 2, "any": [{"category": "vcs-exposure"},
                                     {"category": "backup-file"},
                                     {"category": "directory-listing"},
                                     {"category": "info-disclosure"}]},
        ],
    },
    {
        "id": "VS-004",
        "name": "SSRF bridge into the internal network",
        "story": ("A server-side request forgery finding coexists with "
                  "exposed internal services. An attacker can pivot from the "
                  "SSRF to reach databases, admin panels and metadata "
                  "endpoints that are otherwise unreachable."),
        "severity": "high",
        "phases": ["Lateral Movement"],
        "scope": "global",
        "requires": [
            {"any": [{"category": "ssrf"}]},
            {"any": [{"category": "service-exposure"},
                     {"private_host": True}]},
        ],
    },
    {
        "id": "VS-005",
        "name": "Database service directly exposed",
        "story": ("A database listener is reachable from the scanner's "
                  "network segment. Combined with credential attacks this "
                  "usually means full data compromise; databases should "
                  "never be remotely reachable like this."),
        "severity": "high",
        "phases": ["Initial Access"],
        "scope": "host",
        "requires": [
            {"any": [{"db_port": True},
                     {"name_re": "(?i)mysql|mariadb|postgres|mssql|mongo|"
                                 "redis|elasticsearch|couchdb"}]},
        ],
    },
    {
        "id": "VS-006",
        "name": "Account takeover surface: enumeration + weak auth",
        "story": ("Username/user enumeration paired with weak or unprotected "
                  "authentication gives an attacker a reliable, low-noise "
                  "path into valid accounts (password spray, targeted "
                  "resets)."),
        "severity": "medium",
        "phases": ["Initial Access"],
        "scope": "host",
        "requires": [
            {"any": [{"category": "user-enumeration"}]},
            {"any": [{"category": "auth-weak"},
                     {"category": "default-creds"},
                     {"category": "missing-header"}]},
        ],
    },
    {
        "id": "VS-007",
        "name": "Full web compromise path: injection + weak access control",
        "story": ("An injection-class finding plus an auth/admin weakness on "
                  "the same host means an attacker can go from data theft to "
                  "application takeover in a single engagement."),
        "severity": "critical",
        "phases": ["Execution", "Privilege Escalation"],
        "scope": "host",
        "requires": [
            {"any": [{"category": "sqli"},
                     {"category": "command-injection"},
                     {"category": "xss"},
                     {"category": "path-traversal"}]},
            {"any": [{"category": "admin-panel"},
                     {"category": "auth-weak"},
                     {"category": "default-creds"}]},
            {"any": [{"severity_min": "medium"}]},
        ],
    },
    {
        "id": "VS-008",
        "name": "Broad internal service exposure",
        "story": ("Multiple services are exposed on this host beyond the "
                  "expected web ports. Every extra listener widens the "
                  "attack surface - old SSH builds, databases, message "
                  "brokers and management consoles are favorite pivots."),
        "severity": "medium",
        "phases": ["Reconnaissance", "Lateral Movement"],
        "scope": "host",
        "requires": [
            {"min_count": 3, "any": [{"category": "service-exposure"},
                                     {"category": "tech-detect"}]},
        ],
    },
]


# --------------------------------------------------------------------------
# Matcher
# --------------------------------------------------------------------------

class Matcher:
    """One `any` block inside a rule's `requires` list."""

    def __init__(self, block: Dict):
        self.min_count = int(block.get("min_count", 1))
        options = block.get("any") or []
        if not options:
            options = [block]
        self.options = options
        self.min_severity = None

    def matches(self, f: Finding, private_hosts=None) -> bool:
        private_hosts = private_hosts or set()
        for opt in self.options:
            if self._opt_matches(opt, f, private_hosts):
                return True
        return False

    def _opt_matches(self, opt: Dict, f: Finding, private_hosts) -> bool:
        if "category" in opt and f.category != opt["category"]:
            return False
        if "tag" in opt and opt["tag"] not in f.tags:
            return False
        if "tags" in opt:
            wanted = opt["tags"]
            if isinstance(wanted, str):
                wanted = [wanted]
            if not any(t in f.tags for t in wanted):
                return False
        if "cve" in opt and opt["cve"] not in f.cves:
            return False
        if opt.get("has_cve") and not f.cves:
            return False
        if "name_re" in opt and not re.search(opt["name_re"], f.name or ""):
            return False
        if "port" in opt and f.port != opt["port"]:
            return False
        if "service" in opt and (f.service or "").lower() != opt["service"].lower():
            return False
        if "severity_min" in opt:
            if SEVERITY_RANK[f.severity] < SEVERITY_RANK[opt["severity_min"]]:
                return False
        if opt.get("db_port"):
            if not (f.port and f.port in _DB_PORTS):
                return False
        if "private_host" in opt:
            want_private = bool(opt["private_host"])
            if (f.host_key in private_hosts) != want_private:
                return False
        return True


_DB_PORTS = {1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 5984}


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------

class ChainEngine:
    """Evaluate chain rules against a set of normalized findings."""

    def __init__(self, rules: Optional[List[Dict]] = None):
        self.rules = rules if rules is not None else load_rules()

    def evaluate(self, findings: List[Finding],
                 private_hosts=None) -> List[AttackPath]:
        private_hosts = private_hosts or set()
        paths: List[AttackPath] = []
        for rule in self.rules:
            path = self._evaluate_rule(rule, findings, private_hosts)
            if path is not None:
                paths.append(path)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        paths.sort(key=lambda p: (order.get(p.severity, 9), -len(p.findings)))
        return paths

    # -- internals -----------------------------------------------------------

    def _evaluate_rule(self, rule: Dict, findings: List[Finding],
                       private_hosts) -> Optional[AttackPath]:
        requires = rule.get("requires") or []
        matchers = [Matcher(b) for b in requires]
        if not matchers:
            return None

        if rule.get("scope", "host") == "global":
            grouped: Dict[str, List[Finding]] = {"*": list(findings)}
        else:
            grouped = {}
            for f in findings:
                grouped.setdefault(f.host_key, []).append(f)

        for host_key, group in grouped.items():
            # every matcher must be satisfied, each by (possibly) its own findings
            chosen: List[Finding] = []
            ok = True
            for m in matchers:
                hits = [f for f in group if m.matches(f, private_hosts)]
                if len(hits) < m.min_count:
                    ok = False
                    break
                # min_count==1 blocks are guards: represent with the worst
                # hit only.  min_count>1 blocks are "collect them all"
                # (capped) so the story shows every correlated finding.
                hits.sort(key=lambda x: -SEVERITY_RANK[x.severity])
                if m.min_count <= 1:
                    chosen.extend(hits[:1])
                else:
                    chosen.extend(hits[:10])
            if not ok:
                continue
            # de-dup chosen findings, keep order
            seen, uniq = set(), []
            for f in chosen:
                if id(f) not in seen:
                    seen.add(id(f))
                    uniq.append(f)
            path = AttackPath(
                rule_id=rule.get("id", "?"),
                name=rule.get("name", "unnamed rule"),
                story=rule.get("story", ""),
                severity=rule.get("severity", "medium"),
                phases=rule.get("phases", []),
                findings=uniq,
            )
            for f in uniq:
                if path.rule_id not in f.chain_ids:
                    f.chain_ids.append(path.rule_id)
            return path  # one path per rule (first matching host)
        return None


def load_rules(path: Optional[str] = None) -> List[Dict]:
    """Load chain rules: explicit path > shipped JSON > embedded defaults."""
    candidates = [path, RULES_FILENAME] if path else [RULES_FILENAME]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            try:
                with open(cand, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                rules = data.get("rules", data if isinstance(data, list) else [])
                if rules:
                    return rules
            except (OSError, ValueError):
                continue
    return DEFAULT_CHAIN_RULES


def rules_catalog(rules: Optional[List[Dict]] = None) -> List[Dict]:
    """Rules without findings - used by `vulnsutra rules`."""
    return rules if rules is not None else load_rules()
