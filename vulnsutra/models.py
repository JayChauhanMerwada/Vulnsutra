"""Core data model: Finding, Host, AttackPath.

Everything in VulnSutra flows through these structures: parsers produce
Findings, normalize/merge dedupes them, correlate groups them into Hosts,
the chain engine links them into AttackPaths, and reports render them.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# --------------------------------------------------------------------------
# Severity vocabulary
# --------------------------------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: Dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

SEVERITY_COLORS: Dict[str, str] = {
    "critical": "#c0392b",
    "high": "#e74c3c",
    "medium": "#e67e22",
    "low": "#f1c40f",
    "info": "#3498db",
}

SEVERITY_EMOJI: Dict[str, str] = {
    "critical": "!!!",
    "high": "!!",
    "medium": "!",
    "low": ".",
    "info": "i",
}


def coerce_severity(value) -> str:
    """Best-effort mapping of any scanner severity word onto our scale."""
    if not value:
        return "info"
    v = str(value).strip().lower()
    aliases = {
        "crit": "critical", "critical": "critical", "severe": "critical",
        "high": "high", "orange": "high", "error": "high", "important": "high",
        "med": "medium", "medium": "medium", "moderate": "medium",
        "warn": "medium", "warning": "medium", "yellow": "medium",
        "low": "low", "minor": "low", "informational": "info",
        "info": "info", "information": "info", "note": "info", "none": "info",
        "0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical",
    }
    if v in aliases:
        return aliases[v]
    for key, canon in aliases.items():
        if key in v:
            return canon
    return "info"


# --------------------------------------------------------------------------
# Categories
# --------------------------------------------------------------------------

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
SLUG_RE = re.compile(r"[^a-z0-9]+")

# Ordered keyword -> category table.  First hit wins; keep specific
# categories before generic ones.
CATEGORY_KEYWORDS: List = [
    ("admin-panel", ["admin panel", "admin interface", "manager console",
                     "manager html", "tomcat manager", "phpmyadmin",
                     "cpanel", "adminer", "grafana login", "kibana",
                     "jenkins", "weblogic console", "jboss admin"]),
    ("default-creds", ["default credential", "default password", "default login",
                       "admin:admin", "weak credential", "weak password"]),
    ("auth-weak", ["weak auth", "auth bypass", "authentication bypass",
                   "login bypass", "no authentication", "broken auth",
                   "password brute"]),
    ("user-enumeration", ["user enumeration", "username enumeration"]),
    ("path-traversal", ["path traversal", "directory traversal",
                        "lfi", "local file inclusion"]),
    ("file-upload", ["file upload", "arbitrary file upload", "upload form",
                     "unrestricted upload"]),
    ("ssrf", ["ssrf", "server-side request forgery"]),
    ("sqli", ["sql injection", "sqli", "blind sql", "error-based sql"]),
    ("xss", ["xss", "cross-site scripting", "cross site scripting"]),
    ("command-injection", ["command injection", "rce", "remote code execution",
                           "os command", "code injection", "ssti",
                           "template injection", "deserial"]),
    ("vcs-exposure", [".git", "git repository", "svn", "mercurial repo",
                      "hg repository", "version control", ".git/config"]),
    ("backup-file", ["backup file", "backup directory", "backup.zip",
                     ".bak", "dump file", "sql dump", "db dump"]),
    ("directory-listing", ["directory listing", "index of", "autoindex"]),
    ("info-disclosure", ["information disclosure", "info disclosure",
                         "sensitive information", "email disclosure",
                         "internal ip disclosure", "phone number",
                         "credit card", "pii", "secret", "api key",
                         "token leak", "hardcoded password", ".env",
                         "credential leak", "exposed config"]),
    ("outdated-software", ["outdated", "obsolete", "old version",
                           "deprecated version", "vulnerable version",
                           "version disclosure", "software obsolete"]),
    ("weak-tls", ["weak cipher", "ssl", "tls", "self-signed",
                  "certificate expired", "heartbleed", "sslv3", "tlsv1",
                  "weak ssl"]),
    ("missing-header", ["security header", "x-frame-options", "hsts",
                        "content-security-policy", "missing header",
                        "clickjacking protection"]),
    ("cookie-flags", ["cookie", "cookies", "session flag", "httponly",
                      "secure flag"]),
    ("redirect", ["open redirect", "url redirection"]),
    ("csrf", ["csrf", "cross-site request forgery"]),
    ("file-inclusion", ["remote file inclusion", "rfi", "file inclusion"]),
    ("tech-detect", ["tech detect", "technology detect", "server header",
                     "http-server-header", "banner"]),
    ("service-exposure", ["open port", "open service", "service exposed",
                          "exposed service"]),
    ("cve-identified", ["cve-", "known cve", "vulners", "osvdb"]),
]

# Ports that mark a "database-ish" exposure
DB_PORTS = {1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
            5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
            27017: "MongoDB", 5984: "CouchDB", 11211: "Memcached"}

SENSITIVE_TECH_KEYWORDS = (
    "tomcat", "jenkins", "weblogic", "jboss", "kubernetes", "k8s",
    "docker", "kibana", "grafana", "adminer", "phpmyadmin", "activemq",
    "rabbitmq", "solr", "couchdb", "vcenter", "citrix",
)


_KW_RE_CACHE: Dict[str, "re.Pattern"] = {}


def _kw_re(kw: str):
    """Word-ish boundary regex so 'rce' matches RCE but not 'souRCE'."""
    if kw not in _KW_RE_CACHE:
        _KW_RE_CACHE[kw] = re.compile(
            r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])")
    return _KW_RE_CACHE[kw]


def categorize(name: str, tags=None, evidence: str = "") -> str:
    """Map a scanner finding name/tags/evidence onto a VulnSutra category."""
    text = " ".join(
        [str(name or "")] + [str(t) for t in (tags or [])] + [str(evidence or "")]
    ).lower()
    for cat, kws in CATEGORY_KEYWORDS:
        if cat == "cve-identified":
            continue
        for kw in kws:
            if _kw_re(kw).search(text):
                return cat
    if "cve-" in text:
        return "cve-identified"
    return "uncategorized"


def slug(text: str) -> str:
    """Scanner-stable slug used for de-duplication keys."""
    return SLUG_RE.sub("-", str(text or "").strip().lower()).strip("-")[:80]


def extract_cves(*texts) -> List[str]:
    """Pull CVE identifiers out of arbitrary text fields."""
    found = []
    for text in texts:
        for m in CVE_RE.findall(str(text or "")):
            c = m.upper()
            if c not in found:
                found.append(c)
    return found


# --------------------------------------------------------------------------
# Finding
# --------------------------------------------------------------------------

@dataclass
class Finding:
    """One normalized vulnerability/observation from any scanner."""

    name: str = ""
    host: str = ""
    port: Optional[int] = None
    severity: str = "info"
    category: str = "uncategorized"
    service: str = ""
    product: str = ""
    version: str = ""
    url: str = ""
    evidence: str = ""
    cves: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    cvss: Optional[float] = None
    source_tool: str = ""
    source_file: str = ""
    raw: Dict = field(default_factory=dict)

    fingerprint: str = ""
    chain_ids: List[str] = field(default_factory=list)
    score: float = 0.0
    priority: str = ""
    kev: bool = False          # listed in the CISA KEV catalog
    epss: float = 0.0          # FIRST EPSS probability of exploitation

    # -- construction helpers ------------------------------------------------

    @classmethod
    def create(cls, name: str = "", **kw) -> "Finding":
        f = cls(name=name, **kw)
        f.severity = coerce_severity(f.severity)
        if f.category in ("", "uncategorized", None):
            f.category = categorize(f.name, f.tags, f.evidence)
        f.cves = list(dict.fromkeys(f.cves + extract_cves(
            f.name, f.evidence, " ".join(f.tags or []))))
        f.compute_fingerprint()
        return f

    # -- identity ------------------------------------------------------------

    def compute_fingerprint(self) -> str:
        basis = "|".join([
            self.name, str(self.host or "").lower(), str(self.port or ""),
            ",".join(sorted(self.cves)), self.category,
        ])
        self.fingerprint = hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:16]
        return self.fingerprint

    def key(self) -> str:
        """Logical de-duplication key (see normalize.merge_findings)."""
        if self.cves:
            return "cve:%s@%s:%s" % (self.cves[0], (self.host or "").lower(),
                                     self.port or 0)
        return "slug:%s@%s:%s" % (slug(self.name), (self.host or "").lower(),
                                  self.port or 0)

    # -- helpers -------------------------------------------------------------

    @property
    def host_key(self) -> str:
        return (self.host or "unknown").lower()

    @property
    def location(self) -> str:
        if self.url:
            return self.url
        if self.port:
            return "%s:%s" % (self.host, self.port)
        return self.host or "-"

    def is_sensitive_tech(self) -> bool:
        blob = " ".join([self.name, self.product, self.service,
                         " ".join(self.tags)]).lower()
        return any(k in blob for k in SENSITIVE_TECH_KEYWORDS)

    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "severity": self.severity,
            "category": self.category,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "url": self.url,
            "evidence": (self.evidence or "")[:1000],
            "cves": self.cves,
            "tags": self.tags,
            "references": self.references,
            "cvss": self.cvss,
            "source_tool": self.source_tool,
            "source_file": self.source_file,
            "fingerprint": self.fingerprint,
            "chain_ids": self.chain_ids,
            "score": self.score,
            "priority": self.priority,
            "kev": self.kev,
            "epss": self.epss,
        }

    @classmethod
    def from_dict(cls, d: Dict) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in d.items() if k in known}
        f = cls(**payload)
        if not f.fingerprint:
            f.compute_fingerprint()
        return f


# --------------------------------------------------------------------------
# Host
# --------------------------------------------------------------------------

@dataclass
class Host:
    host: str
    findings: List[Finding] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    services: Dict[int, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)

    @property
    def worst_severity(self) -> str:
        worst = "info"
        for f in self.findings:
            if SEVERITY_RANK[f.severity] > SEVERITY_RANK[worst]:
                worst = f.severity
        return worst

    def counts(self) -> Dict[str, int]:
        out = {"total": len(self.findings), "info": 0, "low": 0, "medium": 0,
               "high": 0, "critical": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


# --------------------------------------------------------------------------
# AttackPath
# --------------------------------------------------------------------------

@dataclass
class AttackPath:
    """A set of correlated findings that form one attack story."""

    rule_id: str
    name: str
    story: str = ""
    severity: str = "medium"
    phases: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def hosts(self) -> List[str]:
        return list(dict.fromkeys(f.host for f in self.findings if f.host))

    @property
    def score(self) -> float:
        return max((f.score for f in self.findings), default=0.0)

    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "story": self.story,
            "severity": self.severity,
            "phases": self.phases,
            "hosts": self.hosts,
            "findings": [f.to_dict() for f in self.findings],
        }
