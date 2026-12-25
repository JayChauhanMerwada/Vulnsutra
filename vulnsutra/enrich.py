"""KEV / EPSS enrichment - real-world exploitation likelihood.

Severity says how bad a bug *could* be; CISA KEV and FIRST EPSS say how
often it *is* being exploited in the wild.  VulnSutra blends both:

* a seed catalog ships inside the package (offline / air-gapped works
  out of the box),
* ``vulnsutra update-data`` refreshes the full live catalogs into
  ``~/.vulnsutra/`` when you are online.

Sources:
* CISA Known Exploited Vulnerabilities catalog
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
* FIRST EPSS  https://www.first.org/epss
"""

from __future__ import annotations

import json
import os
from typing import Dict, List

from .models import Finding

PACKAGE_DATA = os.path.join(os.path.dirname(__file__), "data")
USER_DATA = os.path.join(os.path.expanduser("~"), ".vulnsutra")

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

# only keep EPSS entries at/above this probability to stay lightweight
EPSS_KEEP_THRESHOLD = 0.01


class Enrichment:
    """Loads KEV + EPSS catalogs and tags findings."""

    def __init__(self, kev: Dict[str, Dict], epss: Dict[str, Dict]):
        self.kev = kev
        self.epss = epss

    # -- loading ----------------------------------------------------------

    @classmethod
    def load(cls) -> "Enrichment":
        kev: Dict[str, Dict] = {}
        epss: Dict[str, Dict] = {}
        # user-updated catalogs win over bundled seeds
        for base in (PACKAGE_DATA, USER_DATA):
            kev.update(_load_kev(os.path.join(base, "kev.json")))
            epss.update(_load_json(os.path.join(base, "epss.json"))
                        .get("scores", {}))
        return cls(kev, epss)

    # -- application ------------------------------------------------------

    def apply(self, findings: List[Finding]) -> int:
        """Tag findings in place. Returns number of enriched findings."""
        n = 0
        for f in findings:
            for cve in f.cves:
                if cve in self.kev:
                    f.kev = True
                    entry = self.kev.get(cve) or {}
                    if "kev" not in f.tags:
                        f.tags.append("kev")
                    if (entry.get("knownRansomwareCampaignUse") == "Known"
                            and "ransomware" not in f.tags):
                        f.tags.append("ransomware")
                    n += 1
                    break
            for cve in f.cves:
                score = (self.epss.get(cve) or {}).get("epss")
                if score is not None:
                    f.epss = float(score)
                    if f.epss >= 0.1 and "epss-high" not in f.tags:
                        f.tags.append("epss-high")
                    n += 1
                    break
        return n

    def stats(self) -> Dict[str, int]:
        return {"kev_entries": len(self.kev), "epss_entries": len(self.epss)}


def _has(path: str) -> bool:
    return os.path.isfile(path)


def _load_kev(path: str) -> Dict[str, Dict]:
    """Load KEV in either seed format (list) or updated format (index)."""
    doc = _load_json(path)
    if not doc:
        return {}
    index = doc.get("vulnerabilities_index")
    if isinstance(index, dict):
        return index
    out: Dict[str, Dict] = {}
    for item in doc.get("vulnerabilities", []):
        cve = item.get("cveID")
        if cve:
            out[cve] = {
                "name": item.get("name", ""),
                "knownRansomwareCampaignUse":
                    item.get("knownRansomwareCampaignUse", "Unknown"),
                "dateAdded": item.get("dateAdded", ""),
            }
    return out


def _load_json(path: str) -> Dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------------------------
# update-data (online refresh)
# --------------------------------------------------------------------------

def update_data(verbose: bool = True) -> Dict[str, int]:
    """Download the live KEV catalog + EPSS scores into ~/.vulnsutra/."""
    os.makedirs(USER_DATA, exist_ok=True)
    results = {"kev": _update_kev(verbose), "epss": _update_epss(verbose)}
    return results


def _update_kev(verbose: bool) -> int:
    import gzip
    import urllib.request

    try:
        with urllib.request.urlopen(KEV_URL, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # offline, blocked, proxy...
        if verbose:
            print("[!] KEV download failed: %s" % exc)
        return 0
    index = {}
    for item in data.get("vulnerabilities", []):
        cve = item.get("cveID")
        if cve:
            index[cve] = {
                "name": item.get("name", ""),
                "knownRansomwareCampaignUse":
                    item.get("knownRansomwareCampaignUse", "Unknown"),
                "dateAdded": item.get("dateAdded", ""),
            }
    out = {"title": data.get("title", "CISA KEV"),
           "source": KEV_URL,
           "vulnerabilities_index": index}
    path = os.path.join(USER_DATA, "kev.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    if verbose:
        print("[+] KEV: %d entries -> %s" % (len(index), path))
    return len(index)


def _update_epss(verbose: bool) -> int:
    import csv
    import gzip
    import io
    import urllib.request

    try:
        req = urllib.request.Request(EPSS_URL, headers={"User-Agent":
                                                        "VulnSutra"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            raw = gzip.decompress(resp.read()).decode("utf-8")
    except Exception as exc:
        if verbose:
            print("[!] EPSS download failed: %s" % exc)
        return 0
    scores = {}
    reader = csv.DictReader(io.StringIO(raw))
    for row in reader:
        try:
            p = float(row.get("epss", 0) or 0)
        except ValueError:
            continue
        if p >= EPSS_KEEP_THRESHOLD:
            scores[row["cve"]] = {
                "epss": p,
                "percentile": float(row.get("percentile", 0) or 0),
            }
    out = {"source": EPSS_URL,
           "note": "EPSS scores >= %.2f kept (refresh via update-data)"
                   % EPSS_KEEP_THRESHOLD,
           "scores": scores}
    path = os.path.join(USER_DATA, "epss.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    if verbose:
        print("[+] EPSS: %d entries (>= %.2f) -> %s"
              % (len(scores), EPSS_KEEP_THRESHOLD, path))
    return len(scores)
