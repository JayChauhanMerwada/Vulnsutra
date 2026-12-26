import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnsutra.enrich import Enrichment
from vulnsutra.models import Finding
from vulnsutra.prioritize import score_finding


def test_enrichment_loads_seed():
    e = Enrichment.load()
    assert e.stats()["kev_entries"] >= 40
    assert e.stats()["epss_entries"] >= 40
    assert "CVE-2021-44228" in e.kev
    assert e.epss["CVE-2021-44228"]["epss"] > 0.9


def test_enrichment_tags_kev_and_epss():
    e = Enrichment.load()
    f = Finding.create(name="Apache Log4j2 RCE detected",
                       host="h1", port=8080, severity="critical",
                       cves=["CVE-2021-44228"])
    n = e.apply([f])
    assert n >= 1
    assert f.kev is True
    assert f.epss > 0.9
    assert "kev" in f.tags
    assert "epss-high" in f.tags


def test_enrichment_ignores_unlisted_cves():
    e = Enrichment.load()
    f = Finding.create(name="Some custom issue", host="h1", port=80,
                       severity="low", cves=["CVE-2099-0001"])
    e.apply([f])
    assert f.kev is False
    assert f.epss == 0.0


def test_kev_epss_boost_score():
    plain = Finding.create(name="Apache Log4j2 RCE detected", host="h1",
                           port=8080, severity="high",
                           cves=["CVE-2021-44228"])
    not_kev = Finding.create(name="Same severity, obscure CVE", host="h1",
                             port=8080, severity="high",
                             cves=["CVE-2099-0001"])
    e = Enrichment.load()
    e.apply([plain, not_kev])
    s_plain = score_finding(plain, "internet", set())
    s_not = score_finding(not_kev, "internet", set())
    assert s_plain > s_not


def test_roundtrip_kev_epss_dict():
    f = Finding.create(name="X", host="h", severity="high",
                       cves=["CVE-2021-44228"])
    f.kev = True
    f.epss = 0.97
    d = f.to_dict()
    f2 = Finding.from_dict(d)
    assert f2.kev is True
    assert f2.epss == 0.97
