# VulnSutra MIT-style data seeds notice

The files in this directory are hand-curated SEED snapshots for offline
demonstration and air-gapped scoring. They are NOT live catalogs.

- kev.json: reduced snapshot inspired by the CISA Known Exploited
  Vulnerabilities catalog. Run `vulnsutra update-data` (online) to fetch
  the authoritative full catalog into ~/.vulnsutra/.
- epss.json: illustrative historical EPSS values for widely-exploited
  CVEs. EPSS probabilities change daily; refresh with
  `vulnsutra update-data`.

Sources:
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://www.first.org/epss
