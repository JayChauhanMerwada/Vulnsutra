# Writing VulnSutra chain rules

Chain rules are the heart of VulnSutra. A single finding says *what is
weak*; a chain rule says **how far an attacker gets** by combining
findings. Think of them as Sigma rules for attack paths - or nuclei
templates, but for chaining.

This is the complete authoring reference.

---

## The mental model

Every rule answers the question an experienced tester asks in their head:

> "If I combine what I found on this box, what is the actual worst case?"

```
finding A:   .git/config exposed                       (medium)
finding B:   directory listing on /static/             (medium)
finding C:   backup.zip downloadable                    (high)
                              │
                              ▼
CHAIN VS-003: Source code and configuration disclosure (medium+)
"Chaining them usually leaks source code, credentials and internal
paths - a direct foothold for deeper attacks."
```

## File format

A rule file is JSON with a top-level `rules` array. The built-in catalog
lives at `vulnsutra/data/rules/chains.json`; pass your own with
`--rules PATH` (merged file REPLACES the built-ins, so copy the ones you
want to keep).

```json
{
  "rules": [
    {
      "id": "VS-001",
      "name": "Exposed admin console with weak authentication",
      "story": "An administrative interface is internet-facing and its authentication is weak or default.",
      "severity": "high",
      "phases": ["Initial Access"],
      "scope": "host",
      "requires": [
        {"any": [{"category": "admin-panel"}, {"name_re": "(?i)\\badmin|manager"}]},
        {"any": [{"category": "default-creds"}, {"name_re": "(?i)default.?cred"}]}
      ]
    }
  ]
}
```

### Rule fields

| Field | Required | Type | Notes |
|---|---|---|---|
| `id` | yes | string | unique, shown in reports (`VS-001`...) |
| `name` | yes | string | human title shown in the report |
| `severity` | yes | string | `info` \| `low` \| `medium` \| `high` \| `critical` |
| `requires` | yes | list | 1+ condition blocks, **all** must match (AND) |
| `story` | recommended | string | the "so what" - shown under the chain title |
| `phases` | no | list of strings | kill-chain phase labels for orientation |
| `scope` | no | string | `host` (default) or `global` (cross-host chains) |

### Condition blocks

Each entry in `requires` is one block. A block matches when **any** of its
`any` options matches (OR). Blocks combine with AND.

| Field | Type | Meaning |
|---|---|---|
| `any` | list of options | OR-list of matchers (omit to use the block itself as a single matcher) |
| `min_count` | int | the block needs at least N matching findings (default 1). `min_count: 1` blocks act as guards and contribute only their worst finding to the story; `min_count > 1` blocks contribute every match (capped at 10) |

### Matcher options

| Option | Example | Meaning |
|---|---|---|
| `category` | `{"category": "sqli"}` | finding's normalized category (see below) |
| `tag` | `{"tag": "kev"}` | exact tag present |
| `tags` | `{"tags": ["exploit", "cve"]}` | any of these tags present |
| `cve` | `{"cve": "CVE-2021-44228"}` | exact CVE in the finding's CVE list |
| `has_cve` | `{"has_cve": true}` | finding carries any CVE at all |
| `name_re` | `{"name_re": "(?i)tomcat"}` | regex against the finding name |
| `port` | `{"port": 3306}` | exact port |
| `db_port` | `{"db_port": true}` | port is a known database port (1433/1521/3306/5432/6379/9200/11211/27017/5984) |
| `service` | `{"service": "http"}` | service name (nmap style) |
| `severity_min` | `{"severity_min": "medium"}` | finding severity at or above this |
| `private_host` | `{"private_host": true}` | host is RFC1918/loopback/internal (or public if `false`) |

## Categories

Parsers normalize every finding onto this vocabulary via keyword mapping
(`vulnsutra/models.py`):

```
admin-panel  default-creds  auth-weak  user-enumeration  path-traversal
file-upload  ssrf  sqli  xss  command-injection  vcs-exposure  backup-file
directory-listing  info-disclosure  outdated-software  weak-tls
missing-header  cookie-flags  redirect  csrf  file-inclusion  tech-detect
service-exposure  cve-identified  uncategorized
```

## The built-in catalog

| ID | Severity | Scope | Fires when |
|---|---|---|---|
| VS-001 | high | host | admin console + default/weak credentials |
| VS-002 | high | host | outdated software + a CVE attached (public exploit likely) |
| VS-003 | medium | host | 2+ of: .git exposure, backup file, directory listing, info disclosure |
| VS-004 | high | global | SSRF anywhere + exposed internal (private) service |
| VS-005 | high | host | database port/service directly reachable |
| VS-006 | medium | host | user enumeration + weak auth / missing protections |
| VS-007 | critical | host | injection-class finding + admin/auth weakness + medium+ severity |
| VS-008 | medium | host | 3+ exposed services/banners on one host |

## Tips

* **One rule, one story.** If the story needs "and then maybe", split it.
* **Guard blocks are cheap**: a `{"any": [{"severity_min": "medium"}]}`
  block with the default `min_count: 1` only contributes its worst match,
  so it sharpens a chain without bloating it.
* **Test rules** like the suite does (`tests/test_chains.py`): craft the
  smallest finding set that fires the rule, and one that almost does.
* **Scope `global`** is for pivot stories (SSRF -> internal, VPN -> DC);
  keep everything else `host` to avoid false correlations.
* Rules live in two places that must stay identical:
  `vulnsutra/data/rules/chains.json` (shipped catalog) and the
  `DEFAULT_CHAIN_RULES` fallback in `vulnsutra/chains.py` (used when the
  JSON is missing). Update both, or only the JSON if you deliberately
  want to override.
