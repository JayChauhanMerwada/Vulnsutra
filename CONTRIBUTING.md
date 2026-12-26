# Contributing to VulnSutra

Thanks for helping build the post-scan layer for VAPT.

## Setup

```bash
git clone https://github.com/JayChauhanMerwada/Vulnsutra.git
cd Vulnsutra
pip install -e ".[dev]"
pytest                    # all tests must pass
```

## Ground rules

* **Zero runtime dependencies.** Python 3.8+ stdlib only. If you need a
  library, the answer is no (vendor a tiny pure-python subset if truly
  unavoidable, and discuss in an issue first).
* **Offline-first.** Everything must work with no network. KEV/EPSS seeds
  ship in the package; live refresh is optional via `vulnsutra update-data`.
* **Tests required** for parsers, rules and scoring changes. Add a sample
  fixture under `tests/` if your parser needs one.
* **Small, focused PRs.** One parser / one rule family / one bug.

## Adding a parser

See `docs/PARSERS.md` for the checklist: implement `parse(text, name) ->
List[Finding]`, add a `sniff` predicate, register it, add tests with a
realistic fixture.

## Adding chain rules

See `docs/RULES.md`. Rules go in `vulnsutra/data/rules/chains.json` **and**
the embedded fallback in `vulnsutra/chains.py` (kept identical; tests verify).
A new rule needs: realistic story text, correct severity, and a test that
fires it on crafted findings.

## Reporting bugs

Open an issue with: the command you ran, the (redacted) scanner input or a
synthetic equivalent, and the traceback or wrong output.
