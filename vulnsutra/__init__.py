"""VulnSutra - Weave scattered scanner findings into attack paths.

VulnSutra is a scanner-agnostic, zero-dependency, offline-first CLI that
covers the *post-scan* lifecycle of a VAPT engagement:

    ingest -> normalize -> dedupe -> correlate -> chain -> prioritize
           -> report (md/html/sarif/json) -> baseline -> retest diff

" Sutra " (Sanskrit: thread / formula) - the tool threads individual
findings together into complete attack paths.
"""

__version__ = "0.1.0"
__author__ = "Jaydeep Chauhan"
__license__ = "MIT"
