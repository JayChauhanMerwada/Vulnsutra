"""Correlation: group normalized findings by host and service.

Builds the host/service/finding graph that the chain-rule engine and
the reports reason over.
"""

from __future__ import annotations

from typing import Dict, List

from .models import Finding, Host, SEVERITY_RANK

PRIVATE_V4_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                       "172.19.", "172.2", "172.30.", "172.31.", "127.",
                       "169.254.")


def is_private_host(host: str) -> bool:
    """Rough RFC1918 / loopback check (good enough for context tagging)."""
    if not host:
        return False
    host = host.lower()
    if host in ("localhost",) or host.endswith(".local", ) or host.endswith(
            ".internal") or host.endswith(".corp"):
        return True
    if ":" in host and not host.startswith("["):  # naive ipv6
        return host.startswith(("fe80", "fc", "fd", "::1"))
    return host.startswith(PRIVATE_V4_PREFIXES)


def correlate(findings: List[Finding]) -> Dict[str, Host]:
    """Group findings into :class:`Host` records keyed by host identifier."""
    hosts: Dict[str, Host] = {}
    for f in findings:
        key = (f.host or "unknown").lower()
        if key not in hosts:
            hosts[key] = Host(host=f.host or "unknown")
        h = hosts[key]
        h.findings.append(f)
        if f.port and f.port not in h.ports:
            h.ports.append(f.port)
        if f.port and f.service and f.port not in h.services:
            h.services[f.port] = f.service
        if f.product and f.product not in h.technologies:
            h.technologies.append(f.product)
        if f.category == "tech-detect":
            label = f.name.replace("Tech detection: ", "").strip()
            if label and label not in h.technologies:
                h.technologies.append(label)
        # DNS aliases (e.g. nmap hostname:... tags) become host labels
        for t in f.tags:
            if t.startswith("hostname:") and len(t) > 9:
                alias = t[len("hostname:"):]
                if alias not in h.technologies:
                    h.technologies.append(alias)
    for h in hosts.values():
        h.ports.sort()
        h.findings.sort(key=lambda x: -SEVERITY_RANK[x.severity])
    return hosts


def host_labels(hosts: Dict[str, Host]) -> Dict[str, List[str]]:
    """Human-readable labels per host (technologies, worst severity)."""
    labels: Dict[str, List[str]] = {}
    for key, h in hosts.items():
        parts = []
        if h.technologies:
            parts.append("/".join(h.technologies[:3]))
        parts.append("ports: %s" % (",".join(str(p) for p in h.ports[:8]) or "-"))
        labels[key] = parts
    return labels
