"""Nmap XML output parser.

Consumes ``nmap -oX scan.xml`` output.  Produces:

* one ``service-exposure`` finding per open port (feeds chain rules)
* ``tech-detect`` findings for service banners (product/version)
* ``cve-identified`` findings when a script (e.g. ``vulners``) prints
  CVE identifiers in its output
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import List, Optional

from ..models import DB_PORTS, Finding, extract_cves

CVE_IN_SCRIPT = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def parse(text: str, source_name: str = "") -> List[Finding]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("invalid nmap XML: %s" % exc)
    if root.tag != "nmaprun":
        raise ValueError("XML root is <%s>, expected <nmaprun>" % root.tag)

    findings: List[Finding] = []
    for host_el in root.iter("host"):
        findings.extend(_parse_host(host_el, source_name))
    return findings


def _host_address(host_el) -> str:
    addr = host_el.find("address[@addrtype='ipv4']")
    if addr is None:
        addr = host_el.find("address[@addrtype='ipv6']")
    if addr is None:
        addr = host_el.find("address")
    return addr.get("addr", "unknown") if addr is not None else "unknown"


def _hostname(host_el) -> Optional[str]:
    hn = host_el.find("hostnames/hostname")
    return hn.get("name") if hn is not None else None


def _parse_host(host_el, source_name: str) -> List[Finding]:
    ip = _host_address(host_el)
    dns = _hostname(host_el)
    # host identity = IP so findings merge with IP-based scanners
    # (nuclei, ZAP); the DNS name is preserved as a tag + technology.
    display = ip
    host_tags = (["hostname:%s" % dns] if dns else [])
    findings: List[Finding] = []

    for port_el in host_el.iter("port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue
        port = int(port_el.get("portid", "0") or 0)
        proto = port_el.get("protocol", "tcp")
        service_el = port_el.find("service")
        service = (service_el.get("name") if service_el is not None else "") or ""
        product = (service_el.get("product") if service_el is not None else "") or ""
        version = (service_el.get("version") if service_el is not None else "") or ""
        tunnel = (service_el.get("tunnel") if service_el is not None else "") or ""
        label_parts = [service or proto, product, version]
        label = " ".join(p for p in label_parts if p).strip()
        if tunnel:
            label = "%s (%s)" % (label, tunnel)

        # 1) service exposure finding (category may be overridden for DB ports)
        findings.append(Finding.create(
            name="Open service: %s" % (label or "port %d" % port),
            host=display,
            port=port,
            severity="info",
            service=service,
            product=product,
            version=version,
            evidence="%s/%s %s" % (port, proto, label),
            tags=["nmap", "service"] + (["db"] if port in DB_PORTS else [])
                 + host_tags,
            source_tool="nmap",
            source_file=source_name,
        ))

        # 2) tech detection with version banner
        if product or (service and service not in ("unknown",)):
            findings.append(Finding.create(
                name="Service banner: %s" % label,
                host=display,
                port=port,
                severity="info",
                category="tech-detect",
                service=service,
                product=product,
                version=version,
                evidence=service_el.get("extrainfo", "")
                if service_el is not None else "",
                tags=["nmap", "banner"] + host_tags,
                source_tool="nmap",
                source_file=source_name,
            ))

        # 3) script outputs with CVE mentions -> cve-identified findings
        for script_el in port_el.iter("script"):
            output = script_el.get("output", "") or ""
            script_id = script_el.get("id", "")
            cves = extract_cves(output)
            if not cves:
                continue
            sev = "high"
            findings.append(Finding.create(
                name="Script %s reports %s" % (script_id, ", ".join(cves[:3])),
                host=display,
                port=port,
                severity=sev,
                category="cve-identified",
                service=service,
                product=product,
                evidence=output[:800],
                cves=cves,
                tags=["nmap", "script", "vulners"] + host_tags,
                source_tool="nmap",
                source_file=source_name,
            ))

    # host-level scripts
    for script_el in host_el.iter("hostscript"):
        output = script_el.get("output", "") or ""
        script_id = script_el.get("id", "")
        cves = extract_cves(output)
        if cves:
            findings.append(Finding.create(
                name="Host script %s reports %s" % (script_id, ", ".join(cves[:3])),
                host=display,
                severity="high",
                category="cve-identified",
                evidence=output[:800],
                cves=cves,
                tags=["nmap", "script"] + host_tags,
                source_tool="nmap",
                source_file=source_name,
            ))
    return findings
