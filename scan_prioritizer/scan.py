"""Parse Nmap XML output and flag risky exposures (no AI, no network).

Run Nmap with -sV -oX scan.xml on networks you own or are authorized to test,
then feed scan.xml to this tool.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field


@dataclass
class Service:
    port: int
    protocol: str
    name: str
    product: str = ""
    version: str = ""

    @property
    def label(self) -> str:
        return " ".join(x for x in (self.product, self.version) if x) or self.name


@dataclass
class Host:
    address: str
    hostname: str = ""
    os: str = ""
    services: list[Service] = field(default_factory=list)


@dataclass
class Risk:
    severity: str  # low | medium | high | critical
    host: str
    port: int
    issue: str
    fix: str


# Service name -> (severity, why it's risky, how to fix it)
RISKY_SERVICES = {
    "telnet": ("critical", "Telnet sends logins in clear text", "Disable Telnet and use SSH"),
    "ftp": ("high", "FTP sends logins and files in clear text", "Replace with SFTP or FTPS"),
    "microsoft-ds": ("high", "SMB exposed; a common ransomware and worm entry point",
                     "Block 445 at the firewall; disable SMBv1"),
    "netbios-ssn": ("medium", "NetBIOS leaks host and share information", "Block 139 at the firewall"),
    "ms-wbt-server": ("high", "RDP exposed; a top target for brute force",
                      "Put RDP behind a VPN or gateway and require MFA"),
    "vnc": ("high", "VNC often has weak or no authentication", "Restrict to VPN; require strong passwords"),
    "mysql": ("high", "Database reachable from the network", "Bind to localhost or restrict by firewall"),
    "ms-sql-s": ("high", "Database reachable from the network", "Restrict by firewall; disable sa login"),
    "postgresql": ("high", "Database reachable from the network", "Restrict by firewall and pg_hba.conf"),
    "redis": ("critical", "Redis often runs with no authentication", "Bind to localhost and set requirepass"),
    "mongodb": ("critical", "MongoDB often runs with no authentication", "Enable auth and bind to localhost"),
    "snmp": ("medium", "SNMP v1/v2 uses guessable community strings", "Use SNMPv3 or disable it"),
    "http": ("low", "Unencrypted web traffic", "Redirect to HTTPS"),
}

# Products whose old versions are well-known risks: product keyword -> (minimum safe major.minor, note)
OUTDATED = {
    "OpenSSH": ((8, 0), "Old OpenSSH releases have known vulnerabilities"),
    "Apache httpd": ((2, 4), "Apache 2.2 and older are end of life"),
    "vsftpd": ((3, 0), "Old vsftpd; version 2.3.4 shipped with a backdoor"),
    "Microsoft IIS httpd": ((10, 0), "Old IIS versions are end of life"),
}

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def parse_nmap_xml(xml_text: str) -> list[Host]:
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = h.find("address[@addrtype='ipv4']")
        if addr is None:  # (Elements with no children are falsy, so don't use `or` here)
            addr = h.find("address")
        name = h.find("hostnames/hostname")
        osmatch = h.find("os/osmatch")
        host = Host(
            address=addr.get("addr") if addr is not None else "unknown",
            hostname=name.get("name", "") if name is not None else "",
            os=osmatch.get("name", "") if osmatch is not None else "",
        )
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            host.services.append(Service(
                port=int(p.get("portid")),
                protocol=p.get("protocol", "tcp"),
                name=svc.get("name", "unknown") if svc is not None else "unknown",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
            ))
        hosts.append(host)
    return hosts


def _major_minor(version: str) -> tuple[int, int] | None:
    digits = []
    for part in version.replace("p", ".").split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        if not num:
            break
        digits.append(int(num))
    return (digits + [0])[:2] if digits else None  # type: ignore[return-value]


def find_risks(hosts: list[Host]) -> list[Risk]:
    risks = []
    for h in hosts:
        for s in h.services:
            if s.name in RISKY_SERVICES:
                sev, issue, fix = RISKY_SERVICES[s.name]
                risks.append(Risk(sev, h.address, s.port, f"{issue} ({s.label})", fix))
            for product, (minimum, note) in OUTDATED.items():
                if product.lower() in s.product.lower():
                    mm = _major_minor(s.version)
                    if mm and tuple(mm) < minimum:
                        risks.append(Risk("high", h.address, s.port,
                                          f"{note}: {s.product} {s.version}",
                                          f"Upgrade {s.product} to a supported release"))
    risks.sort(key=lambda r: (ORDER[r.severity], r.host, r.port))
    return risks
