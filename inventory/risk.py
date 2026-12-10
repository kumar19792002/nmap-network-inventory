"""Risk rules for open ports, and a diff between two scans."""
from __future__ import annotations

from dataclasses import dataclass

from .nmapxml import Host, Scan

# port: (severity, why it matters, what to do)
RISKY_PORTS = {
    23: ("High", "Telnet sends usernames and passwords in clear text.", "Disable Telnet; use SSH."),
    21: ("Medium", "FTP sends credentials in clear text.", "Use SFTP or FTPS instead."),
    69: ("Medium", "TFTP has no authentication.", "Disable unless needed for network devices."),
    111: ("Medium", "RPC portmapper exposes service details.", "Block from untrusted networks."),
    135: ("Medium", "Windows RPC is a common lateral-movement path.", "Allow only from admin subnets."),
    139: ("Medium", "NetBIOS leaks host and share information.", "Disable NetBIOS over TCP/IP if unused."),
    445: ("Medium", "SMB is a top target for ransomware and worms.", "Never expose to the internet; require SMB signing."),
    161: ("Medium", "SNMP v1/v2c uses plain-text community strings.", "Use SNMPv3 or restrict to the management VLAN."),
    1433: ("High", "Database port open to the network.", "Restrict to application servers only."),
    3306: ("High", "Database port open to the network.", "Restrict to application servers only."),
    3389: ("High", "RDP is a top brute-force and ransomware entry point.", "Use a VPN or gateway, enable NLA and lockout."),
    5900: ("High", "VNC often has weak or no authentication.", "Disable or tunnel over SSH/VPN."),
    5985: ("Medium", "WinRM (HTTP) allows remote PowerShell.", "Restrict to admin hosts; prefer HTTPS 5986."),
    80: ("Low", "Web service without encryption.", "Redirect to HTTPS."),
    8080: ("Low", "Alternate web service, often an admin panel.", "Check what it is; require HTTPS and login."),
    8000: ("Low", "Web service without encryption.", "Enable HTTPS."),
}


@dataclass
class Risk:
    host: str
    port: str
    severity: str
    why: str
    fix: str


def assess(scan: Scan) -> list[Risk]:
    risks = []
    for h in scan.up_hosts:
        for p in h.open_ports:
            if p.number in RISKY_PORTS:
                sev, why, fix = RISKY_PORTS[p.number]
                risks.append(Risk(h.ip, p.label, sev, why, fix))
            if p.product.lower().startswith("vsftpd 2.3.4"):
                risks.append(Risk(h.ip, p.label, "Critical",
                                  "vsftpd 2.3.4 contains a known backdoor.", "Upgrade immediately."))
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    risks.sort(key=lambda r: (order[r.severity], r.host))
    return risks


@dataclass
class Diff:
    new_hosts: list[Host]
    gone_hosts: list[Host]
    new_ports: list[tuple[str, str]]
    closed_ports: list[tuple[str, str]]

    @property
    def empty(self) -> bool:
        return not (self.new_hosts or self.gone_hosts or self.new_ports or self.closed_ports)


def compare(old: Scan, new: Scan) -> Diff:
    o = {h.ip: h for h in old.up_hosts}
    n = {h.ip: h for h in new.up_hosts}
    new_ports, closed = [], []
    for ip in sorted(set(o) & set(n)):
        before = {p.key: p for p in o[ip].open_ports}
        after = {p.key: p for p in n[ip].open_ports}
        new_ports += [(ip, after[k].label) for k in sorted(set(after) - set(before))]
        closed += [(ip, before[k].label) for k in sorted(set(before) - set(after))]
    return Diff(new_hosts=[n[ip] for ip in sorted(set(n) - set(o))],
                gone_hosts=[o[ip] for ip in sorted(set(o) - set(n))],
                new_ports=new_ports, closed_ports=closed)
