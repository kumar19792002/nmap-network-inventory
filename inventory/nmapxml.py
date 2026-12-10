"""Read Nmap XML output (nmap -oX) into simple Python objects."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class Port:
    number: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""

    @property
    def key(self) -> str:
        return f"{self.number}/{self.protocol}"

    @property
    def label(self) -> str:
        detail = " ".join(x for x in (self.product, self.version) if x)
        return f"{self.key} {self.service}" + (f" ({detail})" if detail else "")


@dataclass
class Host:
    ip: str
    status: str = "up"
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os: str = ""
    ports: list[Port] = field(default_factory=list)

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == "open"]


@dataclass
class Scan:
    file: str
    started: str
    command: str
    hosts: list[Host]

    @property
    def up_hosts(self) -> list[Host]:
        return [h for h in self.hosts if h.status == "up"]


def load(path: str | Path) -> Scan:
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError(f"{path} is not Nmap XML (run nmap with -oX file.xml)")
    start = root.get("start")
    started = datetime.fromtimestamp(int(start)).strftime("%Y-%m-%d %H:%M") if start else ""
    hosts = []
    for h in root.findall("host"):
        host = Host(ip="", status=(h.find("status").get("state") if h.find("status") is not None
                                   else "up"))
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                host.ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                host.mac = a.get("addr", "")
                host.vendor = a.get("vendor", "")
        hn = h.find("hostnames/hostname")
        if hn is not None:
            host.hostname = hn.get("name", "")
        osm = h.find("os/osmatch")
        if osm is not None:
            host.os = f"{osm.get('name', '')} ({osm.get('accuracy', '?')}%)"
        for p in h.findall("ports/port"):
            st = p.find("state")
            sv = p.find("service")
            host.ports.append(Port(
                number=int(p.get("portid", 0)), protocol=p.get("protocol", "tcp"),
                state=st.get("state", "") if st is not None else "",
                service=sv.get("name", "") if sv is not None else "",
                product=sv.get("product", "") if sv is not None else "",
                version=sv.get("version", "") if sv is not None else ""))
        host.ports.sort(key=lambda x: (x.protocol, x.number))
        hosts.append(host)
    hosts.sort(key=lambda x: tuple(int(o) if o.isdigit() else 0 for o in x.ip.split(".")))
    return Scan(file=str(path), started=started, command=root.get("args", ""), hosts=hosts)
