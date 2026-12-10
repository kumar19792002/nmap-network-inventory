"""Write two example Nmap XML scans of the lab (a week apart) to samples/.
The second scan has a new host and a new risky port, so the diff has something to show."""
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "samples"
HOSTS_WEEK1 = [
    ("192.168.56.1", "macmini-host", "0A:00:27:00:00:01", "", "macOS 14", [
        (22, "ssh", "OpenSSH", "9.0")]),
    ("192.168.56.10", "splunk01", "08:00:27:AA:00:10", "Oracle VirtualBox virtual NIC", "Linux 5.X", [
        (22, "ssh", "OpenSSH", "9.6p1 Ubuntu"), (8000, "http", "Splunkd httpd", ""),
        (8089, "ssl/http", "Splunkd httpd", ""), (9997, "palace-6", "", "")]),
    ("192.168.56.101", "kali", "08:00:27:BB:01:01", "Oracle VirtualBox virtual NIC", "Linux 6.X", []),
    ("192.168.56.102", "winsrv2025", "08:00:27:AA:01:02", "Oracle VirtualBox virtual NIC",
     "Microsoft Windows Server 2025", [
        (135, "msrpc", "Microsoft Windows RPC", ""), (139, "netbios-ssn", "", ""),
        (445, "microsoft-ds", "", ""), (3389, "ms-wbt-server", "Microsoft Terminal Services", ""),
        (5985, "http", "Microsoft HTTPAPI httpd", "2.0")]),
]
HOSTS_WEEK2 = [h for h in HOSTS_WEEK1]
HOSTS_WEEK2[1] = HOSTS_WEEK1[1][:5] + (HOSTS_WEEK1[1][5] + [(21, "ftp", "vsftpd", "3.0.5"),
                                                            (23, "telnet", "Linux telnetd", "")],)
HOSTS_WEEK2.append(("192.168.56.30", "win11-01", "08:00:27:AA:00:30", "Oracle VirtualBox virtual NIC",
                    "Microsoft Windows 11", [(135, "msrpc", "Microsoft Windows RPC", ""),
                                             (445, "microsoft-ds", "", "")]))


def xml(hosts, start, args):
    out = [f'<?xml version="1.0" encoding="UTF-8"?>',
           f'<nmaprun scanner="nmap" args="{args}" start="{start}" version="7.95">']
    for ip, name, mac, vendor, os, ports in hosts:
        out.append('<host><status state="up" reason="arp-response"/>')
        out.append(f'<address addr="{ip}" addrtype="ipv4"/>')
        out.append(f'<address addr="{mac}" addrtype="mac" vendor="{vendor}"/>')
        out.append(f'<hostnames><hostname name="{name}" type="PTR"/></hostnames><ports>')
        for num, svc, prod, ver in ports:
            out.append(f'<port protocol="tcp" portid="{num}"><state state="open" reason="syn-ack"/>'
                       f'<service name="{svc}" product="{prod}" version="{ver}" method="probed"/></port>')
        out.append(f'</ports><os><osmatch name="{os}" accuracy="96"/></os></host>')
    out.append("</nmaprun>")
    return "\n".join(out) + "\n"


ARGS = "nmap -sS -sV -O -oX scan.xml 192.168.56.0/24"
(OUT / "lab_scan_week1.xml").write_text(xml(HOSTS_WEEK1, 1796137200, ARGS))
(OUT / "lab_scan_week2.xml").write_text(xml(HOSTS_WEEK2, 1796742000, ARGS))
print("wrote samples")
