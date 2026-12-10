# Nmap Network Inventory

A Python tool that turns an Nmap scan into a clean network inventory: which devices are on the network, which ports are open, which services are risky and why, and **what changed since the last scan**.

![Example HTML report](screenshots/sample_report.png)

## What it does

1. Reads Nmap's XML output (`nmap ... -oX scan.xml`).
2. Lists every host with its hostname, MAC vendor, OS guess and open ports.
3. Flags risky services in plain English, with the fix for each:

| Port | Service | Severity | Why it matters |
|---|---|---|---|
| 23 | Telnet | High | Sends usernames and passwords in clear text |
| 3389 | RDP | High | Top brute-force and ransomware entry point |
| 3306 / 1433 | Databases | High | Should not be open to the whole network |
| 5900 | VNC | High | Often weak or no authentication |
| 445 / 139 | SMB / NetBIOS | Medium | Top target for worms and ransomware |
| 21 | FTP | Medium | Clear-text credentials |
| 161 | SNMP | Medium | Plain-text community strings (v1/v2c) |
| 5985 | WinRM | Medium | Remote PowerShell over HTTP |
| 80 / 8000 / 8080 | HTTP | Low | No encryption |

4. Compares two scans and shows **new hosts, hosts that disappeared, new open ports and closed ports**. Running a weekly scan this way is a simple way to catch unexpected devices and services.
5. Saves an HTML report, a Markdown report and a CSV inventory.

## Why I built it

Knowing what is on your network is the first CIS Control. In my home lab I keep adding VMs, and I wanted an easy way to see exactly what each one exposes and to notice when something changes. This combines my CCNA networking knowledge with how a security team tracks assets and attack surface.

## Quick start

No external packages needed (Python 3.9+). Nmap is only needed to make your own scans.

```bash
git clone https://github.com/kumar19792002/nmap-network-inventory.git
cd nmap-network-inventory

# Report on a sample scan of my lab, compared with the week before
python3 -m inventory samples/lab_scan_week2.xml --previous samples/lab_scan_week1.xml \
    --html report.html --csv inventory.csv
```

Output:

```
Risks: 10
  [High] 192.168.56.10 23/tcp telnet (Linux telnetd): Telnet sends usernames and passwords in clear text.
  [High] 192.168.56.102 3389/tcp ms-wbt-server: RDP is a top brute-force and ransomware entry point.
  ...
Changes since previous scan:
  NEW HOST   192.168.56.30 win11-01
  NEW PORT   192.168.56.10 21/tcp ftp (vsftpd 3.0.5)
  NEW PORT   192.168.56.10 23/tcp telnet (Linux telnetd)
```

Sample outputs: [HTML](samples/example_report.html) · [Markdown](samples/example_report.md) · [CSV](samples/example_inventory.csv)

### Scan your own lab

```bash
sudo nmap -sS -sV -O 192.168.56.0/24 -oX scans/$(date +%F).xml
python3 -m inventory scans/2026-12-10.xml --previous scans/2026-12-03.xml --html report.html
```

| Option | Meaning |
|---|---|
| `--previous FILE` | Compare against an older scan |
| `--html FILE` | Save an HTML report |
| `--md FILE` | Save a Markdown report |
| `--csv FILE` | Save the inventory as CSV (open in Excel) |

The tool exits with code `2` when it finds High or Critical risks, so it can run in a weekly script.

## Full lab walkthrough

[`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md) walks through scanning my lab, fixing what the report finds, and scanning again to prove the fix.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Notes

- **Only scan networks you own or have written permission to test.**
- Port risk ratings are general guidance; the right answer depends on what the host is for.
- Built with AI-assisted coding (Claude). Tested with the included sample scans and unit tests; the lab walkthrough is in [`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md).
