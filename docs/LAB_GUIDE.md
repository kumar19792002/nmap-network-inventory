# Lab Guide: Know Your Network (Scan → Fix → Rescan)

**Lab:** my SOC home lab (VirtualBox) · **Time:** about 1 hour · **Skills:** Nmap, service hardening, asset inventory, change tracking

## Goal

Build an inventory of every device in my lab, find risky services, fix them, then scan again and **prove** the fix with the "changes since last scan" report. This is the same scan → fix → verify loop a vulnerability management team runs.

## Lab setup

| Machine | Role | IP |
|---|---|---|
| Kali Linux | Scanner | 192.168.56.101 |
| Windows Server 2025 | Target | 192.168.56.102 |
| Ubuntu Server | Splunk (target) | 192.168.56.10 |
| Mac mini | VirtualBox host | 192.168.56.1 |

All on the VirtualBox **host-only network 192.168.56.0/24**.

> Lab rule: only scan networks I own.

## Step 1: Baseline scan

From Kali:

```bash
mkdir -p ~/scans
sudo nmap -sS -sV -O 192.168.56.0/24 -oX ~/scans/baseline.xml
```

What the flags mean:

| Flag | Meaning |
|---|---|
| `-sS` | SYN scan (half-open, fast) |
| `-sV` | Detect service versions |
| `-O` | Guess the operating system |
| `-oX` | Save as XML for the inventory tool |

📸 **Screenshot 1:** Nmap running in Kali.

## Step 2: Build the inventory

Copy the XML to the machine with this repo, then:

```bash
python3 -m inventory ~/scans/baseline.xml --html reports/baseline.html --csv reports/baseline.csv
```

Open `reports/baseline.html` in a browser.

📸 **Screenshot 2:** the HTML report (risks table at the top).

## Step 3: Add a risky service on purpose

On Ubuntu, turn on Telnet so there is something to find:

```bash
sudo apt install -y telnetd inetutils-inetd && sudo systemctl restart inetutils-inetd
```

Scan again and compare with the baseline:

```bash
sudo nmap -sS -sV 192.168.56.0/24 -oX ~/scans/after-telnet.xml
python3 -m inventory ~/scans/after-telnet.xml --previous ~/scans/baseline.xml --html reports/change.html
```

You should see `NEW PORT 192.168.56.10 23/tcp telnet` and a **High** risk.

📸 **Screenshot 3:** the "Changes since the previous scan" section.

## Step 4: Fix the findings

| Finding | Fix in the lab |
|---|---|
| Telnet on Ubuntu | `sudo apt purge -y telnetd` (use SSH instead) |
| RDP open on Windows Server | Allow 3389 only from the admin machine in Windows Firewall; keep NLA on |
| SMB 445 / NetBIOS 139 | Keep SMB for file sharing but turn on SMB signing; disable NetBIOS over TCP/IP on the adapter |
| WinRM 5985 | Restrict to the admin machine, or switch to HTTPS (5986) |
| Splunk web on HTTP 8000 | Turn on HTTPS in Splunk Web settings |

Windows Firewall example (run as Administrator on the server):

```powershell
Set-NetFirewallRule -DisplayGroup "Remote Desktop" -RemoteAddress 192.168.56.1
```

## Step 5: Rescan to prove the fix

```bash
sudo nmap -sS -sV 192.168.56.0/24 -oX ~/scans/after-fix.xml
python3 -m inventory ~/scans/after-fix.xml --previous ~/scans/after-telnet.xml --html reports/after-fix.html
```

You should see `CLOSED 192.168.56.10 23/tcp telnet`.

📸 **Screenshot 4:** the closed-port change in the report.

## Done when

- [ ] Baseline inventory of every lab VM (HTML + CSV)
- [ ] Telnet added, detected as a new High-risk port
- [ ] Telnet removed and confirmed closed on rescan
- [ ] At least one Windows finding fixed (RDP restricted or SMB signing on)
- [ ] Screenshots added to `screenshots/`

## Mini vulnerability report (for the repo)

```
Asset:        splunk01 (192.168.56.10)
Finding:      Telnet (23/tcp) open, credentials sent in clear text
Severity:     High
Fix:          Removed telnetd; SSH only
Verified:     Rescan on [date] shows 23/tcp closed
```

## What I learned

- [How a SYN scan works and why -sV takes longer]
- [Which service surprised you the most]
- [Why tracking changes matters more than one scan]

## Share it

- **LinkedIn:** before/after screenshots of the risk table + "scan, fix, verify" in 3 sentences.
- **GitHub:** push the reports (no public IPs) and screenshots.
