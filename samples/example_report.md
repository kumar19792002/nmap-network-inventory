# Network Inventory Report

*Scan started 2026-12-08 10:00 · `nmap -sS -sV -O -oX scan.xml 192.168.56.0/24`*

**5** hosts up · **14** open ports · **10** risks

## Hosts

| IP | Hostname | Vendor | OS guess | Open ports |
|---|---|---|---|---|
| 192.168.56.1 | macmini-host | - | macOS 14 (96%) | 22 ssh |
| 192.168.56.10 | splunk01 | Oracle VirtualBox virtual NIC | Linux 5.X (96%) | 21 ftp, 22 ssh, 23 telnet, 8000 http, 8089 ssl/http, 9997 palace-6 |
| 192.168.56.30 | win11-01 | Oracle VirtualBox virtual NIC | Microsoft Windows 11 (96%) | 135 msrpc, 445 microsoft-ds |
| 192.168.56.101 | kali | Oracle VirtualBox virtual NIC | Linux 6.X (96%) | none |
| 192.168.56.102 | winsrv2025 | Oracle VirtualBox virtual NIC | Microsoft Windows Server 2025 (96%) | 135 msrpc, 139 netbios-ssn, 445 microsoft-ds, 3389 ms-wbt-server, 5985 http |

## Risks

| Severity | Host | Port | Why it matters | Fix |
|---|---|---|---|---|
| High | 192.168.56.10 | 23/tcp telnet (Linux telnetd) | Telnet sends usernames and passwords in clear text. | Disable Telnet; use SSH. |
| High | 192.168.56.102 | 3389/tcp ms-wbt-server (Microsoft Terminal Services) | RDP is a top brute-force and ransomware entry point. | Use a VPN or gateway, enable NLA and lockout. |
| Medium | 192.168.56.10 | 21/tcp ftp (vsftpd 3.0.5) | FTP sends credentials in clear text. | Use SFTP or FTPS instead. |
| Medium | 192.168.56.102 | 135/tcp msrpc (Microsoft Windows RPC) | Windows RPC is a common lateral-movement path. | Allow only from admin subnets. |
| Medium | 192.168.56.102 | 139/tcp netbios-ssn | NetBIOS leaks host and share information. | Disable NetBIOS over TCP/IP if unused. |
| Medium | 192.168.56.102 | 445/tcp microsoft-ds | SMB is a top target for ransomware and worms. | Never expose to the internet; require SMB signing. |
| Medium | 192.168.56.102 | 5985/tcp http (Microsoft HTTPAPI httpd 2.0) | WinRM (HTTP) allows remote PowerShell. | Restrict to admin hosts; prefer HTTPS 5986. |
| Medium | 192.168.56.30 | 135/tcp msrpc (Microsoft Windows RPC) | Windows RPC is a common lateral-movement path. | Allow only from admin subnets. |
| Medium | 192.168.56.30 | 445/tcp microsoft-ds | SMB is a top target for ransomware and worms. | Never expose to the internet; require SMB signing. |
| Low | 192.168.56.10 | 8000/tcp http (Splunkd httpd) | Web service without encryption. | Enable HTTPS. |

## Changes since the previous scan

- 🆕 New host **192.168.56.30** win11-01
- 🔓 New open port on 192.168.56.10: 21/tcp ftp (vsftpd 3.0.5)
- 🔓 New open port on 192.168.56.10: 23/tcp telnet (Linux telnetd)
