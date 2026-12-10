"""HTML, Markdown and CSV output."""
from __future__ import annotations

import csv
import html
import io
from datetime import datetime

from .nmapxml import Scan
from .risk import Diff, Risk

SEV_COLOR = {"Critical": "#7f1d1d", "High": "#b91c1c", "Medium": "#b45309", "Low": "#1d4ed8"}


def to_csv(scan: Scan) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["ip", "hostname", "mac", "vendor", "os", "port", "service", "product", "version"])
    for h in scan.up_hosts:
        rows = h.open_ports or [None]
        for p in rows:
            w.writerow([h.ip, h.hostname, h.mac, h.vendor, h.os,
                        p.key if p else "", p.service if p else "",
                        p.product if p else "", p.version if p else ""])
    return out.getvalue()


def to_markdown(scan: Scan, risks: list[Risk], diff: Diff | None = None) -> str:
    lines = [
        "# Network Inventory Report", "",
        f"*Scan started {scan.started} · `{scan.command}`*", "",
        f"**{len(scan.up_hosts)}** hosts up · "
        f"**{sum(len(h.open_ports) for h in scan.up_hosts)}** open ports · "
        f"**{len(risks)}** risks", "",
        "## Hosts", "", "| IP | Hostname | Vendor | OS guess | Open ports |", "|---|---|---|---|---|",
    ]
    for h in scan.up_hosts:
        ports = ", ".join(f"{p.number} {p.service}" for p in h.open_ports) or "none"
        lines.append(f"| {h.ip} | {h.hostname or '-'} | {h.vendor or '-'} | {h.os or '-'} | {ports} |")
    lines += ["", "## Risks", ""]
    if risks:
        lines += ["| Severity | Host | Port | Why it matters | Fix |", "|---|---|---|---|---|"]
        lines += [f"| {r.severity} | {r.host} | {r.port} | {r.why} | {r.fix} |" for r in risks]
    else:
        lines.append("No risky services found.")
    if diff is not None:
        lines += ["", "## Changes since the previous scan", ""]
        if diff.empty:
            lines.append("No changes.")
        lines += [f"- 🆕 New host **{h.ip}** {h.hostname}" for h in diff.new_hosts]
        lines += [f"- ❌ Host gone: {h.ip}" for h in diff.gone_hosts]
        lines += [f"- 🔓 New open port on {ip}: {p}" for ip, p in diff.new_ports]
        lines += [f"- 🔒 Port closed on {ip}: {p}" for ip, p in diff.closed_ports]
    return "\n".join(lines) + "\n"


def to_html(scan: Scan, risks: list[Risk], diff: Diff | None = None) -> str:
    e = html.escape
    sev_count = {s: sum(r.severity == s for r in risks) for s in SEV_COLOR}
    host_rows = "".join(
        f"<tr><td><b>{e(h.ip)}</b><br><small>{e(h.hostname)}</small></td>"
        f"<td>{e(h.vendor or '-')}<br><small>{e(h.mac)}</small></td><td>{e(h.os or '-')}</td>"
        f"<td>{'<br>'.join(e(p.label) for p in h.open_ports) or '<i>none</i>'}</td></tr>"
        for h in scan.up_hosts)
    risk_rows = "".join(
        f"<tr><td><span class='sev' style='background:{SEV_COLOR[r.severity]}'>{r.severity}</span></td>"
        f"<td>{e(r.host)}</td><td>{e(r.port)}</td><td>{e(r.why)}</td><td>{e(r.fix)}</td></tr>"
        for r in risks) or "<tr><td colspan=5>No risky services found.</td></tr>"
    diff_html = ""
    if diff is not None:
        items = ([f"🆕 New host <b>{e(h.ip)}</b> {e(h.hostname)}" for h in diff.new_hosts]
                 + [f"❌ Host gone: {e(h.ip)}" for h in diff.gone_hosts]
                 + [f"🔓 New open port on {e(ip)}: {e(p)}" for ip, p in diff.new_ports]
                 + [f"🔒 Port closed on {e(ip)}: {e(p)}" for ip, p in diff.closed_ports])
        diff_html = ("<h2>Changes since the previous scan</h2><ul>"
                     + ("".join(f"<li>{i}</li>" for i in items) or "<li>No changes.</li>") + "</ul>")
    cards = "".join(
        f"<div class='card'><div class='n'>{v}</div><div>{k}</div></div>" for k, v in [
            ("Hosts up", len(scan.up_hosts)),
            ("Open ports", sum(len(h.open_ports) for h in scan.up_hosts)),
            *[(f"{s} risks", c) for s, c in sev_count.items() if c]])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Network Inventory Report</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;margin:0;background:#f5f6f8;color:#111}}
header{{background:#0f172a;color:#fff;padding:24px 32px}} header small{{color:#94a3b8}}
main{{padding:24px 32px;max-width:1100px}} h2{{margin-top:32px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap}} .card{{background:#fff;border-radius:10px;padding:14px 20px;
box-shadow:0 1px 3px #0001;min-width:120px}} .card .n{{font-size:28px;font-weight:700}}
table{{border-collapse:collapse;width:100%;background:#fff;border-radius:10px;overflow:hidden;
box-shadow:0 1px 3px #0001}} th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #eee;
vertical-align:top;font-size:14px}} th{{background:#f1f5f9}}
.sev{{color:#fff;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:600}}
small{{color:#64748b}} code{{background:#e2e8f0;padding:2px 6px;border-radius:4px}}
</style></head><body>
<header><h1 style="margin:0">Network Inventory Report</h1>
<small>Scan started {e(scan.started)} · generated {datetime.now():%Y-%m-%d %H:%M}</small><br>
<small><code style="background:#1e293b;color:#e2e8f0">{e(scan.command)}</code></small></header>
<main><div class="cards">{cards}</div>
<h2>Risks</h2><table><tr><th>Severity</th><th>Host</th><th>Port</th><th>Why it matters</th><th>Fix</th></tr>
{risk_rows}</table>
{diff_html}
<h2>Hosts</h2><table><tr><th>Host</th><th>Vendor / MAC</th><th>OS guess</th><th>Open ports</th></tr>
{host_rows}</table>
<p><small>Only scan networks you own or have permission to test.</small></p></main></body></html>
"""
