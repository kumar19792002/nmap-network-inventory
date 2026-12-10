"""Command line entry point.

    python -m inventory scan.xml --html report.html
    python -m inventory scan.xml --previous last_week.xml --html report.html
"""
from __future__ import annotations

import argparse
from pathlib import Path

from .nmapxml import load
from .report import to_csv, to_html, to_markdown
from .risk import assess, compare


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="inventory",
                                description="Turn Nmap XML into a network inventory with risks "
                                            "and changes since the last scan.")
    p.add_argument("scan", help="Nmap XML file (nmap ... -oX scan.xml)")
    p.add_argument("--previous", help="an older scan to compare against")
    p.add_argument("--html", help="save an HTML report")
    p.add_argument("--md", help="save a Markdown report")
    p.add_argument("--csv", help="save the inventory as CSV")
    args = p.parse_args(argv)

    scan = load(args.scan)
    risks = assess(scan)
    diff = compare(load(args.previous), scan) if args.previous else None

    print(f"Scan {scan.started}: {len(scan.up_hosts)} hosts up\n")
    for h in scan.up_hosts:
        name = f" ({h.hostname})" if h.hostname else ""
        print(f"{h.ip}{name}  {h.vendor}")
        for port in h.open_ports:
            print(f"    {port.label}")
        if not h.open_ports:
            print("    no open ports found")
    print(f"\nRisks: {len(risks)}")
    for r in risks:
        print(f"  [{r.severity}] {r.host} {r.port}: {r.why}")
    if diff is not None:
        print("\nChanges since previous scan:" + (" none" if diff.empty else ""))
        for h in diff.new_hosts:
            print(f"  NEW HOST   {h.ip} {h.hostname}")
        for h in diff.gone_hosts:
            print(f"  HOST GONE  {h.ip}")
        for ip, port in diff.new_ports:
            print(f"  NEW PORT   {ip} {port}")
        for ip, port in diff.closed_ports:
            print(f"  CLOSED     {ip} {port}")

    for path, content in ((args.html, lambda: to_html(scan, risks, diff)),
                          (args.md, lambda: to_markdown(scan, risks, diff)),
                          (args.csv, lambda: to_csv(scan))):
        if path:
            Path(path).write_text(content(), encoding="utf-8")
            print(f"Saved {path}")
    return 2 if any(r.severity in ("Critical", "High") for r in risks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
