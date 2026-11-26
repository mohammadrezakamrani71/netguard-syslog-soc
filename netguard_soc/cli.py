"""Command-line interface for NetGuardSyslogSOC."""

from __future__ import annotations

import argparse
from pathlib import Path

from .analyzer import analyze_logs
from .reporter import render_html_report, render_json_report, render_markdown_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netguard-soc",
        description="Lightweight Syslog & Network Incident Analyzer (Mini-SOC)",
    )
    parser.add_argument("--log", type=Path, required=True, help="Path to Syslog or auth.log file")
    parser.add_argument("--ssh-threshold", type=int, default=3, help="Failed SSH threshold (default: 3)")
    parser.add_argument("--flap-threshold", type=int, default=2, help="Interface flap threshold (default: 2)")
    parser.add_argument("--out-md", type=Path, help="Optional Markdown report output path")
    parser.add_argument("--out-html", type=Path, help="Optional HTML report output path")
    parser.add_argument("--out-json", type=Path, help="Optional JSON report output path")
    args = parser.parse_args(argv)

    log_text = args.log.read_text(encoding="utf-8")
    result = analyze_logs(
        log_text,
        ssh_threshold=args.ssh_threshold,
        flap_threshold=args.flap_threshold,
    )

    md = render_markdown_report(result, args.log.name)
    print(md)

    if args.out_md:
        args.out_md.write_text(md, encoding="utf-8")
    if args.out_html:
        args.out_html.write_text(render_html_report(result, args.log.name), encoding="utf-8")
    if args.out_json:
        args.out_json.write_text(render_json_report(result), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
