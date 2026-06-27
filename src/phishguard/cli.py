from __future__ import annotations

import argparse
from pathlib import Path

from phishguard.analyzer import analyze_path
from phishguard.intel import ThreatIntel
from phishguard.report import write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Analyze .eml files and generate explainable phishing risk reports.",
    )
    parser.add_argument("input", help="Path to one .eml file or a directory of .eml files.")
    parser.add_argument("--intel", help="CSV file containing threat-intelligence indicators.")
    parser.add_argument("--json", dest="json_path", help="Write JSON report to this path.")
    parser.add_argument("--html", dest="html_path", help="Write standalone HTML report to this path.")
    parser.add_argument("--fail-on-malicious", action="store_true", help="Exit with code 2 if malicious email is found.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    intel = ThreatIntel.from_csv(args.intel)
    analyses = analyze_path(args.input, intel=intel)

    if args.json_path:
        write_json_report(analyses, args.json_path)
    if args.html_path:
        write_html_report(analyses, args.html_path)

    _print_summary(analyses, Path(args.input))

    if args.fail_on_malicious and any(item.verdict == "malicious" for item in analyses):
        return 2
    return 0


def _print_summary(analyses, input_path: Path) -> None:
    print(f"Analyzed: {input_path}")
    print(f"Emails: {len(analyses)}")
    for item in sorted(analyses, key=lambda analysis: -analysis.risk_score):
        print(f"[{item.verdict.upper():12}] {item.risk_score:3d} - {item.subject}")
