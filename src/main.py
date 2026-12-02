#!/usr/bin/env python3
"""CLI entrypoint for automated Linux SSH/auth log triage reporting."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

# Support both `python src/main.py` and `python -m src.main`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.parse_logs import parse_log_file
from src.triage_summary import build_triage_report, generate_ai_briefing


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Parse Linux SSH/auth logs, run deterministic anomaly detections, "
            "and export a structured JSON incident triage report."
        )
    )
    parser.add_argument(
        "--log-file",
        default="sample_data/synthetic_auth_ssh.log",
        help="Path to the input Linux sshd/auth log file (default: sample_data/synthetic_auth_ssh.log)",
    )
    parser.add_argument(
        "--output",
        default="outputs/example_triage_report.json",
        help="Path to write the structured JSON triage report (default: outputs/example_triage_report.json)",
    )
    parser.add_argument(
        "--brute-force-threshold",
        type=int,
        default=5,
        help="Minimum failed attempts from one IP to flag as a brute-force candidate (default: 5)",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Override assumed year for classic syslog timestamps (default: current UTC year)",
    )
    return parser.parse_args()


def _print_cli_report(report: dict[str, object], output_path: Path) -> None:
    meta = report["metadata"]
    counts = report["summary_counts"]
    findings = report["findings"]
    targeted = report["targeted_usernames"]
    actions = report["recommended_actions"]
    briefing = report["briefing"]

    banner = "=" * 78
    print(banner)
    print("  LOG TRIAGE SECURITY AI - DETERMINISTIC SSH AUTH TRIAGE REPORT")
    print(banner)
    print(f"Source Log       : {meta['source_file']}")
    print(
        f"Lines Processed  : {meta['line_stats']['total_lines']} total "
        f"({meta['line_stats']['parsed_events']} auth events, {meta['line_stats']['skipped_lines']} skipped)"
    )
    print(
        f"Event Summary    : {counts['accepted_logins']} accepted | "
        f"{counts['failed_attempts']} failed | {counts['unique_source_ips']} unique IPs"
    )
    print(f"Overall Severity : {report['overall_severity']}")
    print(f"Briefing Mode    : {briefing['mode']}")

    print("\n--- DETECTED ANOMALIES ---")
    if not findings:
        print("  No security anomalies detected above configured thresholds.")
    else:
        print(f"  {'SEV':<8} {'CATEGORY':<33} {'SOURCE IP':<16} SUMMARY")
        print(f"  {'-' * 8} {'-' * 33} {'-' * 16} {'-' * 40}")
        for f in findings:
            print(f"  {f['severity']:<8} {f['category']:<33} {f['source_ip']:<16} {f['summary']}")

    print("\n--- TOP TARGETED USERNAMES (FAILED ATTEMPTS) ---")
    if not targeted:
        print("  No failed login usernames recorded.")
    else:
        print(f"  {'USERNAME':<16} {'FAILURES':<10} {'INVALID_USER':<14} {'HIGH_VALUE'}")
        print(f"  {'-' * 16} {'-' * 10} {'-' * 14} {'-' * 10}")
        for entry in targeted[:6]:
            hv_flag = "YES" if entry["high_value_account"] else "no"
            print(
                f"  {entry['username']:<16} {entry['failed_attempts']:<10} "
                f"{entry['invalid_user_flags']:<14} {hv_flag}"
            )

    print("\n--- RECOMMENDED SOC / INFRASTRUCTURE ACTIONS ---")
    for item in actions:
        print(f"  [{item['priority']}] {item['action']}")

    print("\n" + banner)
    print(f"JSON triage report saved to: {output_path}")
    print(banner)


def main() -> int:
    args = _parse_args()
    log_path = Path(args.log_file)
    output_path = Path(args.output)

    if not log_path.is_file():
        print(f"Error: Log file not found: {log_path}", file=sys.stderr)
        return 1

    events, line_stats = parse_log_file(log_path, default_year=args.year)
    report = build_triage_report(
        events,
        source_file=str(log_path).replace("\\", "/"),
        line_stats=line_stats,
        brute_force_threshold=args.brute_force_threshold,
    )
    report["briefing"] = generate_ai_briefing(report)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")

    _print_cli_report(report, output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
