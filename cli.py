"""Command-line interface for VulnCheck."""

import argparse
from pathlib import Path
import sys

from demo_target import start_demo_server
from scanner.engine import run_scan
from scanner.report import save_reports
from web_ui import launch_web_ui


REPORTS_DIR = Path(__file__).resolve().parent / "reports"


def print_report(report) -> None:
    """Print a clear, beginner-friendly terminal summary of scan results."""
    print("=" * 68)
    print(f"VulnCheck Report: {report.normalized_url}")
    print(f"Resolved IP     : {report.ip_address or 'N/A'}")
    print(f"Scanned At      : {report.scanned_at} ({report.duration_seconds}s)")
    if report.error:
        print(f"ERROR           : {report.error}")
        print("=" * 68)
        return

    counts = report.severity_counts()
    print(f"Security Score  : {report.score}/100 (Grade {report.grade})")
    print(
        f"Findings        : High={counts['High']} | Medium={counts['Medium']} "
        f"| Low={counts['Low']} | Info={counts['Info']}"
    )
    print("=" * 68)

    for idx, f in enumerate(report.findings, start=1):
        print(f"\n[{idx}] [{f.severity.upper()}] {f.title} ({f.category})")
        print(f"    Found : {f.description}")
        print(f"    Impact: {f.why_it_matters}")
        print(f"    Fix   : {f.remediation}")
        if f.evidence:
            print(f"    Proof : {f.evidence}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="VulnCheck — Beginner-friendly Web & Network Vulnerability Scanner"
    )
    parser.add_argument("target", nargs="?", help="Target URL or hostname (e.g. https://example.com)")
    parser.add_argument("--demo", action="store_true", help="Start a safe local vulnerable target and scan it")
    parser.add_argument("--web", action="store_true", help="Launch the local Web UI dashboard")
    parser.add_argument("--port", type=int, default=8088, help="Web UI port (default: 8088)")
    parser.add_argument("--no-browser", action="store_true", help="With --web, do not auto-open browser")
    args = parser.parse_args()

    if args.web:
        launch_web_ui(port=args.port, open_browser=not args.no_browser)
        return 0

    demo_srv = None
    target = args.target
    if args.demo:
        demo_srv = start_demo_server(port=8001)
        target = "http://127.0.0.1:8001"
        print("Started safe local demo target at http://127.0.0.1:8001")

    if not target:
        parser.print_help()
        print("\nExamples:")
        print("  python cli.py --demo")
        print("  python cli.py --web")
        print("  python cli.py https://example.com")
        return 1

    print("\n[!] Ethical Notice: Only scan targets you own or have permission to test.\n")
    try:
        report = run_scan(target)
    except ValueError as err:
        print(f"Input error: {err}", file=sys.stderr)
        return 2
    finally:
        if demo_srv is not None:
            demo_srv.shutdown()
            demo_srv.server_close()

    print_report(report)
    if not report.error:
        html_path, json_path = save_reports(report, REPORTS_DIR)
        print(f"\nSaved HTML report: {html_path}")
        print(f"Saved JSON report: {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
