"""Main scan orchestrator: normalizes targets, runs all checks, and computes security score."""

import datetime
import socket
import time
from typing import List, Tuple
from urllib.parse import urlparse

from .files_check import check_exposed_files
from .headers_check import check_security_headers
from .models import SEVERITY_ORDER, SEVERITY_PENALTY, Finding, ScanReport
from .port_check import check_open_ports
from .ssl_check import check_ssl_certificate


def normalize_target(raw_target: str) -> Tuple[str, str, int, str]:
    """Parse user input into (normalized_url, hostname, port, scheme)."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target URL or hostname cannot be empty.")

    if "://" not in cleaned:
        # Default local addresses to HTTP and public domains to HTTPS.
        lower = cleaned.lower()
        if lower.startswith(("localhost", "127.0.0.1", "0.0.0.0")):
            cleaned = f"http://{cleaned}"
        else:
            cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid target '{raw_target}'. Example: https://example.com or http://127.0.0.1:8001")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    normalized_url = f"{parsed.scheme}://{parsed.netloc}"
    return normalized_url, parsed.hostname, port, parsed.scheme


def calculate_score_and_grade(findings: List[Finding]) -> Tuple[int, str]:
    """Compute a 0-100 security score and letter grade from findings."""
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def run_scan(raw_target: str) -> ScanReport:
    """Run all vulnerability checks against the target and return a ScanReport."""
    start_time = time.perf_counter()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    normalized_url, hostname, port, scheme = normalize_target(raw_target)

    try:
        ip_address = socket.gethostbyname(hostname)
    except socket.gaierror as exc:
        elapsed = round(time.perf_counter() - start_time, 2)
        return ScanReport(
            target=raw_target,
            normalized_url=normalized_url,
            hostname=hostname,
            port=port,
            ip_address=None,
            scanned_at=timestamp,
            duration_seconds=elapsed,
            score=0,
            grade="F",
            findings=[],
            checks_summary={},
            error=f"Could not resolve hostname '{hostname}': {exc}",
        )

    all_findings: List[Finding] = []
    checks_summary = {}

    # 1. HTTP Security Headers & Cookies
    hdr_findings, hdr_summary = check_security_headers(normalized_url)
    all_findings.extend(hdr_findings)
    checks_summary["headers"] = hdr_summary

    # Use final redirected URL for exposed file checks when reachable.
    effective_url = hdr_summary.get("final_url") or normalized_url

    # 2. SSL/TLS Certificate & Protocol
    ssl_port = port if scheme == "https" else 443
    ssl_findings, ssl_summary = check_ssl_certificate(hostname, port=ssl_port)
    all_findings.extend(ssl_findings)
    checks_summary["ssl"] = ssl_summary

    # 3. Common Open Ports
    port_findings, port_summary = check_open_ports(ip_address, extra_ports=[port])
    all_findings.extend(port_findings)
    checks_summary["ports"] = port_summary

    # 4. Exposed Sensitive Files
    if hdr_summary.get("reachable"):
        file_findings, file_summary = check_exposed_files(effective_url)
        all_findings.extend(file_findings)
        checks_summary["files"] = file_summary
    else:
        checks_summary["files"] = {"paths_checked": 0, "exposed_paths": [], "skipped": True}

    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    score, grade = calculate_score_and_grade(all_findings)
    elapsed = round(time.perf_counter() - start_time, 2)

    return ScanReport(
        target=raw_target,
        normalized_url=normalized_url,
        hostname=hostname,
        port=port,
        ip_address=ip_address,
        scanned_at=timestamp,
        duration_seconds=elapsed,
        score=score,
        grade=grade,
        findings=all_findings,
        checks_summary=checks_summary,
    )
