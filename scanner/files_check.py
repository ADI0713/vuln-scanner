"""Non-intrusive check for commonly exposed sensitive files and paths."""

import ssl
import urllib.error
import urllib.request
from typing import List, Tuple

from .models import Finding


# Curated list of paths: (path, severity, description, why, remediation, signature_hint)
SENSITIVE_PATHS = [
    (
        "/.env",
        "High",
        "Environment configuration file (.env) appears publicly accessible.",
        "'.env' files often contain database passwords, API keys, and secret tokens.",
        "Block access to dotfiles (.*) in web server rules and move '.env' outside the web root.",
        "=",
    ),
    (
        "/.git/HEAD",
        "High",
        "Exposed Git repository metadata (/.git/HEAD) was found.",
        "Attackers can reconstruct your entire application source code and commit history.",
        "Deny public access to '/.git' in web server configuration and never deploy '.git' to web roots.",
        "ref:",
    ),
    (
        "/config.json",
        "High",
        "Configuration file (/config.json) is publicly readable.",
        "Config files frequently expose internal endpoints, credentials, or feature flags.",
        "Store configuration outside the public static directory or enforce authentication.",
        "{",
    ),
    (
        "/backup.zip",
        "High",
        "Backup archive (/backup.zip) appears publicly downloadable.",
        "Leftover backups often contain full site code and database dumps.",
        "Remove backup archives from web-accessible folders and store them securely offline or in private storage.",
        None,
    ),
    (
        "/phpinfo.php",
        "Medium",
        "Diagnostic page (/phpinfo.php) is publicly accessible.",
        "phpinfo() discloses server paths, installed modules, and environment variables.",
        "Delete diagnostic scripts like phpinfo.php from production servers.",
        "php",
    ),
    (
        "/.htaccess",
        "Medium",
        "Web server rules file (/.htaccess) is publicly readable.",
        "Exposes rewrite rules, protected paths, and server configuration details.",
        "Configure Apache to deny HTTP access to '.ht*' files.",
        None,
    ),
    (
        "/admin",
        "Low",
        "Admin endpoint (/admin) returned HTTP 200 OK.",
        "Discoverable admin panels can be targeted by credential stuffing or brute-force attacks.",
        "Restrict admin panels by IP/VPN, enforce MFA, and use rate limiting.",
        None,
    ),
    (
        "/robots.txt",
        "Info",
        "robots.txt file is present.",
        "While normal for SEO, robots.txt sometimes hints at hidden admin or private paths.",
        "Do not rely on robots.txt for security; protect private routes with authentication.",
        None,
    ),
]


def _fetch_path(base_url: str, path: str, timeout: float = 4.0) -> Tuple[int, str]:
    """Fetch a path and return (status_code, body_snippet_lowercase)."""
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "VulnCheck-StudentScanner/1.0"},
        method="GET",
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(2048).decode("utf-8", errors="ignore")
            return resp.status, body
    except urllib.error.HTTPError as err:
        code = err.code
        err.close()
        return code, ""
    except Exception:
        return 0, ""


def check_exposed_files(base_url: str, timeout: float = 4.0) -> Tuple[List[Finding], dict]:
    """Probe a small set of sensitive paths while filtering out Soft-404 responses."""
    findings: List[Finding] = []
    exposed: List[str] = []

    # Soft-404 baseline check: request a guaranteed-nonexistent random path.
    baseline_status, baseline_body = _fetch_path(base_url, "/_vulncheck_nonexistent_probe_99182", timeout=timeout)
    soft_404_active = baseline_status == 200
    baseline_snippet = baseline_body[:300].strip()

    for path, severity, desc, why, fix, signature in SENSITIVE_PATHS:
        status, body = _fetch_path(base_url, path, timeout=timeout)
        if status != 200:
            continue

        # Avoid false positives when a site returns 200 + the same HTML page for every URL.
        if soft_404_active and body[:300].strip() == baseline_snippet:
            continue
        if signature and signature not in body.lower():
            continue

        exposed.append(path)
        findings.append(
            Finding(
                category="Exposed Files",
                title=f"Exposed Path: {path}",
                severity=severity,
                description=desc,
                why_it_matters=why,
                remediation=fix,
                evidence=f"GET {base_url.rstrip('/')}{path} -> HTTP {status}",
            )
        )

    if not exposed:
        findings.append(
            Finding(
                category="Exposed Files",
                title="No Common Sensitive Files Exposed",
                severity="Info",
                description=f"Checked {len(SENSITIVE_PATHS)} common sensitive paths and none were publicly exposed.",
                why_it_matters="Keeping sensitive files and admin routes hidden reduces accidental data leaks.",
                remediation="Continue blocking dotfiles and internal config paths in production.",
                evidence=f"Checked {len(SENSITIVE_PATHS)} paths",
            )
        )

    summary = {"paths_checked": len(SENSITIVE_PATHS), "exposed_paths": exposed, "soft_404_detected": soft_404_active}
    return findings, summary
