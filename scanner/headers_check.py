"""HTTP security headers, transport scheme, server banner, and cookie checks."""

import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Tuple

from .models import Finding


# Table-driven definitions for recommended HTTP security headers.
SECURITY_HEADERS = [
    {
        "name": "Content-Security-Policy",
        "severity": "Medium",
        "why": "Without CSP, attackers who inject JavaScript (XSS) can run arbitrary scripts in a user's browser.",
        "fix": "Add a Content-Security-Policy header restricting scripts and resources to trusted origins.",
    },
    {
        "name": "Strict-Transport-Security",
        "severity": "Medium",
        "why": "Without HSTS, users could be downgraded from HTTPS to insecure HTTP on first visit.",
        "fix": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
        "https_only": True,
    },
    {
        "name": "X-Frame-Options",
        "severity": "Medium",
        "why": "Missing clickjacking protection allows attackers to embed your page inside a hidden iframe.",
        "fix": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or CSP frame-ancestors).",
    },
    {
        "name": "X-Content-Type-Options",
        "severity": "Low",
        "why": "Browsers may MIME-sniff responses and execute uploaded text/images as scripts.",
        "fix": "Set 'X-Content-Type-Options: nosniff'.",
        "expected": "nosniff",
    },
    {
        "name": "Referrer-Policy",
        "severity": "Low",
        "why": "Full URLs (possibly containing tokens or query IDs) may leak in the Referer header to external sites.",
        "fix": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
    },
    {
        "name": "Permissions-Policy",
        "severity": "Low",
        "why": "Browser APIs like camera, microphone, and geolocation are not explicitly restricted.",
        "fix": "Add a Permissions-Policy header disabling unused browser features (e.g., camera=(), microphone=()).",
    },
]

LEAKY_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version")


def fetch_http_response(url: str, timeout: float = 6.0) -> Tuple[int, Dict[str, str], List[str], str]:
    """Fetch URL headers safely, returning (status, headers_lower_map, set_cookies, final_url)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "VulnCheck-StudentScanner/1.0"},
        method="GET",
    )
    # Allow inspecting headers even if the certificate has issues (SSL check reports cert problems separately).
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.status, headers, cookies, resp.geturl()
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        cookies = err.headers.get_all("Set-Cookie") if err.headers else []
        err.close()
        return err.code, headers, cookies or [], url


def check_security_headers(url: str, timeout: float = 6.0) -> Tuple[List[Finding], dict]:
    """Analyze HTTP response headers, transport encryption, server banners, and cookies."""
    findings: List[Finding] = []
    summary = {"reachable": False, "status_code": None, "final_url": url, "headers_checked": len(SECURITY_HEADERS)}

    try:
        status, headers, cookies, final_url = fetch_http_response(url, timeout=timeout)
    except Exception as exc:
        findings.append(
            Finding(
                category="Security Headers",
                title="HTTP/HTTPS Endpoint Unreachable",
                severity="Info",
                description=f"Could not fetch HTTP response from {url}: {exc}",
                why_it_matters="Header and web configuration checks require an active HTTP/HTTPS service.",
                remediation="Verify the target URL is running and reachable from your machine.",
                evidence=str(exc),
            )
        )
        return findings, summary

    summary["reachable"] = True
    summary["status_code"] = status
    summary["final_url"] = final_url

    is_https = final_url.lower().startswith("https://")
    if not is_https:
        findings.append(
            Finding(
                category="Security Headers",
                title="Site Served Over Unencrypted HTTP",
                severity="High",
                description=f"Target responded over plain HTTP ({final_url}) without redirecting to HTTPS.",
                why_it_matters="Passwords, cookies, and page data sent over HTTP can be read or modified on the network.",
                remediation="Install a TLS certificate and redirect all HTTP traffic to HTTPS.",
                evidence=f"Final URL: {final_url} (HTTP {status})",
            )
        )

    present_count = 0
    for spec in SECURITY_HEADERS:
        key = spec["name"].lower()
        value = headers.get(key)

        if spec.get("https_only") and not is_https and value is None:
            findings.append(
                Finding(
                    category="Security Headers",
                    title=f"Missing {spec['name']} (Requires HTTPS)",
                    severity="Low",
                    description=f"{spec['name']} is not set (and only takes effect over HTTPS).",
                    why_it_matters=spec["why"],
                    remediation=spec["fix"],
                    evidence="Header absent over HTTP",
                )
            )
            continue

        if not value:
            findings.append(
                Finding(
                    category="Security Headers",
                    title=f"Missing {spec['name']} Header",
                    severity=spec["severity"],
                    description=f"The {spec['name']} security header was not found in the HTTP response.",
                    why_it_matters=spec["why"],
                    remediation=spec["fix"],
                    evidence=f"HTTP {status} response lacked '{spec['name']}'",
                )
            )
        elif spec.get("expected") and spec["expected"] not in value.lower():
            findings.append(
                Finding(
                    category="Security Headers",
                    title=f"Weak {spec['name']} Header Value",
                    severity="Low",
                    description=f"{spec['name']} is '{value}', expected '{spec['expected']}'.",
                    why_it_matters=spec["why"],
                    remediation=spec["fix"],
                    evidence=f"{spec['name']}: {value}",
                )
            )
        else:
            present_count += 1

    # Check server banner / technology disclosure
    for header_name in LEAKY_HEADERS:
        val = headers.get(header_name.lower())
        if val:
            has_version = any(ch.isdigit() for ch in val)
            findings.append(
                Finding(
                    category="Security Headers",
                    title=f"Server Technology Disclosure ({header_name})",
                    severity="Low" if has_version else "Info",
                    description=f"The '{header_name}' header reveals '{val}'.",
                    why_it_matters="Exposing exact server software and version numbers helps attackers look up known exploits.",
                    remediation=f"Configure your web server or framework to omit or generalize the '{header_name}' header.",
                    evidence=f"{header_name}: {val}",
                )
            )

    # Check cookie security flags
    for raw_cookie in cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower_cookie = raw_cookie.lower()
        missing_flags = []
        if "httponly" not in lower_cookie:
            missing_flags.append("HttpOnly")
        if is_https and "secure" not in lower_cookie:
            missing_flags.append("Secure")
        if "samesite" not in lower_cookie:
            missing_flags.append("SameSite")

        if missing_flags:
            findings.append(
                Finding(
                    category="Security Headers",
                    title=f"Insecure Cookie Flags on '{cookie_name}'",
                    severity="Medium" if "HttpOnly" in missing_flags else "Low",
                    description=f"Cookie '{cookie_name}' is missing: {', '.join(missing_flags)}.",
                    why_it_matters="Cookies without HttpOnly can be stolen via XSS; missing Secure/SameSite risks interception or CSRF.",
                    remediation="Set 'HttpOnly; Secure; SameSite=Lax' (or Strict) on sensitive cookies.",
                    evidence=raw_cookie[:140],
                )
            )

    summary["headers_present"] = present_count
    return findings, summary
