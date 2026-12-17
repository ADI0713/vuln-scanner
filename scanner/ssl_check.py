"""SSL/TLS certificate and protocol version checks."""

import datetime
import socket
import ssl
from typing import List, Tuple

from .models import Finding


WEAK_TLS_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def _format_subject(cert: dict) -> str:
    """Extract Common Name (CN) from a certificate subject tuple."""
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return "Unknown"


def check_ssl_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> Tuple[List[Finding], dict]:
    """Connect over TLS to inspect certificate trust, expiration, and protocol version."""
    findings: List[Finding] = []
    summary = {"tls_supported": False, "protocol": None, "days_remaining": None, "common_name": None}

    verified = True
    verify_error = None
    cert = {}
    protocol = None

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
    except ssl.SSLCertVerificationError as err:
        verified = False
        verify_error = str(err)
        # Retry without verification purely to inspect metadata for the report.
        unverified_ctx = ssl.create_default_context()
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    protocol = ssock.version()
                    cert = ssock.getpeercert() or {}
        except Exception:
            pass
    except Exception as exc:
        findings.append(
            Finding(
                category="SSL/TLS",
                title="HTTPS / TLS Not Available on Port 443",
                severity="Info",
                description=f"Could not establish a TLS handshake with {hostname}:{port} ({exc}).",
                why_it_matters="Without TLS, visitors cannot connect securely over HTTPS.",
                remediation="Enable HTTPS on port 443 with a valid certificate (e.g., Let's Encrypt).",
                evidence=str(exc),
            )
        )
        return findings, summary

    summary["tls_supported"] = True
    summary["protocol"] = protocol

    if not verified:
        findings.append(
            Finding(
                category="SSL/TLS",
                title="Invalid or Untrusted SSL/TLS Certificate",
                severity="High",
                description=f"Certificate verification failed for {hostname}: {verify_error}",
                why_it_matters="Browsers show security warnings and attackers can perform Man-in-the-Middle attacks.",
                remediation="Use a valid certificate issued by a trusted Certificate Authority matching the domain name.",
                evidence=verify_error or "Verification failed",
            )
        )

    if protocol in WEAK_TLS_PROTOCOLS:
        findings.append(
            Finding(
                category="SSL/TLS",
                title=f"Outdated TLS Protocol ({protocol})",
                severity="High",
                description=f"Server negotiated {protocol}, which has known cryptographic weaknesses.",
                why_it_matters="Legacy SSL/TLS versions are vulnerable to downgrade and decryption attacks.",
                remediation="Disable TLS 1.0/1.1 and configure the server to support TLS 1.2 and TLS 1.3 only.",
                evidence=f"Negotiated protocol: {protocol}",
            )
        )
    elif protocol:
        findings.append(
            Finding(
                category="SSL/TLS",
                title=f"Modern TLS Protocol Supported ({protocol})",
                severity="Info",
                description=f"Server negotiated {protocol} during the TLS handshake.",
                why_it_matters="TLS 1.2 and 1.3 provide strong encryption for data in transit.",
                remediation="Keep TLS 1.2/1.3 enabled and legacy versions disabled.",
                evidence=f"Protocol: {protocol}",
            )
        )

    not_after_raw = cert.get("notAfter")
    if not_after_raw:
        common_name = _format_subject(cert)
        summary["common_name"] = common_name
        expires_at = datetime.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        days_left = (expires_at - now).days
        summary["days_remaining"] = days_left

        if days_left < 0:
            findings.append(
                Finding(
                    category="SSL/TLS",
                    title="SSL/TLS Certificate Expired",
                    severity="High",
                    description=f"Certificate for '{common_name}' expired {-days_left} day(s) ago.",
                    why_it_matters="Expired certificates cause browsers to block users from visiting your site.",
                    remediation="Renew and install a fresh TLS certificate immediately.",
                    evidence=f"notAfter: {not_after_raw}",
                )
            )
        elif days_left <= 30:
            findings.append(
                Finding(
                    category="SSL/TLS",
                    title="SSL/TLS Certificate Expiring Soon",
                    severity="Medium",
                    description=f"Certificate for '{common_name}' expires in {days_left} day(s).",
                    why_it_matters="If not renewed in time, visitors will see security errors and outages.",
                    remediation="Renew the certificate or set up automatic renewal (e.g., Certbot).",
                    evidence=f"notAfter: {not_after_raw} ({days_left} days left)",
                )
            )
        else:
            findings.append(
                Finding(
                    category="SSL/TLS",
                    title="Valid SSL/TLS Certificate",
                    severity="Info",
                    description=f"Certificate for '{common_name}' is valid for {days_left} more day(s).",
                    why_it_matters="Valid certificates prove server identity and enable trusted encryption.",
                    remediation="Continue monitoring expiration dates.",
                    evidence=f"CN={common_name}, expires {not_after_raw}",
                )
            )

    return findings, summary
