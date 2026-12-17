"""Fast TCP port scanner for common services and exposed databases."""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple

from .models import Finding


# Curated list of common ports: port -> (service, severity_if_open, why_it_matters, remediation)
COMMON_PORTS: Dict[int, Tuple[str, str, str, str]] = {
    21: (
        "FTP",
        "High",
        "FTP sends usernames, passwords, and files in plaintext.",
        "Disable FTP and use SFTP (over SSH) or FTPS instead.",
    ),
    22: (
        "SSH",
        "Info",
        "SSH provides remote shell access; if exposed publicly, it attracts brute-force login attempts.",
        "Use SSH key authentication, disable root password login, and restrict access via firewall.",
    ),
    23: (
        "Telnet",
        "High",
        "Telnet transmits all commands and credentials unencrypted in plaintext.",
        "Disable Telnet immediately and replace it with SSH.",
    ),
    25: (
        "SMTP",
        "Info",
        "Open mail ports can be abused for spam relaying if misconfigured.",
        "Ensure authentication and relay restrictions are enabled if mail service is intentional.",
    ),
    53: (
        "DNS",
        "Info",
        "Open DNS resolvers can be abused in amplification DDoS attacks if misconfigured.",
        "Restrict recursive DNS queries to trusted internal networks.",
    ),
    80: (
        "HTTP",
        "Low",
        "Port 80 serves unencrypted web traffic unless it only redirects to HTTPS (443).",
        "Configure port 80 solely to redirect visitors to HTTPS on port 443.",
    ),
    443: (
        "HTTPS",
        "Info",
        "Standard encrypted web port.",
        "Ensure strong TLS 1.2/1.3 settings and a valid certificate.",
    ),
    3306: (
        "MySQL",
        "High",
        "Exposing a MySQL database directly to the network lets attackers attempt credential brute-forcing or exploit DB flaws.",
        "Bind MySQL to localhost (127.0.0.1) or block port 3306 with a firewall.",
    ),
    3389: (
        "RDP",
        "High",
        "Publicly exposed Windows Remote Desktop is a prime target for ransomware and brute-force attacks.",
        "Restrict RDP behind a VPN or firewall allowlist and enable Network Level Authentication.",
    ),
    5432: (
        "PostgreSQL",
        "High",
        "Exposing PostgreSQL publicly increases the risk of unauthorized database access.",
        "Bind PostgreSQL to localhost or private VPC networks only.",
    ),
    6379: (
        "Redis",
        "High",
        "Redis often runs without authentication by default and can lead to full data theft or remote code execution.",
        "Bind Redis to 127.0.0.1, set a strong password, and block port 6379 externally.",
    ),
    8000: (
        "HTTP-Dev",
        "Low",
        "Port 8000 is commonly used by development servers that may have debug mode enabled.",
        "Do not expose development servers to untrusted networks; disable debug mode in production.",
    ),
    8080: (
        "HTTP-Alt",
        "Low",
        "Alternate HTTP port often used for admin panels, proxies, or test apps.",
        "Verify whether this service is intentionally exposed and protected with HTTPS/auth.",
    ),
    27017: (
        "MongoDB",
        "High",
        "Exposed MongoDB instances have historically led to widespread database leaks and ransom attacks.",
        "Require authentication and block port 27017 from public access.",
    ),
}


def _probe_port(ip_address: str, port: int, timeout: float) -> bool:
    """Return True if a TCP connection succeeds on (ip_address, port)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip_address, port)) == 0
    except OSError:
        return False


def check_open_ports(
    ip_address: str, extra_ports: List[int] = None, timeout: float = 0.8
) -> Tuple[List[Finding], dict]:
    """Scan common ports concurrently and report open services with risk context."""
    ports_to_scan = dict(COMMON_PORTS)
    if extra_ports:
        for p in extra_ports:
            if p not in ports_to_scan:
                ports_to_scan[p] = (
                    "Custom-Target-Port",
                    "Info",
                    "This is the specific port specified in the target URL.",
                    "Confirm this service is intentionally exposed and properly secured.",
                )

    open_ports: List[int] = []
    with ThreadPoolExecutor(max_workers=min(16, len(ports_to_scan))) as pool:
        futures = {pool.submit(_probe_port, ip_address, port, timeout): port for port in ports_to_scan}
        for future in as_completed(futures):
            port = futures[future]
            if future.result():
                open_ports.append(port)

    open_ports.sort()
    findings: List[Finding] = []
    for port in open_ports:
        service, severity, why, fix = ports_to_scan[port]
        findings.append(
            Finding(
                category="Open Ports",
                title=f"Open Port {port} ({service})",
                severity=severity,
                description=f"TCP port {port} ({service}) is accepting connections on {ip_address}.",
                why_it_matters=why,
                remediation=fix,
                evidence=f"{ip_address}:{port} (OPEN)",
            )
        )

    if not open_ports:
        findings.append(
            Finding(
                category="Open Ports",
                title="No Common Risky Ports Open",
                severity="Info",
                description=f"None of the {len(ports_to_scan)} scanned common ports responded as open.",
                why_it_matters="Minimizing open ports reduces the attack surface available to scanners.",
                remediation="Keep unused ports closed with a firewall.",
                evidence=f"Scanned {len(ports_to_scan)} ports",
            )
        )

    summary = {
        "ports_scanned": len(ports_to_scan),
        "open_ports": [{"port": p, "service": ports_to_scan[p][0]} for p in open_ports],
    }
    return findings, summary
