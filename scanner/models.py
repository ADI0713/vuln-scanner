"""Data models shared across all vulnerability check modules."""

from dataclasses import dataclass, field, asdict
from typing import List, Optional


SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
SEVERITY_PENALTY = {"High": 20, "Medium": 10, "Low": 5, "Info": 0}


@dataclass
class Finding:
    """Represents one security check result or detected vulnerability."""

    category: str          # e.g., "Security Headers", "SSL/TLS", "Open Ports", "Exposed Files"
    title: str             # Short readable title
    severity: str          # "High", "Medium", "Low", or "Info"
    description: str       # What was found
    why_it_matters: str    # Beginner-friendly security impact explanation
    remediation: str       # Concrete step to fix it
    evidence: str = ""     # Observed header, port, path, or certificate detail

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanReport:
    """Complete result of scanning a single target URL or host."""

    target: str
    normalized_url: str
    hostname: str
    port: int
    ip_address: Optional[str]
    scanned_at: str
    duration_seconds: float
    score: int
    grade: str
    findings: List[Finding] = field(default_factory=list)
    checks_summary: dict = field(default_factory=dict)
    error: Optional[str] = None

    def severity_counts(self) -> dict:
        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for item in self.findings:
            if item.severity in counts:
                counts[item.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "normalized_url": self.normalized_url,
            "hostname": self.hostname,
            "port": self.port,
            "ip_address": self.ip_address,
            "scanned_at": self.scanned_at,
            "duration_seconds": self.duration_seconds,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts(),
            "checks_summary": self.checks_summary,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }
