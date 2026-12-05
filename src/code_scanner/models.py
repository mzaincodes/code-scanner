"""The common finding format every engine converts its results into."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field, fields

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCES = ("high", "medium", "low")

# What a finding is about. Used for grouping, merging and display.
KIND_CODE = "code"  # a dangerous code pattern
KIND_SECRET = "secret"  # a password / key / token in the code
KIND_DEPENDENCY = "dependency"  # a library with a known vulnerability
KIND_IAC = "iac"  # a risky setting in Docker / Terraform / Kubernetes files
KIND_FILE = "file"  # a sensitive file that should not be in the project


def sev_rank(severity: str) -> int:
    return _SEV_RANK.get(severity, 0)


def sev_at_least(severity: str, minimum: str) -> bool:
    return sev_rank(severity) >= sev_rank(minimum)


def max_severity(a: str, b: str) -> str:
    return a if sev_rank(a) >= sev_rank(b) else b


def normalize_severity(value: str | None, default: str = "medium") -> str:
    v = (value or "").strip().lower()
    aliases = {
        "critical": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "moderate": "medium",
        "medium": "medium",
        "low": "low",
        "note": "low",
        "info": "info",
        "informational": "info",
        "negligible": "info",
        "unknown": default,
        "": default,
    }
    return aliases.get(v, default)


def normalize_confidence(value: str | None, default: str = "medium") -> str:
    v = (value or "").strip().lower()
    return v if v in CONFIDENCES else default


def line_hash(text: str) -> str:
    """Hash of a code line with all whitespace removed, so findings survive re-indentation."""
    norm = "".join(text.split())
    return hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass
class Finding:
    """One raw result from one engine."""

    engine: str
    rule_id: str
    kind: str
    category: str
    severity: str
    confidence: str
    path: str  # project-relative, forward slashes
    line: int = 0
    end_line: int = 0
    title: str = ""  # one short line
    message: str = ""  # longer explanation
    fix: str = ""  # how to fix
    cwe: list[str] = field(default_factory=list)  # e.g. ["CWE-89"]
    refs: list[str] = field(default_factory=list)
    package: str = ""  # dependency findings
    version: str = ""
    fixed_version: str = ""
    ecosystem: str = ""
    vuln_ids: list[str] = field(default_factory=list)
    secret_preview: str = ""  # always masked, e.g. AKIA****WXYZ
    line_hash: str = ""  # hash of the flagged line (never the raw line: it may hold a secret)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})
