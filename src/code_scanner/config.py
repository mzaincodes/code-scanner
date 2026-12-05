"""Settings, read from <project>/.codescan/config.yml (all optional)."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import SEVERITIES

log = logging.getLogger(__name__)

CODESCAN_DIR = ".codescan"
SEMGREP_PROFILES = ("fast", "standard", "deep")

EXAMPLE_CONFIG = """\
# Code Scanner settings. Everything here is optional.

# Extra folders / files to skip (same style as .gitignore)
skip: []
#  - legacy/
#  - "**/*.generated.ts"

# Lowest severity shown in summaries: critical | high | medium | low
min_severity: high

# Turn engines on/off (all available engines run by default)
engines: {}
#  trufflehog: false
#  checkov: true

# Semgrep rule set: fast | standard | deep
semgrep_profile: standard

# Extra Semgrep rules: local .yml files or registry packs like p/django
semgrep_rules: []

# Max size of a reply to the AI, in tokens
budget_tokens: 2000
"""


@dataclass
class Config:
    skip: list[str] = field(default_factory=list)
    min_severity: str = "high"
    max_file_kb: int = 1024
    engines: dict[str, bool] = field(default_factory=dict)
    semgrep_profile: str = "standard"
    semgrep_rules: list[str] = field(default_factory=list)
    budget_tokens: int = 2000
    wait_seconds: int = 55  # how long one MCP `scan` call waits before replying "still running" (stays under client timeouts)
    engine_timeout: int = 1800  # seconds per engine

    @classmethod
    def load(cls, root: Path) -> "Config":
        cfg = cls()
        path = root / CODESCAN_DIR / "config.yml"
        if path.is_file():
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except Exception as e:  # a broken config must never stop a scan
                log.warning("Ignoring %s: %s", path, e)
                data = {}
            if isinstance(data, dict):
                cfg._apply(data)
        if os.environ.get("CODESCAN_WAIT_SECONDS", "").isdigit():
            cfg.wait_seconds = int(os.environ["CODESCAN_WAIT_SECONDS"])
        return cfg

    def _apply(self, data: dict) -> None:
        if isinstance(data.get("skip"), list):
            self.skip = [str(s) for s in data["skip"]]
        if str(data.get("min_severity", "")).lower() in SEVERITIES:
            self.min_severity = str(data["min_severity"]).lower()
        if isinstance(data.get("engines"), dict):
            self.engines = {str(k): bool(v) for k, v in data["engines"].items()}
        if str(data.get("semgrep_profile", "")).lower() in SEMGREP_PROFILES:
            self.semgrep_profile = str(data["semgrep_profile"]).lower()
        if isinstance(data.get("semgrep_rules"), list):
            self.semgrep_rules = [str(s) for s in data["semgrep_rules"]]
        for key in ("max_file_kb", "budget_tokens", "wait_seconds", "engine_timeout"):
            if isinstance(data.get(key), int) and data[key] > 0:
                setattr(self, key, data[key])

    def engine_enabled(self, name: str, default: bool = True) -> bool:
        return self.engines.get(name, default)
