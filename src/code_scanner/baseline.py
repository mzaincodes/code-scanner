"""False alarms the user dismissed, stored in <project>/.codescan/baseline.yml (meant to be committed)."""

from __future__ import annotations

import datetime as _dt
from pathlib import Path

import yaml

from .config import CODESCAN_DIR

_HEADER = (
    "# Findings dismissed as false alarms or accepted risks. Commit this file so your team shares it.\n"
    "# Remove an entry to bring the finding back.\n"
)


class Baseline:
    def __init__(self, root: Path):
        self.path = root / CODESCAN_DIR / "baseline.yml"
        self.findings: dict[str, dict] = {}
        self.rules: list[dict] = []
        if self.path.is_file():
            try:
                data = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
            except Exception:
                data = {}
            for e in data.get("dismissed") or []:
                if isinstance(e, dict) and e.get("fingerprint"):
                    self.findings[str(e["fingerprint"])] = e
            self.rules = [r for r in data.get("dismissed_rules") or [] if isinstance(r, dict) and r.get("rule")]

    def check(self, fingerprint: str, rule_ids: list[str], path: str) -> str | None:
        """Return the reason if dismissed, else None."""
        e = self.findings.get(fingerprint)
        if e:
            return str(e.get("reason") or "dismissed")
        for r in self.rules:
            if r["rule"] in rule_ids and (not r.get("path") or path.startswith(str(r["path"]))):
                return str(r.get("reason") or "rule dismissed")
        return None

    def add_finding(self, fingerprint: str, issue_id: str, rule: str, path: str, reason: str) -> None:
        self.findings[fingerprint] = {
            "fingerprint": fingerprint, "id": issue_id, "rule": rule, "path": path,
            "reason": reason, "date": _dt.date.today().isoformat(),
        }

    def add_rule(self, rule: str, path_prefix: str, reason: str) -> None:
        self.rules = [r for r in self.rules if not (r["rule"] == rule and r.get("path", "") == path_prefix)]
        entry = {"rule": rule, "reason": reason, "date": _dt.date.today().isoformat()}
        if path_prefix:
            entry["path"] = path_prefix
        self.rules.append(entry)

    def save(self) -> None:
        self.path.parent.mkdir(exist_ok=True)
        data = {"dismissed": list(self.findings.values()), "dismissed_rules": self.rules}
        self.path.write_text(_HEADER + yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
