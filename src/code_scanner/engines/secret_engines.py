"""Secret scanners: Gitleaks and TruffleHog. Raw secrets are masked immediately and never stored."""

from __future__ import annotations

import json

from ..categories import advice_for
from ..files import FileInfo
from ..models import KIND_SECRET, Finding
from ..redact import mask
from .base import Engine, EngineError, RunContext, rel_from, run_cmd

# Keys that give direct access to money, cloud accounts or source code.
_CRITICAL_RULES = {
    "aws-access-token", "private-key", "gcp-service-account", "gcp-api-key", "github-pat",
    "github-fine-grained-pat", "github-oauth", "github-app-token", "gitlab-pat", "stripe-access-token",
    "anthropic-api-key", "anthropic-admin-api-key", "openai-api-key", "azure-ad-client-secret",
    "slack-bot-token", "slack-user-token", "heroku-api-key", "digitalocean-pat", "shopify-access-token",
    "twilio-api-key", "sendgrid-api-token", "npm-access-token", "pypi-upload-token", "hashicorp-tf-api-token",
}
_CRITICAL_DETECTORS = {
    "aws", "privatekey", "github", "gitlab", "stripe", "anthropic", "openai", "gcp", "azure", "slack",
    "sendgrid", "twilio", "npmtoken", "pypi", "digitaloceantoken", "heroku", "shopify",
}
_FIX = advice_for("hardcoded-secret")


class GitleaksEngine(Engine):
    name = "gitleaks"
    kind = "secrets"
    exe = "gitleaks"
    description = "passwords, API keys and tokens in files"
    install_hint = "brew install gitleaks   (or download from github.com/gitleaks/gitleaks/releases)"

    def version_args(self) -> list[str]:
        return ["version"]

    def relevant(self, path: str, info: FileInfo) -> bool:
        return not info.binary

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        with ctx.stage(files, "gitleaks") as stage:
            out_file = stage.parent / (stage.name + "-out.json")
            try:
                run_cmd(
                    [
                        self.executable() or "gitleaks", "dir", str(stage),
                        "--report-format", "json", "--report-path", str(out_file),
                        "--no-banner", "--no-color", "--exit-code", "0", "--log-level", "error",
                        "--max-target-megabytes", "10",
                    ],
                    timeout=ctx.timeout,
                )
                data = json.loads(out_file.read_text(encoding="utf-8") or "[]") if out_file.exists() else []
            except ValueError as e:
                raise EngineError(f"could not read results: {e}")
            finally:
                out_file.unlink(missing_ok=True)
            out = []
            for r in data or []:
                rule = r.get("RuleID", "")
                secret = r.get("Secret") or r.get("Match") or ""
                if rule in _CRITICAL_RULES and not (rule == "stripe-access-token" and "_test_" in secret):
                    sev, conf = "critical", "high"
                elif rule == "generic-api-key":
                    sev, conf = "medium", "low"
                else:
                    sev, conf = "high", "medium"
                desc = r.get("Description") or rule
                out.append(Finding(
                    engine=self.name,
                    rule_id=rule,
                    kind=KIND_SECRET,
                    category="hardcoded-secret",
                    severity=sev,
                    confidence=conf,
                    path=rel_from(stage, r.get("File", "")),
                    line=int(r.get("StartLine") or 0),
                    end_line=int(r.get("EndLine") or r.get("StartLine") or 0),
                    title=f"{rule.replace('-', ' ')} found in code",
                    message=desc,
                    fix=_FIX,
                    cwe=["CWE-798"],
                    secret_preview=mask(secret),
                ))
                secret = ""  # drop the raw value right away
            return out


class TrufflehogEngine(Engine):
    name = "trufflehog"
    kind = "secrets"
    exe = "trufflehog"
    description = "800+ secret detectors (no live verification)"
    install_hint = "brew install trufflehog   (or see github.com/trufflesecurity/trufflehog)"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return not info.binary

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        with ctx.stage(files, "trufflehog") as stage:
            # --no-verification: never send found secrets to third-party APIs to test them.
            res = run_cmd(
                [self.executable() or "trufflehog", "filesystem", str(stage), "--json", "--no-verification",
                 "--no-color", "--log-level=-1"],
                timeout=ctx.timeout, ok_codes=(0, 183),
            )
            out = []
            for raw_line in (res.stdout or "").splitlines():
                raw_line = raw_line.strip()
                if not raw_line.startswith("{"):
                    continue
                try:
                    r = json.loads(raw_line)
                except ValueError:
                    continue
                fs = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
                if not fs.get("file"):
                    continue
                detector = str(r.get("DetectorName") or "secret")
                critical = detector.lower() in _CRITICAL_DETECTORS
                out.append(Finding(
                    engine=self.name,
                    rule_id=f"trufflehog:{detector}",
                    kind=KIND_SECRET,
                    category="hardcoded-secret",
                    severity="critical" if critical else "high",
                    confidence="high" if r.get("Verified") else "medium",
                    path=rel_from(stage, fs["file"]),
                    line=int(fs.get("line") or 0),
                    title=f"{detector} secret found in code",
                    message=str(r.get("DetectorDescription") or f"Looks like a {detector} credential."),
                    fix=_FIX,
                    cwe=["CWE-798"],
                    secret_preview=mask(str(r.get("Raw") or "")),
                ))
            return out
