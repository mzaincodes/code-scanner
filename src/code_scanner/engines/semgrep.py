"""Semgrep: dangerous code patterns in 30+ languages, plus Code Scanner's own AI-security rules."""

from __future__ import annotations

import json
import os

from ..categories import advice_for, category_for, normalize_cwe, short_title
from ..files import FileInfo, is_iac, is_manifest
from ..models import KIND_CODE, KIND_IAC, KIND_SECRET, Finding, normalize_confidence
from ..redact import mask
from ..semgrep_rules import OUR_RULES_DIR, combined_rules
from .base import Engine, EngineError, RunContext, rel_from, run_cmd

_SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-522"}
_SEVERITY = {
    "CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium",
    "MEDIUM": "medium", "INFO": "low", "LOW": "low", "INVENTORY": "info", "EXPERIMENT": "info",
}


class SemgrepEngine(Engine):
    name = "semgrep"
    kind = "code"
    exe = "semgrep"
    bundled = True
    description = "dangerous code patterns in 30+ languages (+ AI/MCP security rules)"
    install_hint = "comes with code-scanner (reinstall it if missing)"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return not info.binary and not info.minified and not is_manifest(path)

    def cache_signature(self, cfg) -> str:
        ours = sorted((p.name, p.stat().st_mtime) for p in OUR_RULES_DIR.glob("*.yml"))
        return f"{self.version()}|{cfg.semgrep_profile}|{cfg.semgrep_rules}|{ours}"

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        rules, extra_configs, warnings = combined_rules(ctx.cfg.semgrep_profile, ctx.cfg.semgrep_rules, ctx.root)
        ctx.notes.extend(warnings)
        if rules is None and not extra_configs:
            raise EngineError("no Semgrep rules available (offline on first run?)")
        configs: list[str] = []
        if rules:
            configs += ["--config", str(rules)]
        for c in extra_configs:
            configs += ["--config", c]
        jobs = str(max(1, min(8, (os.cpu_count() or 2))))
        with ctx.stage(files, "semgrep") as stage:
            (stage / ".semgrepignore").write_text("# scan everything code-scanner selected\n")
            out_file = stage.parent / (stage.name + "-out.json")
            try:
                run_cmd(
                    [
                        self.executable() or "semgrep", "scan", *configs,
                        "--json", "--output", str(out_file),
                        "--metrics=off", "--disable-version-check", "--quiet",
                        "--no-rewrite-rule-ids", "--no-git-ignore",
                        "--timeout", "20", "--timeout-threshold", "3",
                        "--max-target-bytes", str(ctx.cfg.max_file_kb * 1024),
                        "-j", jobs, ".",
                    ],
                    cwd=stage, timeout=ctx.timeout, ok_codes=(0, 1),
                    env={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
                )
                data = json.loads(out_file.read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                raise EngineError(f"could not read results: {e}")
            finally:
                out_file.unlink(missing_ok=True)
            findings = [self._convert(r, stage) for r in data.get("results", [])]
        errors = [e for e in data.get("errors", []) if e.get("level") == "error"]
        if errors and not findings:
            msg = errors[0].get("message") or errors[0].get("type") or "error"
            ctx.notes.append(f"semgrep: {len(errors)} error(s), first: {str(msg)[:150]}")
        return [f for f in findings if f]

    def _convert(self, r: dict, stage) -> Finding | None:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule_id = meta.get("codescan_id") or r.get("check_id", "")
        cwes = normalize_cwe(meta.get("cwe"))
        sev = _SEVERITY.get(str(extra.get("severity", "")).upper(), "medium")
        impact = str(meta.get("impact", "")).upper()
        likelihood = str(meta.get("likelihood", "")).upper()
        if sev == "high" and impact == "HIGH" and likelihood == "HIGH":
            sev = "critical"
        elif sev == "high" and impact == "LOW":
            sev = "medium"
        confidence = normalize_confidence(meta.get("confidence"))
        subcats = [str(s).lower() for s in (meta.get("subcategory") or [])]
        if "audit" in subcats and confidence == "medium":
            confidence = "low"
        techs = " ".join(str(t) for t in (meta.get("technology") or [])).lower()
        is_secret = bool(set(cwes) & _SECRET_CWES) or "secrets" in techs or ".secrets." in rule_id
        message = extra.get("message", "")
        category = "hardcoded-secret" if is_secret else category_for(cwes, rule_id, message)
        refs = [str(x) for x in (meta.get("references") or [])][:2]
        if meta.get("source"):
            refs.append(str(meta["source"]))
        fix = advice_for(category)
        if extra.get("fix"):
            fix = (fix + " " if fix else "") + f"Suggested replacement: {str(extra['fix'])[:200]}"
        preview = ""
        if is_secret:
            matched = (extra.get("metavars") or {}).get("$SECRET", {}).get("abstract_content", "")
            preview = mask(matched) if matched else ""
        path = rel_from(stage, r.get("path", ""))
        kind = KIND_SECRET if is_secret else (KIND_IAC if is_iac(path) else KIND_CODE)
        return Finding(
            engine=self.name,
            rule_id=rule_id,
            kind=kind,
            category=category,
            severity=sev,
            confidence=confidence,
            path=path,
            line=int((r.get("start") or {}).get("line") or 0),
            end_line=int((r.get("end") or {}).get("line") or 0),
            title=short_title(message),
            message=" ".join(str(message).split())[:800],
            fix=fix,
            cwe=cwes,
            refs=refs,
            secret_preview=preview,
        )
