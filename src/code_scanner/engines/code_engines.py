"""Language-specific code scanners: Bandit (Python) and gosec (Go)."""

from __future__ import annotations

import json

from ..categories import advice_for, category_for, normalize_cwe, short_title
from ..files import FileInfo
from ..models import KIND_CODE, KIND_SECRET, Finding, normalize_confidence, normalize_severity
from .base import Engine, EngineError, RunContext, rel_from, run_cmd


class BanditEngine(Engine):
    name = "bandit"
    kind = "code"
    exe = "bandit"
    bundled = True
    description = "Python security checks"
    install_hint = "comes with code-scanner"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return path.endswith((".py", ".pyw")) and not info.binary

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        with ctx.stage(files, "bandit") as stage:
            res = run_cmd(
                [self.executable() or "bandit", "-r", ".", "-f", "json", "-q", "--exit-zero"],
                cwd=stage, timeout=ctx.timeout,
            )
            try:
                data = json.loads(res.stdout or "{}")
            except ValueError as e:
                raise EngineError(f"could not read results: {e}")
            out = []
            for r in data.get("results", []):
                test_id = r.get("test_id", "")
                cwes = normalize_cwe((r.get("issue_cwe") or {}).get("id"))
                secret = test_id in ("B105", "B106", "B107")
                category = "hardcoded-secret" if secret else category_for(cwes, r.get("test_name", ""), r.get("issue_text", ""))
                line_range = r.get("line_range") or [r.get("line_number", 0)]
                out.append(Finding(
                    engine=self.name,
                    rule_id=f"{test_id}:{r.get('test_name', '')}",
                    kind=KIND_SECRET if secret else KIND_CODE,
                    category=category,
                    severity=normalize_severity(r.get("issue_severity")),
                    confidence=normalize_confidence(r.get("issue_confidence")),
                    path=rel_from(stage, r.get("filename", "")),
                    line=int(r.get("line_number") or 0),
                    end_line=int(max(line_range) if line_range else 0),
                    title=short_title(r.get("issue_text", "")),
                    message=r.get("issue_text", ""),
                    fix=advice_for(category),
                    cwe=cwes,
                    refs=[r["more_info"]] if r.get("more_info") else [],
                ))
            return out


class GosecEngine(Engine):
    name = "gosec"
    kind = "code"
    exe = "gosec"
    granularity = "project"  # gosec analyses whole Go packages
    description = "Go security checks"
    install_hint = "brew install gosec   (or: go install github.com/securego/gosec/v2/cmd/gosec@latest)"

    def version_args(self) -> list[str]:
        return ["-version"]

    def relevant(self, path: str, info: FileInfo) -> bool:
        return path.endswith((".go", "go.mod", "go.sum")) and not info.binary

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        if not any(f.endswith(".go") for f in files):
            return []
        with ctx.stage(files, "gosec") as stage:
            if not (stage / "go.mod").exists():
                (stage / "go.mod").write_text("module codescan.local/stage\n\ngo 1.21\n")
            out_file = stage.parent / (stage.name + "-out.json")
            try:
                run_cmd(
                    [self.executable() or "gosec", "-fmt=json", f"-out={out_file}", "-no-fail", "-quiet", "./..."],
                    cwd=stage, timeout=ctx.timeout, ok_codes=(0, 1),
                    env={"GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"},
                )
                text = out_file.read_text(encoding="utf-8") if out_file.exists() else "{}"
                data = json.loads(text or "{}")
            except ValueError as e:
                raise EngineError(f"could not read results: {e}")
            finally:
                out_file.unlink(missing_ok=True)
            out = []
            for r in data.get("Issues") or []:
                cwes = normalize_cwe((r.get("cwe") or {}).get("id"))
                rule = r.get("rule_id", "")
                secret = rule == "G101"
                category = "hardcoded-secret" if secret else category_for(cwes, rule, r.get("details", ""))
                line_s = str(r.get("line", "0"))
                parts = [int(x) for x in line_s.split("-") if x.isdigit()] or [0]
                out.append(Finding(
                    engine=self.name,
                    rule_id=rule,
                    kind=KIND_SECRET if secret else KIND_CODE,
                    category=category,
                    severity=normalize_severity(r.get("severity")),
                    confidence=normalize_confidence(r.get("confidence")),
                    path=rel_from(stage, r.get("file", "")),
                    line=parts[0],
                    end_line=parts[-1],
                    title=short_title(r.get("details", "")),
                    message=r.get("details", ""),
                    fix=advice_for(category),
                    cwe=cwes,
                    refs=[f"https://securego.io/docs/rules/{rule.lower()}.html"] if rule else [],
                ))
            return out
