"""Dependency and infrastructure scanners: OSV-Scanner, Trivy and Checkov."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..categories import advice_for, short_title
from ..files import FileInfo, is_iac, is_manifest
from ..models import KIND_DEPENDENCY, KIND_IAC, Finding, normalize_severity
from .base import Engine, EngineError, RunContext, rel_from, run_cmd


def _version_key(v: str):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+_]", v) if p]


def _cvss_to_severity(score: str | float | None) -> str:
    try:
        s = float(score)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "medium"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low" if s > 0 else "medium"


def _line_of(root: Path, rel: str, needle: str) -> int:
    """First line in a manifest that mentions the package, so findings point somewhere useful."""
    try:
        with open(root / rel, encoding="utf-8", errors="replace") as fh:
            low = needle.lower()
            for i, line in enumerate(fh, 1):
                if low in line.lower():
                    return i
    except OSError:
        pass
    return 1


def _canonical_id(ids: list[str]) -> str:
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    return cves[0] if cves else (sorted(ids)[0] if ids else "")


class OsvEngine(Engine):
    name = "osv-scanner"
    kind = "dependencies"
    exe = "osv-scanner"
    granularity = "project"
    description = "libraries with known vulnerabilities (Google OSV database)"
    install_hint = "brew install osv-scanner   (or: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest)"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return is_manifest(path)

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        if not files:
            return []
        with ctx.stage(files, "osv") as stage:
            out_file = stage.parent / (stage.name + "-out.json")
            try:
                run_cmd(
                    [self.executable() or "osv-scanner", "scan", "source", "-r", "--format", "json",
                     "--output-file", str(out_file), "--allow-no-lockfiles", str(stage)],
                    timeout=ctx.timeout, ok_codes=(0, 1, 128),
                )
                data = json.loads(out_file.read_text(encoding="utf-8") or "{}") if out_file.exists() else {}
            except ValueError as e:
                raise EngineError(f"could not read results: {e}")
            finally:
                out_file.unlink(missing_ok=True)
        out: list[Finding] = []
        for result in data.get("results") or []:
            rel = rel_from(stage, ((result.get("source") or {}).get("path")) or "")
            for pkg in result.get("packages") or []:
                info = pkg.get("package") or {}
                name, version = info.get("name", ""), info.get("version", "")
                vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
                groups = pkg.get("groups") or [{"ids": [i], "aliases": [], "max_severity": ""} for i in vulns]
                for g in groups:
                    ids = list(dict.fromkeys((g.get("ids") or []) + (g.get("aliases") or [])))
                    main = next((vulns[i] for i in g.get("ids") or [] if i in vulns), {})
                    fixed = self._fixed_versions(main, name, version)
                    summary = main.get("summary") or short_title(main.get("details", "")) or "known vulnerability"
                    canonical = _canonical_id(ids)
                    out.append(Finding(
                        engine=self.name,
                        rule_id=canonical,
                        kind=KIND_DEPENDENCY,
                        category="vulnerable-dependency",
                        severity=_cvss_to_severity(g.get("max_severity")) if g.get("max_severity")
                        else normalize_severity((main.get("database_specific") or {}).get("severity")),
                        confidence="high",
                        path=rel,
                        line=_line_of(ctx.root, rel, name),
                        title=short_title(summary, 90),
                        message=" ".join(str(main.get("details") or summary).split())[:600],
                        fix=advice_for("vulnerable-dependency"),
                        refs=[f"https://osv.dev/vulnerability/{main.get('id') or canonical}"],
                        package=name,
                        version=version,
                        fixed_version=fixed,
                        ecosystem=info.get("ecosystem", ""),
                        vuln_ids=ids,
                        line_hash=f"dep:{name}",
                    ))
        return out

    @staticmethod
    def _fixed_versions(vuln: dict, name: str, version: str) -> str:
        fixes: list[str] = []
        for aff in vuln.get("affected") or []:
            if ((aff.get("package") or {}).get("name") or "").lower() != name.lower():
                continue
            for rng in aff.get("ranges") or []:
                for ev in rng.get("events") or []:
                    if ev.get("fixed"):
                        fixes.append(str(ev["fixed"]))
        cur = _version_key(version)
        newer = sorted({f for f in fixes if _version_key(f) > cur}, key=_version_key)
        return newer[0] if newer else (sorted(set(fixes), key=_version_key)[-1] if fixes else "")


class TrivyEngine(Engine):
    name = "trivy"
    kind = "dependencies + infrastructure"
    exe = "trivy"
    granularity = "project"
    description = "vulnerable libraries + Docker/Terraform/Kubernetes misconfigurations"
    install_hint = "brew install trivy   (or see trivy.dev)"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return not info.binary and (is_manifest(path) or is_iac(path))

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        if not files:
            return []
        with ctx.stage(files, "trivy") as stage:
            out_file = stage.parent / (stage.name + "-out.json")
            try:
                run_cmd(
                    [self.executable() or "trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json",
                     "--output", str(out_file), "--quiet", "--skip-version-check", "--disable-telemetry",
                     "--timeout", f"{max(5, ctx.timeout // 60)}m", str(stage)],
                    timeout=ctx.timeout,
                )
                data = json.loads(out_file.read_text(encoding="utf-8") or "{}") if out_file.exists() else {}
            except ValueError as e:
                raise EngineError(f"could not read results: {e}")
            finally:
                out_file.unlink(missing_ok=True)
        out: list[Finding] = []
        for res in data.get("Results") or []:
            rel = rel_from(stage, res.get("Target", ""))
            for v in res.get("Vulnerabilities") or []:
                name, version = v.get("PkgName", ""), v.get("InstalledVersion", "")
                vid = v.get("VulnerabilityID", "")
                fixed = ", ".join(re.sub(r"^[<>=~^\s]+", "", x.strip())
                                  for x in (v.get("FixedVersion") or "").split(",") if x.strip())
                out.append(Finding(
                    engine=self.name,
                    rule_id=vid,
                    kind=KIND_DEPENDENCY,
                    category="vulnerable-dependency",
                    severity=normalize_severity(v.get("Severity")),
                    confidence="high",
                    path=rel,
                    line=_line_of(ctx.root, rel, name),
                    title=short_title(v.get("Title") or v.get("Description") or vid, 90),
                    message=" ".join(str(v.get("Description") or "").split())[:600],
                    fix=advice_for("vulnerable-dependency"),
                    cwe=list(v.get("CweIDs") or []),
                    refs=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                    package=name,
                    version=version,
                    fixed_version=fixed.split(", ")[0] if fixed else "",
                    vuln_ids=[vid],
                    line_hash=f"dep:{name}",
                ))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") not in (None, "FAIL"):
                    continue
                cause = m.get("CauseMetadata") or {}
                out.append(Finding(
                    engine=self.name,
                    rule_id=m.get("AVDID") or m.get("ID", ""),
                    kind=KIND_IAC,
                    category="iac-misconfig",
                    severity=normalize_severity(m.get("Severity")),
                    confidence="high",
                    path=rel,
                    line=int(cause.get("StartLine") or 0),
                    end_line=int(cause.get("EndLine") or 0),
                    title=short_title(m.get("Title") or m.get("Message") or "", 100),
                    message=" ".join(f"{m.get('Message', '')} {m.get('Description', '')}".split())[:600],
                    fix=m.get("Resolution") or advice_for("iac-misconfig"),
                    refs=[m["PrimaryURL"]] if m.get("PrimaryURL") else [],
                ))
        return out


_CHECKOV_HIGH = re.compile(
    r"public|0\.0\.0\.0|::/0|privileged|root user|as root|wildcard|admin|unrestricted|hard[- ]?coded|"
    r"secret|password|full access|\*|anonymous|world", re.I,
)


class CheckovEngine(Engine):
    name = "checkov"
    kind = "infrastructure"
    exe = "checkov"
    description = "1000+ infrastructure-as-code checks (Terraform, K8s, Docker, CloudFormation…)"
    install_hint = "uv tool install -p 3.12 checkov   (or: pip install checkov / brew install checkov)"

    def relevant(self, path: str, info: FileInfo) -> bool:
        return not info.binary and is_iac(path) and not is_manifest(path)

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        if not files:
            return []
        with ctx.stage(files, "checkov") as stage:
            res = run_cmd(
                [self.executable() or "checkov", "-d", str(stage), "-o", "json", "--quiet", "--compact",
                 "--soft-fail", "--skip-download", "--skip-framework", "secrets"],
                timeout=ctx.timeout, ok_codes=(0, 1),
                env={"BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"},
            )
            text = (res.stdout or "").strip()
            try:
                data = json.loads(text) if text else []
            except ValueError:
                start = text.find("[") if text.find("[") != -1 else text.find("{")
                try:
                    data = json.loads(text[start:]) if start >= 0 else []
                except ValueError as e:
                    raise EngineError(f"could not read results: {e}")
        reports = data if isinstance(data, list) else [data]
        out: list[Finding] = []
        for rep in reports:
            if not isinstance(rep, dict):
                continue
            for c in (rep.get("results") or {}).get("failed_checks") or []:
                rng = c.get("file_line_range") or [0, 0]
                name = c.get("check_name", "")
                sev = normalize_severity(c.get("severity"), default="high" if _CHECKOV_HIGH.search(name) else "medium")
                out.append(Finding(
                    engine=self.name,
                    rule_id=c.get("check_id", ""),
                    kind=KIND_IAC,
                    category="iac-misconfig",
                    severity=sev,
                    confidence="medium",
                    path=rel_from(stage, c.get("repo_file_path") or c.get("file_path", "")),
                    line=int(rng[0] or 0),
                    end_line=int(rng[-1] or 0),
                    title=short_title(f"{name} ({c.get('resource', '')})", 110),
                    message=name,
                    fix=advice_for("iac-misconfig"),
                    refs=[c["guideline"]] if c.get("guideline") else [],
                ))
        return out
