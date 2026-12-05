"""Merge raw findings from all engines into one de-duplicated, ranked list of issues."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .baseline import Baseline
from .files import is_test_path
from .models import (
    KIND_DEPENDENCY, KIND_FILE, KIND_IAC, KIND_SECRET, Finding, max_severity, sev_rank,
)
from .surface import is_entry

_SEV_WEIGHT = {"critical": 100, "high": 60, "medium": 25, "low": 8, "info": 2}
_CONF_WEIGHT = {"high": 1.0, "medium": 0.8, "low": 0.55}
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_ENGINE_PRIORITY = {  # whose wording to show when several engines report the same thing
    "semgrep": 9, "gosec": 8, "bandit": 7, "gitleaks": 8, "trufflehog": 6, "osv-scanner": 8,
    "trivy": 7, "checkov": 6, "codescan-files": 9,
}


@dataclass
class Issue:
    id: str
    fingerprint: str
    kind: str
    category: str
    severity: str
    confidence: str
    path: str
    line: int
    end_line: int
    title: str
    message: str
    fix: str
    cwe: list[str]
    refs: list[str]
    engines: list[str]
    rule_ids: list[str]
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    vuln_ids: list[str] = field(default_factory=list)
    secret_preview: str = ""
    is_test: bool = False
    score: float = 0.0
    dismissed: str | None = None  # reason, if dismissed
    route: str = ""  # set when the issue sits in a function reachable from outside
    reachable: bool = False
    line_hash: str = field(default="", repr=False)
    merge_key: tuple = field(default=(), repr=False)


def _canonical(ids: list[str]) -> str:
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    return cves[0] if cves else (sorted(ids)[0] if ids else "")


def _merge_key(f: Finding) -> tuple:
    if f.kind == KIND_DEPENDENCY:
        return ("dep", f.package.lower(), f.version, _canonical(f.vuln_ids or [f.rule_id]))
    if f.kind == KIND_SECRET:
        return ("secret", f.path, f.line)
    if f.kind == KIND_FILE:
        return ("file", f.path)
    if f.kind == KIND_IAC:
        return ("iac", f.path, f.line, f.engine, f.rule_id)
    return ("code", f.path, f.line, f.category)


def _primary(group: list[Finding]) -> Finding:
    return max(group, key=lambda f: (sev_rank(f.severity), _CONF_RANK.get(f.confidence, 1), _ENGINE_PRIORITY.get(f.engine, 0)))


def build_issues(findings: list[Finding], baseline: Baseline | None = None, surface: dict[str, list] | None = None) -> list[Issue]:
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        groups.setdefault(_merge_key(f), []).append(f)

    issues: list[Issue] = []
    for key, group in groups.items():
        p = _primary(group)
        severity = p.severity
        conf_rank = _CONF_RANK.get(p.confidence, 1)
        for f in group:
            severity = max_severity(severity, f.severity)
            conf_rank = max(conf_rank, _CONF_RANK.get(f.confidence, 1))
        engines = sorted({f.engine for f in group}, key=lambda e: -_ENGINE_PRIORITY.get(e, 0))
        if len(engines) > 1:
            conf_rank = min(2, conf_rank + 1)  # independent tools agree
        confidence = {0: "low", 1: "medium", 2: "high"}[conf_rank]
        cwe: list[str] = []
        refs: list[str] = []
        vuln_ids: list[str] = []
        for f in [p] + group:
            cwe += [c for c in f.cwe if c not in cwe]
            refs += [r for r in f.refs if r not in refs]
            vuln_ids += [v for v in f.vuln_ids if v not in vuln_ids]
        fixed = p.fixed_version or next((f.fixed_version for f in group if f.fixed_version), "")
        issues.append(Issue(
            id="", fingerprint="", kind=p.kind, category=p.category, severity=severity,
            confidence=confidence, path=p.path, line=p.line, end_line=max(p.end_line, p.line),
            title=p.title, message=p.message, fix=p.fix or next((f.fix for f in group if f.fix), ""),
            cwe=cwe[:4], refs=refs[:3], engines=engines,
            rule_ids=list(dict.fromkeys(f.rule_id for f in group if f.rule_id)),
            package=p.package, version=p.version, fixed_version=fixed, vuln_ids=vuln_ids,
            secret_preview=next((f.secret_preview for f in [p] + group if f.secret_preview), ""),
            is_test=is_test_path(p.path), line_hash=p.line_hash, merge_key=key,
        ))

    # Stable IDs: based on content, not line numbers, so they survive edits elsewhere in the file.
    issues.sort(key=lambda i: (i.path, i.line, i.category))
    seen_base: dict[str, int] = {}
    used_ids: set[str] = set()
    for i in issues:
        lh = i.line_hash
        if i.kind == KIND_DEPENDENCY:
            base = f"dep|{i.package.lower()}|{i.version}|{i.merge_key[3]}"
        elif i.kind == KIND_FILE:
            base = f"file|{i.path}"
        elif i.kind == KIND_IAC:
            base = f"iac|{i.path}|{i.rule_ids[0] if i.rule_ids else ''}|{lh}"
        else:
            base = f"{i.kind}|{i.category}|{i.path}|{lh}"
        occ = seen_base.get(base, 0)
        seen_base[base] = occ + 1
        fp = hashlib.sha1(f"{base}|{occ}".encode()).hexdigest()
        i.fingerprint = fp
        n = 6
        while f"F-{fp[:n]}" in used_ids:
            n += 2
        i.id = f"F-{fp[:n]}"
        used_ids.add(i.id)
        if baseline:
            i.dismissed = baseline.check(fp, i.rule_ids, i.path)

    # Is the issue inside a function that outside input can reach?
    if surface:
        for i in issues:
            for spot in surface.get(i.path, []):
                if spot["start"] <= i.line <= spot["end"] and is_entry(spot):
                    i.reachable = True
                    i.route = spot.get("route") or ""
                    break

    for i in issues:
        s = _SEV_WEIGHT.get(i.severity, 2) * _CONF_WEIGHT.get(i.confidence, 0.8)
        if i.is_test:
            s *= 0.35
        if i.reachable:
            s *= 1.25
        s += 8 * (len(i.engines) - 1)
        i.score = round(s, 1)
    issues.sort(key=lambda i: (-i.score, i.path, i.line))
    return issues


def group_for_display(issues: list[Issue]) -> list[list[Issue]]:
    """Collapse repeats: same rule in many places, many CVEs in one package, many secrets in one file."""
    groups: dict[tuple, list[Issue]] = {}
    order: list[tuple] = []
    for i in issues:
        if i.kind == KIND_DEPENDENCY:
            key = ("dep", i.package.lower(), i.version)
        elif i.kind == KIND_SECRET:
            key = ("secret", i.path)
        elif i.kind == KIND_FILE:
            key = ("file", i.path)
        elif i.kind == KIND_IAC:
            key = ("iac", i.path)
        else:
            key = (i.kind, i.category, i.rule_ids[0] if i.rule_ids else "")
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(i)
    return [groups[k] for k in order]
