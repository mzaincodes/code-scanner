"""Exports for CI and other tools: SARIF (GitHub code scanning) and JSON."""

from __future__ import annotations

import json

from . import __version__
from .issues import Issue

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def to_sarif(issues: list[Issue]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for i in issues:
        if i.dismissed:
            continue
        rid = f"{i.kind}/{i.category}" if i.kind != "dependency" else f"dependency/{i.vuln_ids[0] if i.vuln_ids else i.rule_ids[0]}"
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": i.category,
                "shortDescription": {"text": i.category.replace("-", " ")},
                "fullDescription": {"text": i.fix or i.title},
                "helpUri": i.refs[0] if i.refs else "https://cwe.mitre.org/",
                "properties": {"security-severity": _SCORE[i.severity], "tags": ["security", *i.cwe]},
            }
        text = i.title if i.kind != "dependency" else f"{i.package} {i.version}: {i.title}" + (
            f" (fixed in {i.fixed_version})" if i.fixed_version else "")
        if i.secret_preview:
            text += f" [{i.secret_preview}]"
        results.append({
            "ruleId": rid,
            "level": _LEVEL[i.severity],
            "message": {"text": f"{text} — found by {', '.join(i.engines)}. Fix: {i.fix}"[:1000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": i.path},
                    "region": {"startLine": max(1, i.line), "endLine": max(1, i.end_line, i.line)},
                }
            }],
            "partialFingerprints": {"codescan/v1": i.fingerprint},
            "properties": {"codescanId": i.id, "engines": i.engines, "confidence": i.confidence},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "code-scanner", "version": __version__,
                "informationUri": "https://github.com/", "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def to_json(issues: list[Issue]) -> str:
    keep = ("id", "severity", "confidence", "kind", "category", "path", "line", "end_line", "title", "fix",
            "cwe", "engines", "rule_ids", "package", "version", "fixed_version", "vuln_ids", "secret_preview",
            "is_test", "reachable", "route", "score", "dismissed", "refs")
    return json.dumps([{k: getattr(i, k) for k in keep} for i in issues], indent=2)
