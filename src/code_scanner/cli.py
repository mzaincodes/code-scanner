"""Command line: `code-scanner serve | scan | list | show | risk-map | dismiss | doctor | demo | init | update-rules`."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

from . import __version__, output
from .baseline import Baseline
from .config import CODESCAN_DIR, EXAMPLE_CONFIG
from .models import SEVERITIES, sev_at_least
from .scan import ProjectScanner, resolve_root

SEV_CHOICES = [s for s in SEVERITIES if s != "info"]


def _scanner(path: str | None) -> ProjectScanner:
    try:
        return ProjectScanner(resolve_root(path or ".", Path.cwd()))
    except ValueError as e:
        sys.exit(f"error: {e}")


def _progress_printer():
    seen: dict[str, str] = {}

    def cb(statuses):
        for s in statuses:
            if seen.get(s.name) == s.state:
                continue
            seen[s.name] = s.state
            if s.state == "running":
                print(f"  … {s.name} scanning {s.files} file(s)", file=sys.stderr)
            elif s.state == "ok":
                print(f"  ✓ {s.name}: {s.findings} finding(s) in {s.seconds:g}s", file=sys.stderr)
            elif s.state == "error":
                print(f"  ✗ {s.name}: {s.detail}", file=sys.stderr)
    return cb


def cmd_scan(a) -> int:
    sc = _scanner(a.path)
    print(f"Scanning {sc.root} …", file=sys.stderr)
    only = [e.strip() for e in a.engines.split(",")] if a.engines else None
    result = sc.scan("all" if a.all else "changed", only, on_status=_progress_printer())
    issues = sc.issues()
    budget = a.budget or 6000
    print(output.scan_summary(result, issues, sc.root, a.min_severity or sc.cfg.min_severity, budget, limit=a.limit))
    if a.sarif:
        from .reports import to_sarif
        Path(a.sarif).write_text(to_sarif(issues), encoding="utf-8")
        print(f"SARIF report written to {a.sarif}", file=sys.stderr)
    if a.json:
        from .reports import to_json
        Path(a.json).write_text(to_json(issues), encoding="utf-8")
        print(f"JSON report written to {a.json}", file=sys.stderr)
    if a.fail_on:
        bad = [i for i in issues if not i.dismissed and not i.is_test and sev_at_least(i.severity, a.fail_on)]
        if bad:
            print(f"Failing: {len(bad)} open issue(s) at {a.fail_on} or above.", file=sys.stderr)
            return 1
    return 0


def _need(sc: ProjectScanner) -> None:
    if not sc.has_results():
        sys.exit("No scan results yet. Run `code-scanner scan` first.")


def cmd_list(a) -> int:
    sc = _scanner(a.path)
    _need(sc)
    print(output.findings_list(sc.issues(), sc.root, min_severity=a.min_severity, category=a.category, kind=a.kind,
                               path_prefix=a.file_prefix, engine=a.engine, include_dismissed=a.include_dismissed,
                               page=a.page, page_size=a.page_size, budget_tokens=20000))
    return 0


def cmd_show(a) -> int:
    sc = _scanner(a.project)
    _need(sc)
    issues = sc.issues()
    match = next((i for i in issues if i.id.upper() == a.id.upper()), None)
    if not match:
        sys.exit(f"No finding {a.id}.")
    print(output.finding_detail(match, issues, sc.root, a.context, a.whole_function))
    return 0


def cmd_risk_map(a) -> int:
    sc = _scanner(a.path)
    _need(sc)
    print(output.risk_map_text(sc.issues(), sc.surface(), sc.root, a.limit, a.file_prefix, 20000, a.include_tests))
    return 0


def cmd_dismiss(a) -> int:
    sc = _scanner(a.project)
    _need(sc)
    match = next((i for i in sc.issues() if i.id.upper() == a.id.upper()), None)
    if not match:
        sys.exit(f"No finding {a.id}.")
    bl = Baseline(sc.root)
    if a.rule:
        bl.add_rule(match.rule_ids[0] if match.rule_ids else match.category, a.rule_path or "", a.reason)
    else:
        bl.add_finding(match.fingerprint, match.id, match.rule_ids[0] if match.rule_ids else "", match.path, a.reason)
    bl.save()
    print(f"Dismissed {'rule of ' if a.rule else ''}{match.id}. Saved to {bl.path}")
    return 0


def cmd_doctor(a) -> int:
    from .engines import all_engines
    from .semgrep_rules import PROFILES, _pack_file

    print(f"code-scanner {__version__}: engine check\n")
    missing = []
    for e in all_engines():
        ok = e.available()
        ver = e.version() if ok else ""
        mark = "✓" if ok else "✗"
        tag = "built-in" if e.bundled else "optional" if e.name in ("checkov", "gosec", "trufflehog") else "recommended"
        print(f"  {mark} {e.name:<15} {ver[:28]:<28} {e.description}")
        if not ok:
            print(f"      install ({tag}): {e.install_hint}")
            missing.append(e.name)
    print()
    packs = PROFILES["standard"]
    cached = []
    for p in packs:
        f = _pack_file(p)
        if f.exists():
            age = (time.time() - f.stat().st_mtime) / 86400
            cached.append(f"{p} ({age:.0f}d old)")
        else:
            cached.append(f"{p} (will download on first scan)")
    print("Semgrep rule packs: " + ", ".join(cached))
    print("Trivy downloads its vulnerability database on first use (~1 min). OSV-Scanner asks osv.dev about")
    print("library names+versions. Your source code never leaves this machine.\n")
    print("Connect to Claude Code:   claude mcp add --scope user code-scanner -- code-scanner serve")
    print("Try it on a sample app:   code-scanner demo ./codescan-demo && code-scanner scan ./codescan-demo")
    if missing:
        print(f"\n{len(missing)} engine(s) missing: {', '.join(missing)}. Code Scanner still works; it just skips them.")
    return 0


def cmd_demo(a) -> int:
    from .demo import create_demo

    target = Path(a.path).expanduser().resolve()
    try:
        files = create_demo(target, force=a.force)
    except FileExistsError as e:
        sys.exit(f"error: {e}")
    print(f"Created a deliberately vulnerable demo app with {len(files)} files in {target}")
    print("All secrets in it are fake and randomly generated. Never deploy it.")
    print(f"Answer key: {target / 'PLANTED_BUGS.md'}\n")
    print(f"Next: code-scanner scan {a.path}")
    return 0


def cmd_init(a) -> int:
    root = resolve_root(a.path or ".", Path.cwd())
    d = root / CODESCAN_DIR
    d.mkdir(exist_ok=True)
    cfg = d / "config.yml"
    if cfg.exists():
        print(f"{cfg} already exists.")
    else:
        cfg.write_text(EXAMPLE_CONFIG, encoding="utf-8")
        print(f"Wrote {cfg}")
    from .store import ensure_codescan_dir
    ensure_codescan_dir(root)
    return 0


def cmd_update_rules(a) -> int:
    from .semgrep_rules import PROFILES, ensure_pack

    for p in PROFILES["deep"]:
        path, warn = ensure_pack(p, force=True)
        print(f"  {'✓' if path and not warn else '!'} {p}" + (f"  ({warn})" if warn else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="code-scanner", description="Token-efficient security scanning for AI coding agents.")
    p.add_argument("--version", action="version", version=f"code-scanner {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the MCP server (your AI app starts this)")
    s.add_argument("--project", help="folder to scan by default (default: current folder)")

    s = sub.add_parser("scan", help="scan a project and print the summary")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--all", action="store_true", help="re-scan every file, ignoring the cache")
    s.add_argument("--min-severity", choices=SEV_CHOICES)
    s.add_argument("--engines", help="only these engines, comma-separated (e.g. gitleaks,trufflehog)")
    s.add_argument("--limit", type=int, default=40, help="max lines in the summary")
    s.add_argument("--budget", type=int, help="max summary size in tokens (default 6000 on the command line)")
    s.add_argument("--sarif", metavar="FILE", help="also write a SARIF report (for GitHub code scanning)")
    s.add_argument("--json", metavar="FILE", help="also write all findings as JSON")
    s.add_argument("--fail-on", choices=SEV_CHOICES, help="exit with code 1 if open issues at this severity exist (for CI)")

    s = sub.add_parser("list", help="list findings from the last scan")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--min-severity", choices=SEV_CHOICES, default="low")
    s.add_argument("--category")
    s.add_argument("--kind", choices=["code", "secret", "dependency", "iac", "file"])
    s.add_argument("--file-prefix")
    s.add_argument("--engine")
    s.add_argument("--include-dismissed", action="store_true")
    s.add_argument("--page", type=int, default=1)
    s.add_argument("--page-size", type=int, default=100)

    s = sub.add_parser("show", help="show one finding with code and fix advice")
    s.add_argument("id")
    s.add_argument("--project", default=".")
    s.add_argument("--context", type=int, default=6)
    s.add_argument("--whole-function", action="store_true")

    s = sub.add_parser("risk-map", help="riskiest functions to review by hand")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--file-prefix")
    s.add_argument("--include-tests", action="store_true")

    s = sub.add_parser("dismiss", help="mark a finding as a false alarm")
    s.add_argument("id")
    s.add_argument("--reason", required=True)
    s.add_argument("--project", default=".")
    s.add_argument("--rule", action="store_true", help="dismiss every finding from the same rule")
    s.add_argument("--rule-path", help="with --rule: only under this folder")

    sub.add_parser("doctor", help="check which scanners are installed")

    s = sub.add_parser("demo", help="create a deliberately vulnerable sample app to try the scanner on")
    s.add_argument("path", nargs="?", default="./codescan-demo")
    s.add_argument("--force", action="store_true", help="overwrite the folder if it exists")

    s = sub.add_parser("init", help="create .codescan/config.yml with all settings explained")
    s.add_argument("path", nargs="?", default=".")

    sub.add_parser("update-rules", help="re-download Semgrep rule packs now")

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s",
                        stream=sys.stderr)
    if a.cmd == "serve":
        from .server import run
        run(a.project)
        return 0
    handlers = {
        "scan": cmd_scan, "list": cmd_list, "show": cmd_show, "risk-map": cmd_risk_map, "dismiss": cmd_dismiss,
        "doctor": cmd_doctor, "demo": cmd_demo, "init": cmd_init, "update-rules": cmd_update_rules,
    }
    return handlers[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
