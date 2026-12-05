"""End-to-end: run every installed scanner on the demo app, then drive the real MCP server over stdio.

Slow (first run downloads rule packs / vulnerability databases). Skips engines that aren't installed.
Run with:  uv run pytest -m integration
"""

import asyncio
import sys
from pathlib import Path

import pytest

from code_scanner.demo import create_demo
from code_scanner.scan import ProjectScanner

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def demo(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("demo")
    create_demo(root / "app")
    return root / "app"


@pytest.fixture(scope="module")
def scanned(demo):
    sc = ProjectScanner(demo)
    result = sc.scan("all")
    return sc, result


def test_all_available_engines_ran_without_errors(scanned):
    sc, result = scanned
    errors = {s.name: s.detail for s in result.statuses if s.state == "error"}
    assert not errors, errors
    ran = {s.name for s in result.statuses if s.state == "ok"}
    assert {"semgrep", "bandit", "codescan-files"} <= ran


def test_planted_bugs_are_found(scanned):
    sc, result = scanned
    issues = sc.issues()
    cats = {i.category for i in issues}
    expected = {"sql-injection", "command-injection", "code-injection", "insecure-deserialization",
                "hardcoded-secret", "sensitive-file", "open-redirect", "ssrf"}
    assert expected <= cats, expected - cats
    ok = {s.name for s in result.statuses if s.state == "ok"}
    if "osv-scanner" in ok or "trivy" in ok:
        assert any(i.package.lower() == "pyyaml" for i in issues)
    if "trivy" in ok or "checkov" in ok:
        assert any(i.kind == "iac" and i.path.startswith("infra/") for i in issues)
    # our AI-security rules
    ai = [i for i in issues if any(r.startswith("codescan.ai.") for r in i.rule_ids)]
    assert {i.path for i in ai} == {"ai_agent.py"}
    assert len({r for i in ai for r in i.rule_ids if r.startswith("codescan.ai.")}) >= 3


def test_secrets_are_never_stored_in_plain_text(scanned, demo):
    sc, _ = scanned
    db = (demo / ".codescan" / "cache.db").read_bytes()
    config = (demo / "config.py").read_text()
    for line in config.splitlines()[1:6]:
        secret = line.split('"')[1]
        assert secret.encode() not in db


def test_second_scan_uses_cache_and_rescans_only_changed_files(scanned, demo):
    sc, _ = scanned
    again = sc.scan("changed")
    assert all(s.state in ("up-to-date", "no-files", "missing", "disabled") for s in again.statuses)
    (demo / "app.py").write_text((demo / "app.py").read_text() + "\n\ndef extra():\n    return eval(input())\n")
    third = sc.scan("changed")
    semgrep = next(s for s in third.statuses if s.name == "semgrep")
    assert semgrep.state == "ok" and semgrep.files == 1


def test_mcp_server_end_to_end(scanned, demo):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def go():
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "code_scanner.cli", "serve", "--project", str(demo)],
        )
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                init = await s.initialize()
                assert "scan" in (init.instructions or "")
                tools = {t.name for t in (await s.list_tools()).tools}
                assert tools == {"scan", "list_findings", "show_finding", "risk_map", "dismiss_finding"}
                prompts = {p.name for p in (await s.list_prompts()).prompts}
                assert "scan-and-review" in prompts

                summary = (await s.call_tool("scan", {})).content[0].text
                assert "Open issues:" in summary and "CRITICAL" in summary
                assert len(summary) < 2000 * 4 + 400  # stays inside the token budget
                first_id = next(tok for tok in summary.split() if tok.startswith("F-"))

                detail = (await s.call_tool("show_finding", {"id": first_id})).content[0].text
                assert first_id in detail and "How to fix" in detail

                rmap = (await s.call_tool("risk_map", {})).content[0].text
                assert "get_order" in rmap and "IDOR" in rmap

                listing = (await s.call_tool("list_findings", {"kind": "dependency"})).content[0].text
                assert "vulnerable-library" in listing

                res = (await s.call_tool("dismiss_finding", {"id": first_id, "reason": "test"})).content[0].text
                assert "Dismissed" in res
                after = (await s.call_tool("list_findings", {"include_dismissed": True})).content[0].text
                assert "dismissed: test" in after

    asyncio.run(go())
