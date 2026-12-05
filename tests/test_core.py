"""Fast unit tests: no external scanners needed."""

from pathlib import Path

from code_scanner.baseline import Baseline
from code_scanner.categories import category_for, normalize_cwe
from code_scanner.context import FileCache, list_functions, snippet
from code_scanner.engines.base import rel_from
from code_scanner.files import is_manifest, is_test_path
from code_scanner.issues import build_issues, group_for_display
from code_scanner.models import Finding
from code_scanner.output import Budget
from code_scanner.redact import mask, redact_line
from code_scanner.surface import analyze, logic_hints

FAKE_AWS = "AKIA" + "Q" * 16


def _f(**kw) -> Finding:
    base = dict(engine="semgrep", rule_id="r1", kind="code", category="sql-injection", severity="high",
                confidence="medium", path="app.py", line=10, line_hash="abc")
    base.update(kw)
    return Finding(**base)


# ---------------------------------------------------------------- secrets never leak
def test_mask_hides_most_of_the_secret():
    assert mask(FAKE_AWS) == "AKIA****"
    assert mask("short") == "****"
    long = "sk-" + "x" * 40
    assert mask(long).startswith("sk-x") and "x" * 10 not in mask(long)
    assert mask("-----BEGIN RSA " + "PRIVATE KEY-----abc") == "[private key]"


def test_redact_line_masks_tokens_assignments_and_url_passwords():
    assert FAKE_AWS not in redact_line(f'key = "{FAKE_AWS}"')
    out = redact_line('password = "hunter2hunter2"')
    assert "hunter2hunter2" not in out
    pw = "S3cret" + "Passw0rd"  # built from parts so secret scanners don't flag this repo
    out = redact_line(f'url = "postgres://admin:{pw}@db:5432/x"')
    assert pw not in out and "admin:****@" in out
    # no double masking
    assert redact_line(f'AWS_ACCESS_KEY_ID = "{FAKE_AWS}"').count("****") == 1


# ---------------------------------------------------------------- categories
def test_normalize_cwe_and_category():
    assert normalize_cwe(["CWE-89: Improper Neutralization"]) == ["CWE-89"]
    assert normalize_cwe(78) == ["CWE-78"]
    assert category_for(["CWE-89"]) == "sql-injection"
    assert category_for([], "python.lang.security.dangerous-subprocess-use") == "command-injection"
    assert category_for([], "my.weird.rule-name") == "rule-name"


# ---------------------------------------------------------------- merging & IDs
def test_engines_agreeing_merge_into_one_issue_with_higher_confidence():
    issues = build_issues([_f(), _f(engine="bandit", rule_id="B608", severity="medium")])
    assert len(issues) == 1
    i = issues[0]
    assert set(i.engines) == {"semgrep", "bandit"}
    assert i.severity == "high" and i.confidence == "high"


def test_ids_are_stable_when_code_moves():
    a = build_issues([_f(line=10)])[0]
    b = build_issues([_f(line=42)])[0]  # same code line, shifted down
    assert a.id == b.id and a.id.startswith("F-")


def test_dependency_findings_from_two_engines_merge_by_cve():
    osv = _f(engine="osv-scanner", kind="dependency", category="vulnerable-dependency", package="PyYAML",
             version="5.3", vuln_ids=["PYSEC-2021-142", "CVE-2020-14343"], rule_id="CVE-2020-14343",
             path="requirements.txt", line=2, line_hash="dep:PyYAML", severity="critical")
    trivy = _f(engine="trivy", kind="dependency", category="vulnerable-dependency", package="pyyaml",
               version="5.3", vuln_ids=["CVE-2020-14343"], rule_id="CVE-2020-14343", path="requirements.txt",
               line=2, line_hash="dep:pyyaml", fixed_version="5.4")
    issues = build_issues([osv, trivy])
    assert len(issues) == 1
    assert issues[0].fixed_version == "5.4"
    assert issues[0].severity == "critical"


def test_test_files_rank_lower():
    real = _f(path="app.py")
    test = _f(path="tests/test_app.py", line_hash="zzz")
    issues = build_issues([test, real])
    assert issues[0].path == "app.py"
    assert issues[1].is_test


def test_grouping_collapses_repeats():
    issues = build_issues([_f(line=n, line_hash=f"h{n}") for n in range(1, 6)])
    groups = group_for_display(issues)
    assert len(groups) == 1 and len(groups[0]) == 5


def test_baseline_dismissal(tmp_path: Path):
    issue = build_issues([_f()])[0]
    bl = Baseline(tmp_path)
    bl.add_finding(issue.fingerprint, issue.id, "r1", "app.py", "validated upstream")
    bl.save()
    again = build_issues([_f()], Baseline(tmp_path))[0]
    assert again.dismissed == "validated upstream"
    bl2 = Baseline(tmp_path)
    bl2.add_rule("r9", "legacy/", "old code")
    assert bl2.check("nope", ["r9"], "legacy/x.py") == "old code"
    assert bl2.check("nope", ["r9"], "src/x.py") is None


# ---------------------------------------------------------------- code context
def test_python_function_ranges_include_decorators():
    src = ["import x", "", "@app.route('/a')", "def a():", "    one()", "    two()", "", "def b():", "    pass"]
    funcs = list_functions(src, "app.py")
    assert [(f.name, f.deco_start, f.end) for f in funcs] == [("a", 3, 6), ("b", 8, 9)]


def test_js_and_go_functions():
    js = ["app.get('/users/:id', (req, res) => {", "  db.query(x);", "});", "function helper(a) {", "  return a;", "}"]
    names = [f.name for f in list_functions(js, "s.js")]
    assert "GET /users/:id handler" in names and "helper" in names
    go = ["func search(w http.ResponseWriter, r *http.Request) {", "  x := 1", "}"]
    f = list_functions(go, "m.go")[0]
    assert (f.name, f.start, f.end) == ("search", 1, 3)


def test_snippet_marks_line_and_masks_secrets(tmp_path: Path):
    (tmp_path / "c.py").write_text(f'a = 1\nKEY = "{FAKE_AWS}"\nb = 2\n')
    text = snippet(FileCache(tmp_path), "c.py", 1, 3, (2, 2), secret=True)
    assert FAKE_AWS not in text and "◄" in text


def test_snippet_never_reads_outside_project(tmp_path: Path):
    assert snippet(FileCache(tmp_path), "../../etc/passwd", 1, 5, (1, 1)) == "(file not readable)"


# ---------------------------------------------------------------- attack surface
def test_surface_finds_routes_inputs_sinks_and_missing_auth():
    src = "\n".join([
        "@app.route('/orders/<int:oid>')",
        "def get_order(oid):",
        "    return db.execute('SELECT * FROM o WHERE id=?', (oid,))",
        "",
        "@app.route('/me')",
        "@login_required",
        "def me():",
        "    return current_user.name",
    ])
    spots = {s["func"]: s for s in analyze("app.py", src)}
    order = spots["get_order"]
    assert "entry:http" in order["tags"] and "sink:db" in order["tags"]
    _, hints = logic_hints(order)
    assert "NO AUTH CHECK SEEN" in hints and any("IDOR" in h for h in hints)
    assert "auth" in spots["me"]["tags"]


def test_go_route_registration_maps_to_handler():
    src = "\n".join([
        "func search(w http.ResponseWriter, r *http.Request) {",
        "  db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE n='%s'\", r.URL.Query().Get(\"n\")))",
        "}",
        "func main() {",
        "  http.HandleFunc(\"/search\", search)",
        "}",
    ])
    spots = {s["func"]: s for s in analyze("main.go", src)}
    assert spots["search"]["route"] == "/search"
    assert "main" not in spots or "entry:http" not in spots["main"]["tags"]


# ---------------------------------------------------------------- misc
def test_budget_stops_adding_lines():
    b = Budget(400)
    added = sum(b.add("x" * 100) for _ in range(100))
    assert added < 20 and len(b.text()) <= 400 * 4 + 50


def test_paths():
    assert rel_from(Path("/private/var/x/stage"), "/var/x/stage/a/b.py") == "a/b.py"
    assert rel_from(Path("/tmp/s"), "./a.py") == "a.py"
    assert is_manifest("web/package-lock.json") and is_manifest("requirements-dev.txt")
    assert is_test_path("src/__tests__/a.test.ts") and not is_test_path("src/testing_utils.py")
