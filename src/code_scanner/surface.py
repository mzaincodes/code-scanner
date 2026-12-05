"""Attack-surface signals: where outside input comes in, and where dangerous actions happen.

Scanners find known bug patterns. They miss logic bugs (missing permission checks, IDOR, business
logic). This module finds the small set of functions worth reviewing by hand, so the AI reads those
instead of the whole codebase. It is fast, regex-based, and works on many languages.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .context import list_functions
from .files import language_of

VERSION = "4"  # bump when the analysis changes, so cached results are recomputed
JS = {"javascript", "typescript"}
JVM = {"java", "kotlin", "scala"}
TEMPLATE_EXT = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".erb",
                ".twig", ".vue", ".svelte", ".cshtml", ".jsp", ".mustache", ".liquid", ".njk"}


@dataclass(frozen=True)
class Rule:
    tag: str
    regex: re.Pattern
    langs: frozenset | None = None  # None = any language (incl. templates)
    also: re.Pattern | None = None  # must ALSO match the line


def _r(tag: str, pattern: str, langs=None, also: str | None = None, flags: int = 0) -> Rule:
    return Rule(tag, re.compile(pattern, flags), frozenset(langs) if langs else None,
                re.compile(also, flags | re.I) if also else None)


_SQL_INTERP = r"f['\"]|\.format\(|%\s*[(\w]|['\"]\s*\+|\+\s*['\"]|\$\{|['\"]\s*\.\s*\$|\.\s*['\"]|fmt\.Sprintf|String\.format|#\{|\$\w+"

RULES: list[Rule] = [
    # ---- entry points: code that outside callers can reach
    _r("entry:http", r"@(?:\w+\.)*(?:route|get|post|put|delete|patch|api_route|websocket)\(\s*[rfub]?['\"]", {"python"}),
    _r("entry:http", r"@(?:api_view|require_(?:GET|POST|http_methods|safe)|csrf_exempt|action)\b", {"python"}),
    _r("entry:http", r"\bdef\s+\w+\(\s*(?:self,\s*)?request\b", {"python"}),
    _r("entry:http", r"\b(?:app|router|server|api|fastify|route|routes|admin)\.(?:get|post|put|delete|patch|all|route)\(\s*['\"`]", JS),
    _r("entry:http", r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b|export\s+default\s+(?:async\s+)?function\s*\w*\s*\(\s*req\b", JS),
    _r("entry:http", r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@(?:GET|POST|PUT|DELETE|Path)\b", JVM),
    _r("entry:http", r"\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\b", {"csharp"}),
    _r("entry:http", r"\.(?:HandleFunc|Handle)\(\s*\"|\b(?:r|router|e|g|app|api|group|v1|mux)\.(?:GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch)\(\s*\"", {"go"}),
    _r("entry:http", r"\bfunc\s+(?:\([^)]*\)\s*)?\w+\s*\([^)]*\bhttp\.ResponseWriter|\bfunc\s+(?:\([^)]*\)\s*)?\w+\s*\(\s*\w+\s+\*(?:gin\.Context|fiber\.Ctx)|echo\.Context\)\s*error", {"go"}),
    _r("entry:http", r"\bRoute::(?:get|post|put|delete|patch|any|match)\(", {"php"}),
    _r("entry:http", r"^\s*(?:get|post|put|patch|delete)\s+['\"]/", {"ruby"}),
    _r("entry:cli", r"\bsys\.argv\b|argparse\.ArgumentParser|@click\.(?:command|option|argument)|typer\.Typer\(", {"python"}),
    _r("entry:cli", r"\bprocess\.argv\b", JS),
    _r("entry:cli", r"\bos\.Args\b|\bflag\.(?:String|Int|Bool|Parse)\(", {"go"}),
    _r("entry:message", r"\bipcMain\.(?:on|handle)\(|addEventListener\(\s*['\"]message['\"]|\.on\(\s*['\"](?:message|connection)['\"]"),
    _r("entry:message", r"@(?:\w+\.)?tool\(|\.(?:tool|registerTool)\(\s*['\"]|\bdef\s+(?:lambda_)?handler\(\s*event\b|exports\.handler\s*=|@KafkaListener|@RabbitListener|@SqsListener"),
    # ---- reading user-controlled input
    _r("input:http", r"\brequest\.(?:args|form|values|json|data|files|get_json|GET|POST|FILES|COOKIES|body|query_params|path_params|headers|cookies)\b", {"python"}),
    _r("input:http", r"\breq\.(?:body|query|params|cookies|headers|files?)\b|\b(?:searchParams|URLSearchParams)\b|location\.(?:hash|search)|document\.(?:URL|referrer|cookie)", JS),
    _r("input:http", r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b|\.getParameter\(|\.getHeader\(|\.getInputStream\(", JVM),
    _r("input:http", r"\bRequest\.(?:Query|Form|Body|Headers|Cookies)\b|\[From(?:Query|Body|Form|Route|Header)\]", {"csharp"}),
    _r("input:http", r"\br\.(?:URL\.Query\(\)|FormValue|PostFormValue|Form|PostForm|Body|Header\.Get|Cookie)\b|\bc\.(?:Query|Param|PostForm|DefaultQuery|Bind\w*|ShouldBind\w*|FormFile)\(", {"go"}),
    _r("input:http", r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->(?:input|get|all|query|post|file)\(", {"php"}),
    _r("input:http", r"\bparams\[|\brequest\.(?:body|params|headers)\b", {"ruby"}),
    # ---- dangerous actions
    _r("sink:sql", r"\b(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b", None, also=_SQL_INTERP, flags=re.I),
    _r("sink:db", r"\.(?:execute|executemany|executescript|raw|exec_query|find_by_sql|createQuery|createNativeQuery|prepareStatement|QueryRow|QueryContext|ExecContext)\s*\(|\bdb\.(?:Query|Exec)\("),
    _r("sink:command", r"\bos\.(?:system|popen|exec[lv]p?e?)\(|\bsubprocess\.\w+\(|\bcommands\.getoutput\(|asyncio\.create_subprocess_(?:shell|exec)\(", {"python"}),
    _r("sink:command", r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\(", JS),
    _r("sink:command", r"Runtime\.getRuntime\(\)\.exec\(|\bnew\s+ProcessBuilder\(", JVM),
    _r("sink:command", r"\bexec\.Command(?:Context)?\(|\bsyscall\.Exec\(", {"go"}),
    _r("sink:command", r"\b(?:shell_exec|system|passthru|proc_open|popen)\s*\(", {"php"}),
    _r("sink:command", r"\b(?:system|spawn|IO\.popen|Open3\.\w+)\s*\(|%x\(|`[^`]*#\{", {"ruby"}),
    _r("sink:command", r"Process\.Start\(", {"csharp"}),
    _r("sink:command", r"\b(?:system|popen|execl|execlp|execv|execvp)\s*\(", {"c", "cpp"}),
    _r("sink:eval", r"\b(?:eval|exec)\s*\(|__import__\(|importlib\.import_module\(", {"python"}),
    _r("sink:eval", r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\(|setTimeout\(\s*['\"`]", JS),
    _r("sink:eval", r"\beval\s*\(|\bassert\s*\(\s*\$|create_function\(", {"php"}),
    _r("sink:eval", r"\b(?:eval|instance_eval|class_eval|constantize)\b", {"ruby"}),
    _r("sink:eval", r"ScriptEngine\w*\.eval\(|ExpressionParser|\bGroovyShell\b", JVM),
    _r("sink:deserialize", r"\b(?:pickle|cPickle|_pickle|dill|shelve|marshal|jsonpickle)\.(?:loads?|Unpickler|open)\b|\byaml\.(?:load|unsafe_load|load_all)\(|torch\.load\(|joblib\.load\(", {"python"}),
    _r("sink:deserialize", r"\bunserialize\(|ObjectInputStream|\.readObject\(|XMLDecoder|BinaryFormatter|TypeNameHandling\.(?:All|Auto|Objects)|Marshal\.load|YAML\.load\(|node-serialize"),
    _r("sink:html", r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write(?:ln)?\(|dangerouslySetInnerHTML|v-html=|\{@html\b|bypassSecurityTrust\w*\("),
    _r("sink:html", r"\|\s*safe\b|\bMarkup\(|\bmark_safe\(|render_template_string\(|autoescape\s*=\s*False|\{%\s*autoescape\s+(?:off|false)|<%-|\{\{\{|@Html\.Raw\(|\btemplate\.HTML\(|\.html_safe\b"),
    _r("sink:http-out", r"\brequests\.(?:get|post|put|patch|delete|head|request)\(|\bhttpx\.(?:get|post|put|request)\(|urlopen\(|aiohttp\.ClientSession", {"python"}),
    _r("sink:http-out", r"\bfetch\(|\baxios(?:\.\w+)?\(|\bgot(?:\.\w+)?\(|\bhttps?\.(?:get|request)\(", JS),
    _r("sink:http-out", r"\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\(", {"go"}),
    _r("sink:http-out", r"\bRestTemplate\b|\bWebClient\b|HttpURLConnection|new\s+URL\(|OkHttpClient", JVM | {"csharp"}),
    _r("sink:http-out", r"\bcurl_exec\(|file_get_contents\(\s*\$|Http::(?:get|post)\(", {"php"}),
    _r("sink:redirect", r"\bredirect\(|\.redirect\(|sendRedirect\(|http\.Redirect\(|header\(\s*['\"]Location:|redirect_to\b"),
    _r("sink:file", r"\bopen\(|\bsend_file\(|send_from_directory\(|FileResponse\(|os\.remove\(|shutil\.\w+\(", {"python"}),
    _r("sink:file", r"\bfs\.(?:readFile|writeFile|createReadStream|createWriteStream|unlink|rm|readdir)\w*\(|res\.(?:sendFile|download)\(", JS),
    _r("sink:file", r"new\s+File(?:InputStream|OutputStream|Reader|Writer)?\(|Files\.(?:read\w*|write\w*|newInputStream|delete|copy|move)\(", JVM),
    _r("sink:file", r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create)\(|ioutil\.(?:ReadFile|WriteFile)\(|http\.ServeFile\(", {"go"}),
    _r("sink:file", r"\b(?:fopen|file_get_contents|file_put_contents|readfile|unlink|include|require|include_once|require_once)\s*\(?\s*\$", {"php"}),
    _r("sink:xml", r"\betree\.(?:parse|fromstring|XMLParser)\(|minidom\.parse|xml\.sax\.|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|xml2js|libxmljs|simplexml_load_\w+\(|XmlDocument"),
    _r("sink:llm", r"\.chat\.completions\.create\(|\.messages\.create\(|\.responses\.create\(|\.generate_?[cC]ontent\(|\bgenerateText\(|\bstreamText\(|\bollama\.(?:chat|generate)\(|litellm\.completion\("),
    _r("sink:upload", r"\brequest\.files\b|\bmulter\(|\.FormFile\(|MultipartFile|\$_FILES|\bUploadFile\b|IFormFile"),
    # ---- signs of an authentication / permission check
    _r("auth", r"login_required|permission_required|user_passes_test|requires?_auth\w*|jwt_required|auth_required|"
               r"admin_required|roles?_required|PreAuthorize|@Secured|RolesAllowed|\[Authorize|IsAuthenticated|"
               r"HasPermission|requireAuth\w*|ensureAuth\w*|isAuthenticated|passport\.authenticate|verify_?jwt|"
               r"jwt\.(?:verify|decode)|check_?permission\w*|has_?permission\w*|current_user|get_current_user|"
               r"\bis_admin\b|\bisAdmin\b|req\.user\b|request\.user\b|Depends\(\s*\w*(?:auth|user|token)\w*|"
               r"\w*(?:authoriz|authoris|authenticat)\w*\(|requires?_?login\w*|ensure_?logged_?in|"
               r"\bdenyAll\b|verifyToken\w*\(|checkJwt|\bguard\w*\(|UseGuards|AuthGuard", None, flags=re.I),
]

WEIGHTS = {
    "entry:http": 5, "input:http": 3, "entry:cli": 2, "entry:message": 3,
    "sink:sql": 6, "sink:command": 6, "sink:eval": 6, "sink:deserialize": 6, "sink:html": 4,
    "sink:http-out": 3, "sink:redirect": 3, "sink:xml": 3, "sink:llm": 3, "sink:upload": 3,
    "sink:file": 2, "sink:db": 2, "auth": 0,
}
_COMMENT = ("#", "//", "/*", "*", "<!--", "--", ";")
_ROUTE_STR = re.compile(r"['\"`](/[^'\"`]*)['\"`]")
# A route registered to a named handler: http.HandleFunc("/x", search) / app.get("/x", listUsers)
_REGISTRATION = re.compile(
    r"\.(?:HandleFunc|Handle|get|post|put|delete|patch|all|GET|POST|PUT|DELETE|PATCH|Any|add_url_rule)\(\s*"
    r"['\"`](/[^'\"`]*)['\"`]\s*,\s*(?:view_func\s*=\s*)?([A-Za-z_][\w.]*)\s*[,)]"
)
_ID_PARAM = re.compile(r"<[^>]+>|/:\w+|\{[^}]+\}|\[[^\]]+\]")


def _lang_for(path: str) -> str | None:
    lang = language_of(path)
    if lang:
        return lang
    return "template" if os.path.splitext(path)[1].lower() in TEMPLATE_EXT else None


def analyze(path: str, text: str) -> list[dict]:
    """Return the risky 'spots' (functions) in one file."""
    lang = _lang_for(path)
    if not lang:
        return []
    lines = text.splitlines()
    rules = [r for r in RULES if r.langs is None or lang in r.langs]
    funcs = list_functions(lines, path) if lang != "template" else []
    by_name = {f.name: f for f in funcs}
    hits: list[tuple[int, str, str]] = []  # (line, tag, route)
    for n, line in enumerate(lines, 1):
        if len(line) > 500:
            continue
        s = line.strip()
        if not s or (s.startswith(_COMMENT) and not s.startswith("#[")):
            continue
        reg = _REGISTRATION.search(line)
        handler = by_name.get(reg.group(2).rsplit(".", 1)[-1]) if reg else None
        if handler:
            # The route belongs to the handler function, not to the code that registers it.
            hits.append((handler.start, "entry:http", reg.group(1)))
        for rule in rules:
            if handler and rule.tag == "entry:http":
                continue
            if rule.regex.search(line) and (rule.also is None or rule.also.search(line)):
                route = ""
                if rule.tag == "entry:http":
                    m = _ROUTE_STR.search(line)
                    route = m.group(1) if m else ""
                hits.append((n, rule.tag, route))
    if not hits:
        return []

    def owner_of(n: int):
        best = None
        for f in funcs:
            if f.deco_start <= n <= f.end and (best is None or (f.end - f.deco_start) < (best.end - best.deco_start)):
                best = f
        return best

    # A route registered inside a big setup function (app.get('/x', auth(), handler) in configureApp)
    # becomes its own one-line spot, so each route gets its own auth check instead of one giant blob.
    route_lines: dict[int, str] = {}
    for n, tag, route in hits:
        if tag != "entry:http":
            continue
        o = owner_of(n)
        if o and n > o.start and (o.end - o.deco_start) > 40:
            route_lines[n] = route
    spots: dict[tuple, dict] = {}
    for n, tag, route in hits:
        if n in route_lines:
            r = route_lines[n] or route
            spot = spots.setdefault(("route", n), {
                "func": f"route {r}" if r else f"route at line {n}", "start": n, "end": n, "tags": {}, "route": r,
            })
            spot["tags"][tag] = spot["tags"].get(tag, 0) + 1
            continue
        owner = owner_of(n)
        key = (owner.name, owner.start) if owner else ("(top level)", 0)
        spot = spots.setdefault(key, {
            "func": owner.name if owner else "(top level)",
            "start": owner.deco_start if owner else n,
            "end": owner.end if owner else n,
            "tags": {},
            "route": "",
        })
        spot["tags"][tag] = spot["tags"].get(tag, 0) + 1
        if route and (not spot["route"] or (owner and n == owner.start)):
            spot["route"] = route
        if not owner:
            spot["start"] = min(spot["start"], n)
            spot["end"] = max(spot["end"], n)
    for f in funcs:  # route handlers named like "GET /x handler" carry the route in their name
        key = (f.name, f.start)
        if key in spots and not spots[key]["route"] and f.name.endswith(" handler"):
            spots[key]["route"] = f.name.split(" ")[1]
    return list(spots.values())


def spot_score(spot: dict) -> float:
    tags = spot["tags"]
    base = sum(WEIGHTS.get(t, 1) for t in tags)
    base += sum(min(c - 1, 3) * 0.5 for t, c in tags.items() if t != "auth")
    has_entry = any(t.startswith(("entry:", "input:")) for t in tags)
    strong_sink = any(t.startswith("sink:") and WEIGHTS.get(t, 0) >= 3 for t in tags)
    if has_entry and strong_sink:
        base *= 1.6  # outside input and a dangerous action in the same function
    return base


def is_entry(spot: dict) -> bool:
    return any(t.startswith(("entry:", "input:")) for t in spot["tags"])


def logic_hints(spot: dict) -> tuple[float, list[str]]:
    """Extra score + hints for the logic bugs scanners can't see (missing auth, IDOR, admin actions)."""
    tags = spot["tags"]
    route = spot.get("route") or ""
    extra = 0.0
    hints: list[str] = []
    no_auth = "entry:http" in tags and "auth" not in tags
    if no_auth:
        extra += 5
        hints.append("NO AUTH CHECK SEEN")
    data_sink = any(t in tags for t in ("sink:db", "sink:sql", "sink:file"))
    if route and _ID_PARAM.search(route) and data_sink:
        extra += 12
        hints.append("loads a record by an id from the URL: check the user owns it (IDOR)")
    if "admin" in (route + " " + spot.get("func", "")).lower() and "entry:http" in tags:
        extra += 10 if no_auth else 2
        hints.append("admin action")
    return extra, hints
