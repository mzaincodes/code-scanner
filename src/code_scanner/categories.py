"""Turn each engine's rule names and CWE numbers into one shared set of plain category names."""

from __future__ import annotations

import re

CWE_CATEGORY: dict[str, str] = {
    "89": "sql-injection", "564": "sql-injection",
    "78": "command-injection", "77": "command-injection", "88": "command-injection",
    "94": "code-injection", "95": "code-injection", "96": "code-injection",
    "1336": "template-injection",
    "79": "xss", "80": "xss", "83": "xss", "116": "xss",
    "22": "path-traversal", "23": "path-traversal", "36": "path-traversal", "73": "path-traversal",
    "918": "ssrf",
    "502": "insecure-deserialization",
    "798": "hardcoded-secret", "259": "hardcoded-secret", "321": "hardcoded-secret", "522": "hardcoded-secret",
    "312": "cleartext-storage", "256": "cleartext-storage",
    "327": "weak-crypto", "328": "weak-crypto", "326": "weak-crypto", "780": "weak-crypto",
    "916": "weak-password-hash", "759": "weak-password-hash", "760": "weak-password-hash",
    "330": "weak-random", "338": "weak-random",
    "611": "xxe", "776": "xxe",
    "601": "open-redirect",
    "352": "csrf",
    "295": "tls-verification-disabled", "297": "tls-verification-disabled",
    "319": "cleartext-transport",
    "614": "insecure-cookie", "1004": "insecure-cookie", "1275": "insecure-cookie",
    "347": "jwt-verification",
    "287": "broken-authentication", "306": "missing-authentication",
    "862": "missing-authorization", "863": "broken-access-control", "284": "broken-access-control",
    "285": "broken-access-control", "639": "idor",
    "943": "nosql-injection", "90": "ldap-injection", "643": "xpath-injection", "917": "expression-injection",
    "117": "log-injection", "93": "crlf-injection", "113": "crlf-injection",
    "1333": "redos", "400": "resource-exhaustion", "770": "resource-exhaustion",
    "915": "mass-assignment", "1321": "prototype-pollution",
    "434": "unrestricted-upload",
    "489": "debug-enabled", "215": "debug-enabled", "11": "debug-enabled",
    "200": "information-exposure", "209": "information-exposure", "497": "information-exposure",
    "532": "sensitive-data-in-logs",
    "942": "cors-misconfiguration",
    "676": "dangerous-function", "120": "buffer-overflow", "787": "buffer-overflow", "119": "buffer-overflow",
    "134": "format-string",
    "250": "excessive-privilege", "269": "excessive-privilege",
    "732": "insecure-permissions", "276": "insecure-permissions",
    "377": "insecure-temp-file", "379": "insecure-temp-file",
    "1021": "clickjacking", "693": "missing-security-header",
    "829": "untrusted-inclusion", "494": "untrusted-download",
    "605": "bind-all-interfaces", "703": "unhandled-error", "754": "unhandled-error", "390": "unhandled-error",
    "1188": "insecure-default", "16": "insecure-config", "668": "resource-exposure",
}

# Fallback when an engine gives no CWE: look for words in the rule name / message.
_KEYWORDS: list[tuple[str, str]] = [
    (r"nosql", "nosql-injection"),
    (r"sqli|sql[-_ ]?injection|tainted-sql|formatted-sql|sql-string|raw-query|\bsql\b", "sql-injection"),
    (r"command[-_ ]?injection|subprocess|shell[-_]?true|os-system|child[-_]process|dangerous-exec|exec-cmd", "command-injection"),
    (r"\beval\b|code[-_ ]?injection|exec-use|dangerous-eval|new-function", "code-injection"),
    (r"template[-_ ]?injection|ssti|render-template-string", "template-injection"),
    (r"xss|cross[-_ ]?site[-_ ]?scripting|innerhtml|dangerouslysetinnerhtml|mark-safe|unescaped", "xss"),
    (r"path[-_ ]?traversal|directory[-_ ]?traversal|path-injection", "path-traversal"),
    (r"ssrf|server[-_ ]?side[-_ ]?request", "ssrf"),
    (r"deserializ|pickle|marshal|yaml[-_.]?load|unsafe[-_]?load|objectinputstream", "insecure-deserialization"),
    (r"secret|password|passwd|api[-_ ]?key|token|credential|private[-_ ]?key", "hardcoded-secret"),
    (r"md5|sha1|weak[-_ ]?hash|weak[-_ ]?cipher|\bdes\b|\becb\b|insecure[-_ ]?cipher|rc4", "weak-crypto"),
    (r"random", "weak-random"),
    (r"xxe|xml[-_ ]?external|defusedxml", "xxe"),
    (r"open[-_ ]?redirect|unvalidated[-_ ]?redirect", "open-redirect"),
    (r"csrf", "csrf"),
    (r"verify[-_ ]?false|insecure[-_ ]?skip[-_ ]?verify|cert[-_ ]?validation|ssl[-_ ]?verif|tls", "tls-verification-disabled"),
    (r"jwt", "jwt-verification"),
    (r"cors", "cors-misconfiguration"),
    (r"debug", "debug-enabled"),
    (r"cookie", "insecure-cookie"),
    (r"redos|regex", "redos"),
    (r"prototype[-_ ]?pollution", "prototype-pollution"),
    (r"mass[-_ ]?assignment", "mass-assignment"),
]

ADVICE: dict[str, str] = {
    "sql-injection": "Never build SQL by joining strings. Pass user values as query parameters (placeholders) or use the ORM's safe query methods.",
    "nosql-injection": "Don't pass raw user objects into database queries. Validate types and use the driver's safe operators.",
    "command-injection": "Don't run shell commands built from user input. Pass arguments as a list without shell=True, or use an allow-list of commands.",
    "code-injection": "Never eval/exec data that a user (or an AI model) can influence. Parse it into a fixed set of allowed actions instead.",
    "template-injection": "Don't build templates from user input. Pass user data as template variables only.",
    "xss": "Escape user data before putting it into HTML. Avoid innerHTML / |safe / dangerouslySetInnerHTML with user data.",
    "path-traversal": "Don't build file paths from user input. Resolve the path and check it stays inside the allowed folder.",
    "ssrf": "Don't fetch URLs a user controls. Allow-list the hosts you call and block internal addresses.",
    "insecure-deserialization": "Never unpickle / unserialize untrusted data. Use a safe format like JSON (or yaml.safe_load).",
    "hardcoded-secret": "Remove the secret from the code, rotate it (assume it's leaked), and load it from an environment variable or a secret manager.",
    "weak-crypto": "Use modern algorithms (SHA-256+, AES-GCM). Don't use MD5, SHA1, DES or ECB mode for security.",
    "weak-password-hash": "Hash passwords with bcrypt, scrypt or argon2, never with plain or fast hashes.",
    "weak-random": "Use a cryptographically secure random generator (e.g. Python's secrets module) for tokens and keys.",
    "xxe": "Disable external entities in the XML parser (e.g. use defusedxml in Python).",
    "open-redirect": "Only redirect to relative paths or an allow-list of known URLs.",
    "csrf": "Enable CSRF protection for state-changing requests.",
    "tls-verification-disabled": "Keep TLS certificate checking on. Never use verify=False / InsecureSkipVerify in production.",
    "jwt-verification": "Always verify JWT signatures and pin the allowed algorithms. Never accept 'none'.",
    "cors-misconfiguration": "Don't allow every origin ('*'), especially together with credentials. List the allowed origins.",
    "debug-enabled": "Turn debug mode off in production. It can leak secrets and allow code execution.",
    "insecure-cookie": "Set Secure, HttpOnly and SameSite on session cookies.",
    "vulnerable-dependency": "Upgrade the library to a fixed version (see above), then re-run your tests.",
    "iac-misconfig": "Change the setting as described. Prefer least privilege, encryption on, and nothing public by default.",
    "sensitive-file": "Remove the file from the project (and from git history if committed), rotate anything inside it, and add it to .gitignore.",
    "missing-authorization": "Check that the current user is allowed to access this specific object/action.",
    "broken-access-control": "Check that the current user is allowed to access this specific object/action.",
    "idor": "Check that the object belongs to the current user before returning or changing it.",
    "prototype-pollution": "Don't merge user objects into other objects without blocking __proto__ / constructor keys.",
    "redos": "Avoid regexes with nested repetition on user input, or add input length limits.",
    "information-exposure": "Don't return stack traces or internal details to users.",
    "excessive-privilege": "Run with the least privilege needed (non-root user, minimal permissions).",
}


def normalize_cwe(values) -> list[str]:
    """Turn ['CWE-89: Improper ...'] / [89] / 'CWE-89' into ['CWE-89']."""
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        values = [values]
    out: list[str] = []
    for v in values:
        m = re.search(r"(\d+)", str(v))
        if m:
            cwe = f"CWE-{int(m.group(1))}"
            if cwe not in out:
                out.append(cwe)
    return out


def category_for(cwes: list[str], *texts: str) -> str:
    for cwe in cwes:
        cat = CWE_CATEGORY.get(cwe.split("-")[-1])
        if cat:
            return cat
    blob = " ".join(t for t in texts if t).lower()
    for pattern, cat in _KEYWORDS:
        if re.search(pattern, blob):
            return cat
    # Last resort: the last part of the rule id, cleaned up.
    for t in texts:
        if t:
            slug = re.split(r"[./:]", t.strip())[-1].lower()
            slug = re.sub(r"[^a-z0-9]+", "-", slug).strip("-")
            if slug:
                return slug[:40]
    return "security-issue"


def advice_for(category: str) -> str:
    return ADVICE.get(category, "")


def short_title(text: str, limit: int = 110) -> str:
    """First sentence of a message, on one line, trimmed."""
    t = " ".join((text or "").split())
    m = re.match(r"(.+?[.!?])(\s|$)", t)
    if m and len(m.group(1)) >= 20:
        t = m.group(1)
    return t if len(t) <= limit else t[: limit - 1].rstrip() + "…"
