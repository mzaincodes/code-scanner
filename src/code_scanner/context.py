"""Find the function around a line and build short, safe code snippets.

This is deliberately simple (regex + indentation / brace counting) so it works for many
languages with no extra dependencies. It is used to label findings ("in get_user()") and to
show the AI only the code that matters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .files import language_of
from .redact import is_pem_body, redact_aggressive, redact_line

_NOT_NAMES = {
    "if", "for", "while", "switch", "catch", "return", "else", "do", "try", "new", "sizeof",
    "with", "elif", "except", "function", "await", "typeof", "delete", "throw", "case", "using",
    "lock", "foreach", "synchronized", "match", "super", "this",
}

_PY_DEF = re.compile(r"^(\s*)(?:async\s+)?(def|class)\s+(\w+)")
_RB_DEF = re.compile(r"^(\s*)def\s+(?:self\.)?([\w?!=]+)")
_ROUTE = re.compile(
    r"\b(?:app|router|server|api|fastify|route|r|e|g|group|v1|mux)\.(get|post|put|delete|patch|all|options|head|"
    r"GET|POST|PUT|DELETE|PATCH|Any|HandleFunc|Handle)\(\s*['\"`]([^'\"`]+)"
)
_BRACE_SIGS = {
    "javascript": [
        re.compile(r"\bfunction\s*\*?\s*(\w+)\s*\("),
        re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::\s*[^=]+)?=>|\w+\s*=>)"),
        re.compile(r"^\s*(\w+)\s*:\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)"),
        re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+|static\s+|public\s+|private\s+|protected\s+|get\s+|set\s+)*(\w+)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{\s*$"),
    ],
    "java": [
        re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|override|async|virtual|open|suspend|native)\s+)*[\w<>\[\],.?]+\s+(\w+)\s*\([^;]*$"),
        re.compile(r"\bfun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?(\w+)\s*\("),
        re.compile(r"\bfunc\s+(\w+)\s*[(<]"),
        re.compile(r"\bdef\s+(\w+)"),
    ],
    "go": [re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*[(\[]")],
    "rust": [re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"\w+\"\s+)?fn\s+(\w+)")],
    "php": [re.compile(r"\bfunction\s+&?\s*(\w+)\s*\(")],
    "c": [re.compile(r"^[A-Za-z_][\w\s\*&:<>,~]*?\b(\w+)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$")],
}
_FAMILY = {
    "javascript": "javascript", "typescript": "javascript",
    "java": "java", "kotlin": "java", "scala": "java", "csharp": "java", "swift": "java", "dart": "java",
    "go": "go", "rust": "rust", "php": "php", "c": "c", "cpp": "c",
}


@dataclass
class Func:
    name: str
    start: int  # 1-based line of the signature
    end: int  # 1-based last line
    deco_start: int  # first decorator / annotation line (== start if none)


def read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _decorator_start(lines: list[str], start: int) -> int:
    i = start - 1  # index of signature line
    while i - 1 >= 0 and lines[i - 1].strip().startswith(("@", "#[", "[")) and not lines[i - 1].strip().startswith("[]"):
        i -= 1
    return i + 1


def _python_funcs(lines: list[str]) -> list[Func]:
    out: list[Func] = []
    for i, line in enumerate(lines):
        m = _PY_DEF.match(line)
        if not m or m.group(2) == "class":
            continue
        indent = len(m.group(1).expandtabs())
        end = i + 1
        j = i + 1
        # skip a multi-line signature
        while j < len(lines) and not lines[j - 1].rstrip().endswith(":") and j - i < 20:
            j += 1
        for k in range(j, len(lines)):
            s = lines[k]
            if not s.strip() or s.strip().startswith("#"):
                continue
            if len(s.expandtabs()) - len(s.expandtabs().lstrip()) <= indent:
                break
            end = k + 1
        out.append(Func(m.group(3), i + 1, max(end, i + 1), _decorator_start(lines, i + 1)))
    return out


def _ruby_funcs(lines: list[str]) -> list[Func]:
    out: list[Func] = []
    for i, line in enumerate(lines):
        m = _RB_DEF.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        end = i + 1
        for k in range(i + 1, min(len(lines), i + 500)):
            s = lines[k]
            if re.match(r"^\s*end\b", s) and len(s) - len(s.lstrip()) == indent:
                end = k + 1
                break
        out.append(Func(m.group(2), i + 1, end, i + 1))
    return out


def _brace_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen = False
    for k in range(start_idx, min(len(lines), start_idx + 2000)):
        s = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "", lines[k])  # drop simple string literals
        s = re.sub(r"//.*$", "", s)
        for ch in s:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
                if seen and depth <= 0:
                    return k + 1
        if not seen and k - start_idx >= 4:
            return start_idx + 1  # no body found nearby (declaration only / one-liner)
    return start_idx + 1


def _brace_funcs(lines: list[str], family: str) -> list[Func]:
    sigs = _BRACE_SIGS.get(family, [])
    out: list[Func] = []
    for i, line in enumerate(lines):
        if len(line) > 400:
            continue
        name = None
        rm = _ROUTE.search(line)
        if rm:
            name = f"{rm.group(1).upper()} {rm.group(2)} handler"
        else:
            for sig in sigs:
                m = sig.search(line)
                if m and m.group(1) not in _NOT_NAMES:
                    name = m.group(1)
                    break
        if not name:
            continue
        end = _brace_end(lines, i)
        out.append(Func(name, i + 1, max(end, i + 1), _decorator_start(lines, i + 1)))
    return out


def list_functions(lines: list[str], path: str) -> list[Func]:
    lang = language_of(path)
    if lang == "python":
        return _python_funcs(lines)
    if lang == "ruby":
        return _ruby_funcs(lines)
    family = _FAMILY.get(lang or "")
    if family:
        return _brace_funcs(lines, family)
    return []


def enclosing(funcs: list[Func], line: int) -> Func | None:
    """Innermost function whose range (including decorators) contains the line."""
    best = None
    for f in funcs:
        if f.deco_start <= line <= f.end and (best is None or (f.end - f.deco_start) < (best.end - best.deco_start)):
            best = f
    return best


class FileCache:
    """Reads each file once per request and remembers its functions."""

    def __init__(self, root: Path):
        self.root = root
        self._lines: dict[str, list[str]] = {}
        self._funcs: dict[str, list[Func]] = {}

    def lines(self, rel: str) -> list[str]:
        if rel not in self._lines:
            full = (self.root / rel).resolve()
            try:
                full.relative_to(self.root.resolve())
            except ValueError:
                self._lines[rel] = []  # never read outside the project
            else:
                self._lines[rel] = read_lines(full)
        return self._lines[rel]

    def funcs(self, rel: str) -> list[Func]:
        if rel not in self._funcs:
            self._funcs[rel] = list_functions(self.lines(rel), rel)
        return self._funcs[rel]

    def function_at(self, rel: str, line: int) -> Func | None:
        if not rel or line <= 0:
            return None
        return enclosing(self.funcs(rel), line)

    def line(self, rel: str, line: int) -> str:
        lines = self.lines(rel)
        return lines[line - 1] if 0 < line <= len(lines) else ""


def snippet(
    cache: FileCache,
    rel: str,
    start: int,
    end: int,
    flagged: tuple[int, int],
    secret: bool = False,
    max_line_len: int = 180,
) -> str:
    """Numbered code lines with the flagged lines marked. Secrets are masked."""
    lines = cache.lines(rel)
    if not lines:
        return "(file not readable)"
    start = max(1, start)
    end = min(len(lines), max(end, start))
    width = len(str(end))
    out = []
    in_pem = False
    for n in range(start, end + 1):
        text = lines[n - 1].rstrip()
        is_flagged = flagged[0] <= n <= max(flagged)
        if "PRIVATE KEY-----" in text:
            in_pem = "BEGIN" in text
        elif in_pem or (secret and is_pem_body(text)):
            text = "[private key data hidden]"
        if text != "[private key data hidden]":
            text = redact_aggressive(text) if (secret and is_flagged) else redact_line(text)
        if len(text) > max_line_len:
            text = text[: max_line_len - 1] + "…"
        mark = "  ◄" if is_flagged else ""
        out.append(f"{n:>{width}} | {text}{mark}")
    return "\n".join(out)
