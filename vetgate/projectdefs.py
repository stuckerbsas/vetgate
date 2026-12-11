"""Project-wide source lookups for the money rules (vetgate/money.py): "how is this method declared" and "does the
entity that owns this field carry a concurrency token", when the answer lives in another file of the project.

Same walk rules and bias as vetgate/projectfacts.py: no walk in the hook / `--diff` scope, without a path or outside a
git checkout; an overrun (too many files / bytes) or any read error answers "unknown" (None), and the callers then keep
their single-file behaviour. The walk runs once per project root, only when a rule has a candidate finding to judge.
"""
import os
import re
from pathlib import Path

from .globallimit import _is_link, project_root
from .projectfacts import SKIP_DIRS, walk_allowed

SOURCE_EXTS = {".cs": "csharp", ".js": "nodejs", ".mjs": "nodejs", ".cjs": "nodejs", ".ts": "nodejs",
               ".tsx": "nodejs", ".jsx": "nodejs", ".php": "php"}
MAX_FILES = 8000
MAX_TOTAL_BYTES = 120_000_000
MAX_BYTES = 600_000

_cache: dict[str, list[tuple[str, str, str]] | None] = {}


def _walk(root: Path) -> list[tuple[str, str, str]] | None:
    out, total = [], 0
    try:
        root_real = root.resolve()
    except OSError:
        return None
    stack, visited = [root_real], set()
    while stack:
        d = stack.pop()
        try:
            real = d.resolve()
            if real in visited or (real != root_real and root_real not in real.parents):
                continue
            visited.add(real)
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if _is_link(e):
                    continue
                if e.is_dir(follow_symlinks=False):
                    if e.name not in SKIP_DIRS and not e.name.startswith("."):
                        stack.append(Path(e.path))
                    continue
                lang = SOURCE_EXTS.get(Path(e.name).suffix.lower())
                if lang is None or e.name.lower().endswith((".min.js", ".d.ts")):
                    continue
                size = e.stat(follow_symlinks=False).st_size
                if size > MAX_BYTES:
                    continue
                total += size
                if len(out) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                    return None
                with open(e.path, encoding="utf-8", errors="ignore") as fh:
                    out.append((e.path, lang, fh.read()))
            except OSError:
                continue
    return out


def sources(path) -> list[tuple[str, str, str]] | None:
    """(file path, language, text) of every source file of the project around `path`; None: unknown."""
    if path is None or not walk_allowed():
        return None
    try:
        root = project_root(Path(path))
    except OSError:
        return None
    if not (root / ".git").exists():
        return None
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _walk(root)
    return _cache[key]


# ------------------------------------------------------------------ method declarations

_NOT_TYPE = {"new", "return", "await", "throw", "else", "yield", "case", "in", "is", "as", "var", "await", "typeof",
             "nameof", "sizeof", "using", "lock", "if", "while", "for", "foreach", "switch", "catch", "when", "and",
             "or", "not", "echo", "print", "const", "let"}


def _balanced(text: str, i: int, open_ch: str = "(", close_ch: str = ")") -> int:
    depth = 0
    for j in range(i, min(len(text), i + 20000)):
        c = text[j]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


def declarations(text: str, lang: str, name: str) -> list[tuple[str, str]]:
    """(parameter list, body) of each declaration of method / function `name` in one file. Body is "" for an interface
    / abstract member. A call (`x.name(`, `= name(`, `return name(`) is not a declaration."""
    out = []
    for m in re.finditer(r"(?<![\w$])" + re.escape(name) + r"\s*(?:<[^<>()]*>)?\s*\(", text):
        before = text[max(0, m.start() - 120):m.start()]
        line_before = before[before.rfind("\n") + 1:]
        if lang == "php":
            if not re.search(r"\bfunction\s+&?\s*$", line_before):
                continue
        elif lang == "csharp":
            bm = re.search(r"([\w\]>?)]+)\s+$", line_before)
            if not bm or bm.group(1) in _NOT_TYPE or line_before.rstrip().endswith("."):
                continue
        else:
            if not (re.search(r"\bfunction\s*\*?\s*$", line_before) or
                    re.fullmatch(r"\s*(?:(?:export|default|public|private|protected|static|async|override|readonly|"
                                 r"abstract)\s+)*", line_before)):
                continue
        open_p = text.find("(", m.end() - 1)
        close_p = _balanced(text, open_p)
        if close_p < 0:
            continue
        params = text[open_p + 1:close_p - 1]
        rest = text[close_p:close_p + 400]
        lead = re.match(r"\s*(?::\s*[^{;=]+?)?\s*(?:where\b[^{;]*)?(?P<c>[{;]|=>)", rest)
        if not lead:
            continue
        if lang == "nodejs" and not line_before.strip().startswith(("function", "export", "async", "public",
                                                                       "private", "protected", "static")) \
                and "function" not in line_before and lead.group("c") == ";" and ":" not in rest[:lead.start("c")]:
            continue  # `charge(x);` statement at a line start, not an interface member
        body = ""
        if lead.group("c") == "{":
            b0 = close_p + lead.start("c")
            b1 = _balanced(text, b0, "{", "}")
            body = text[b0:b1] if b1 > 0 else ""
        elif lead.group("c") == "=>":
            body = rest[lead.end("c"):lead.end("c") + 300]
        out.append((params, body))
    return out


def find_declarations(path, lang: str, name: str, same_file: str | None = None) -> list[tuple[str, str]]:
    """Declarations of `name` in the analyzed file (`same_file`) and, when the project walk is available, in every
    project file of the same language family."""
    out = declarations(same_file, lang, name) if same_file else []
    srcs = sources(path)
    if srcs:
        try:
            me = str(Path(path).resolve()).lower()
        except OSError:
            me = ""
        for p, plang, text in srcs:
            if plang != lang or name not in text:
                continue
            try:
                if str(Path(p).resolve()).lower() == me:
                    continue
            except OSError:
                continue
            out += declarations(text, lang, name)
    return out


# ------------------------------------------------------------------ concurrency tokens on entities

TOKEN_RE = re.compile(r"\[\s*Timestamp\s*\]|\[\s*ConcurrencyCheck\s*\]|\bIsRowVersion\s*\(|\bIsConcurrencyToken\s*\(|"
                      r"\bRowVersion\b|ORM\\Version|@(?:ORM\\)?Version\b|@VersionColumn\b|\bversion\s*:\s*true\b|"
                      r"optimisticConcurrency\s*:\s*true|\bxmin\b")


def field_has_token(path, field: str, owner: str = "") -> bool:
    """True when a project file declares a class named like the object (`account` -> `class CreditAccount`), the field
    `field` (a property / column / member) and a concurrency token (EF [Timestamp] / RowVersion / [ConcurrencyCheck] /
    IsConcurrencyToken, Doctrine Version, TypeORM @VersionColumn, Sequelize version: true, Mongoose
    optimisticConcurrency). Unknown: False (the rule keeps reporting)."""
    owner = owner.lstrip("$").split("->")[-1].split(".")[-1]
    if len(owner) < 3:
        return False
    srcs = sources(path)
    if not srcs:
        return False
    f = re.escape(field.lstrip("$"))
    decl = re.compile(rf"(?i)\b{f}\s*\{{\s*get|\${f}\b\s*[;=]|(?<![\w.$]){f}\s*[!?]?\s*:\s*[\w\[{{<]|"
                      rf"['\"]{f}['\"]\s*(?::|=>)")
    cls = re.compile(rf"(?i)\b(?:class|record|interface|model)\s+\w*{re.escape(owner)}\w*")
    for _, _, text in srcs:
        if field.lstrip("$").lower() not in text.lower():
            continue
        if TOKEN_RE.search(text) and decl.search(text) and cls.search(text):
            return True
    return False
