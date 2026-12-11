"""Cross-file taint for C#: the C# pack's provider for `vetgate/crossfile.py`.

C# files do not import each other: a call is resolved by TYPE. One bounded walk of the project (cached per root) gives
an index of type declarations (class / interface / record / struct, base lists, extension-method files). A call
`recv.Method(args)` whose receiver has a declared type found in the index (a constructor-injected field typed by an
interface -> its implementers, a static class, a base class, an extension method, a message handler found by the
request type in its generic base list) is bound to the methods it can reach.

* Summaries (`Provider`): per method of a project file, what its return value carries and which parameters it
  validates (both read from the file's own TaintAnalyzer: `returns_param`, `returns_source`, `_validator_params`),
  and which parameters reach which sink (the existing security rules run over the file with every parameter seeded with
  a marker origin `@@P<method>:<i>@@`; a finding whose origin holds a marker is a sink reached from that parameter).
  There is no second taint engine.
* `XFile`: what the file being analyzed asks. `call_value()` (value of a call to a method of another file),
  `validators()` (a boolean / throwing validator declared elsewhere), `rule()` (a call that passes request data into a
  parameter that reaches a sink in the callee file: reported at the sink line of that file).
* `review()`: the single-file SQL rule assumes every text parameter of a public method may be input. With the project
  walk the callers are known: when at least one resolves and none passes request data, the finding drops to low.

Every failure (unreadable file, parse error, depth, cycle, any exception) answers "no summary": single-file behaviour.
"""
from __future__ import annotations

import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from ... import crossfile as cf
from ...crossfile import Carrier, Export, FileSummary, FnSummary, ReturnFlow, SinkFlow
from . import common
from .common import (CLASS_LIKE, FUNCTION_LIKE, NOT_RESOLVED, SAFE_TYPE_RE, XF_STATE, TaintAnalyzer, call_arguments,
                     cs_parser, enclosing, iter_nodes, line_of, make_finding, node_text, type_core)

MARK_RE = re.compile(r"@@P(\d+):(\d+)@@")
STAT_TTL = 20.0                 # seconds a file stat / summary lookup is reused (a scan does not edit the files it reads)
MAX_SUMMARY_BYTES = 200_000     # a callee file bigger than this is not resolved at all (generated / god classes)
MAX_SINK_BYTES = 120_000        # marker analysis of a callee file bigger than this is skipped
MAX_NESTED_SINK_BYTES = 40_000  # ... and bigger than this when it is already two files deep in a chain
RULE_KINDS = {"SQL_INJ": "sql", "CMD_INJ": "cmd", "PATH_TRAVERSAL": "path", "SSRF": "ssrf", "OPEN_REDIRECT": "redirect",
              "XSS_RAW_HTML": "xss", "CODE_INJECTION": "code", "NOSQL_INJ": "nosql", "LDAP_INJ": "ldap",
              "XPATH_INJ": "xpath", "INSECURE_DESERIALIZATION": "deser", "REGEX_INJECTION": "regex"}
ENGINE_KINDS = ("path", "redirect", "ssrf", "xss", "ldap", "regex")  # the sink classes TaintAnalyzer.sink_kind knows
LEADING_KINDS = {"ssrf", "redirect"}
SKIP_DIRS = {"bin", "obj", "node_modules", ".git", ".vs", ".idea", "packages", "wwwroot", "dist", "build", "TestResults"}
MAX_INDEX_FILES = 30_000
MAX_TARGETS = 8
MAX_REVIEW_FILES = 14
MAX_LIVE = 150

TYPE_RE = re.compile(r"(?m)^[ \t]*(?:\[[^\]\n]*\][ \t]*)*((?:(?:public|internal|protected|private|static|abstract|sealed|"
                     r"partial|unsafe|readonly|file|new)[ \t]+)*)(class|interface|record[ \t]+struct|record[ \t]+class|record|"
                     r"struct)[ \t]+([A-Za-z_]\w*)")
EXT_RE = re.compile(r"\(\s*this\s+[\w<>\[\],.?]+\s+\w+")
EXT_NAME_RE = re.compile(r"static\s+[\w<>\[\],.?\s]+?\s+(\w+)\s*(?:<[^>()]*>)?\s*\(\s*this\s")
CALL_NAME_RE = re.compile(r"\b([A-Za-z_]\w*)\s*[(<]|\bnew\s+([A-Za-z_]\w*)")
CONST_RE = re.compile(r"(?:const|static\s+readonly)\s+string\s+(\w+)\s*=\s*@?\"([^\"\n]*)\"")
ITEMS_WRITE_RE = re.compile(r"Items\s*\[[^\]\n]+\]\s*=[^=]|Items\s*\.\s*(?:Add|TryAdd)\s*\(")
REQ_TEXT_RE = re.compile(r"Items\b|Request|HttpContext|\[From(?:Query|Route|Form|Header|Body)|Query\b|Headers\b|Cookies\b|RouteValues|Form\b")
GENERIC_ARGS_RE = re.compile(r"<(.*)>\s*$", re.S)
TYPE_ALIASES = {"String": "string", "Int32": "int", "Int64": "long", "Boolean": "bool"}


# ---------------------------------------------------------------------------------------------------------------
# project index (regex over raw text, no parsing)
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class TypeEntry:
    name: str
    path: str
    kind: str                      # class / interface / record / struct
    bases: list[str]               # core names of the base list
    base_args: list[str]           # core names of the generic arguments inside the base list
    static: bool = False
    partial: bool = False


def _split_top(text: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth <= 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def _header(text: str, pos: int) -> str:
    depth = 0
    stop = min(len(text), pos + 900)
    for i in range(pos, stop):
        c = text[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth <= 0 and c in "{;":
            return text[pos:i]
    return text[pos:stop]


def _bases_of(header: str) -> tuple[list[str], list[str]]:
    header = re.split(r"\bwhere\b", header)[0]
    depth, start = 0, None
    for i, c in enumerate(header):
        if c in "<([":
            depth += 1
        elif c in ">)]":
            depth -= 1
        elif c == ":" and depth <= 0:
            start = i + 1
            break
    if start is None:
        return [], []
    bases, args = [], []
    for part in _split_top(header[start:]):
        bases.append(type_core(part))
        m = GENERIC_ARGS_RE.search(part)
        if m:
            args += [type_core(a) for a in _split_top(m.group(1))]
    return bases, args


def _common_len(a: str, b: str) -> int:
    n = 0
    for x, y in zip(Path(a).parent.parts, Path(b).parent.parts):
        if x != y:
            break
        n += 1
    return n


class ProjectIndex:
    def __init__(self, root: str):
        self.root = root
        self.types: dict[str, list[TypeEntry]] = {}
        self.derived: dict[str, list[TypeEntry]] = {}   # base name -> types that list it
        self.by_arg: dict[str, list[TypeEntry]] = {}    # generic argument of a base -> types
        self.ext_files: list[str] = []
        self.ext_names: set[str] = set()
        self.consts: dict[str, set[str]] = {}            # string constant name -> values
        self.items_files: list[str] = []                 # files that store something in HttpContext.Items
        self.files: list[str] = []
        self._calls: dict[str, list[str]] | None = None
        self._walk()

    def _walk(self) -> None:
        stack = [self.root]
        seen: set[str] = set()
        while stack and len(self.files) < MAX_INDEX_FILES:
            d = stack.pop()
            try:
                real = os.path.realpath(d)
                if real in seen:
                    continue
                seen.add(real)
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if e.name not in SKIP_DIRS and not (e.name.startswith(".") and e.name != ".platform"):
                                stack.append(e.path)
                        elif e.name.endswith(".cs") and e.stat(follow_symlinks=False).st_size <= cf.MAX_FILE_BYTES:
                            self._read(e.path)
                    except OSError:
                        continue

    def _read(self, path: str) -> None:
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            return
        self.files.append(path)
        if "Items" in text and ITEMS_WRITE_RE.search(text):
            self.items_files.append(path)
        if "const " in text or "readonly" in text:
            for nm, val in CONST_RE.findall(text):
                self.consts.setdefault(nm, set()).add(val)
        if "class" not in text and "interface" not in text and "record" not in text and "struct" not in text:
            return
        for m in TYPE_RE.finditer(text):
            mods, kw, name = m.group(1), m.group(2), m.group(3)
            kind = "record" if kw.startswith("record") else kw
            bases, args = _bases_of(_header(text, m.end()))
            te = TypeEntry(name, path, kind, bases, args, "static" in mods, "partial" in mods)
            self.types.setdefault(name, []).append(te)
            for b in bases:
                self.derived.setdefault(b, []).append(te)
            for a in args:
                self.by_arg.setdefault(a, []).append(te)
        if "this" in text and EXT_RE.search(text):
            self.ext_files.append(path)
            self.ext_names.update(EXT_NAME_RE.findall(text))

    def lookup(self, name: str, near: str) -> list[TypeEntry]:
        """Declarations of a type name; with several (same name in several projects) the ones closest to `near`."""
        es = self.types.get(name, [])
        if len(es) <= 1:
            return es
        best = max(_common_len(e.path, near) for e in es)
        return [e for e in es if _common_len(e.path, near) == best]

    def callers_of(self, name: str) -> list[str]:
        """Files that contain a call-looking `name(`: built on first use (second pass over the files)."""
        if self._calls is None:
            calls: dict[str, list[str]] = {}
            for p in self.files:
                try:
                    with open(p, encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                except OSError:
                    continue
                for n in {x for pair in CALL_NAME_RE.findall(text) for x in pair if x}:
                    calls.setdefault(n, []).append(p)
            self._calls = calls
        return self._calls.get(name, [])


_INDEX: dict[str, ProjectIndex | None] = {}


def index_for(root: str) -> ProjectIndex | None:
    if root not in _INDEX:
        if len(_INDEX) > 20:
            _INDEX.clear()
        try:
            idx = ProjectIndex(root)
            _INDEX[root] = idx if len(idx.files) > 1 else None
        except Exception:  # noqa: BLE001
            _INDEX[root] = None
    return _INDEX[root]


# ---------------------------------------------------------------------------------------------------------------
# per-file facts (parsed on demand)
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class MethodInfo:
    name: str
    cls: str
    key: str
    sb: int
    line: int
    params: list[tuple[str, str, bool]]    # (type text, name, optional / params-array)
    has_body: bool
    private: bool
    static: bool
    ext: bool


@dataclass
class ClassInfo:
    name: str
    kind: str
    bases: list[str]
    methods: dict[str, list[MethodInfo]] = field(default_factory=dict)


@dataclass
class CsFile:
    classes: dict[str, list[ClassInfo]] = field(default_factory=dict)
    by_sb: dict[int, str] = field(default_factory=dict)


@contextmanager
def active(xf):
    saved = XF_STATE["active"]
    XF_STATE["active"] = xf
    try:
        yield
    finally:
        XF_STATE["active"] = saved


class Live:
    """A parsed file kept for lazy work (return / validator probing, marker runs)."""

    def __init__(self, path: Path, source: bytes, root):
        self.path, self.src, self.root = path, source, root
        self.sig = cf._sig(path)
        self.xf = XFile(path, root, source)
        with active(self.xf):
            self.an = TaintAnalyzer(root, source)
        self.nodes: dict[int, object] = {}
        self._marker: tuple | None = None
        self._items: list | None = None
        self._invs: dict[str, list] = {}
        text = source.decode("utf-8", "ignore")
        self.has_request = bool(common.REQUEST_SOURCE_RE.search(text) or REQ_TEXT_RE.search(text))

    def node(self, sb: int):
        if not self.nodes:
            for ms in self.an.methods.values():
                for m in ms:
                    self.nodes[m.start_byte] = m
        return self.nodes.get(sb)

    def marker_analyzer(self):
        """(XFile, TaintAnalyzer) with every reachable parameter of the file seeded with a marker."""
        if self._marker is None:
            mx = XFile(self.path, self.root, self.src, marker=True)
            with active(mx):
                an = TaintAnalyzer(self.root, self.src)
            self._marker = (mx, an)
        return self._marker

    def item_writes(self, xf: "XFile") -> list:
        """[(keys, origin)] for every `X.Items[key] = value` / `X.Items.Add(key, value)` of the file; origin None when the value is not request data."""
        if self._items is None:
            out = []
            an = self.an
            for n in iter_nodes(self.root):
                key = val = None
                if n.type == "assignment_expression":
                    left, val = n.child_by_field_name("left"), n.child_by_field_name("right")
                    if left is not None and left.type == "element_access_expression" and is_http_items(
                            an, left.child_by_field_name("expression")):
                        key = _bracket_arg(left)
                elif n.type == "invocation_expression":
                    fn = n.child_by_field_name("function")
                    args = call_arguments(n)
                    if (fn is not None and fn.type == "member_access_expression" and len(args) == 2
                            and node_text(fn.child_by_field_name("name"), self.src) in {"Add", "TryAdd"}
                            and is_http_items(an, fn.child_by_field_name("expression"))):
                        key, val = args
                if key is None or val is None:
                    continue
                scope = an.scope_of(n)
                origin = an.expr_taint(val, an.tainted(scope)) if scope is not None else None
                out.append((xf.item_keys(an, key), origin, line_of(n)))
            self._items = out
        return self._items

    def invocations(self, name: str | None) -> list:
        """Calls of a method called `name`; every call of the file when `name` is None."""
        got = self._invs.get(name)
        if got is None:
            got = self._invs[name] = [n for n in iter_nodes(self.root) if n.type == "invocation_expression"
                                      and (name is None or (self.an._call_parts(n) or ("",))[0] == name)]
        return got


_LIVE: dict[str, Live] = {}
_CARRIED: dict[tuple, dict | None] = {}
_MEMBER_SAFE: dict[tuple, bool] = {}
_SIGS: dict[str, tuple] = {}
_SUMMARIES: dict[tuple, tuple] = {}
_RELS: dict[tuple, str] = {}


# Work budget: the lazy stages (return summaries, marker analysis of callee files) cost far more than the single-file scan
# on a repository of large service classes. Their total wall time per project is capped; once it is used up a call that
# would need more is left to the engine's own reading (unresolved, never taken for clean) and sinks of callee files not
# yet computed are not reported. Small projects (and every test / fixture / practice case) never get near it.
BUDGET_SECONDS = float(os.environ.get("VETGATE_XFILE_BUDGET", "3"))
_SPENT: dict[str, float] = {}
_NEST = [0]
_STARTED: dict[str, float] = {}
BUDGET_SHARE = 0.08


def _over_budget(root: str) -> bool:
    """The lazy stages may use at most BUDGET_SHARE of the time since the first one ran for this project (and at least
    BUDGET_SECONDS), so the cost stays a bounded fraction of the scan whatever the size of the repository."""
    now = time.monotonic()
    t0 = _STARTED.setdefault(root, now)
    return _SPENT.get(root, 0.0) > max(BUDGET_SECONDS, BUDGET_SHARE * (now - t0))


@contextmanager
def _timed(root: str):
    outer = _NEST[0] == 0
    _NEST[0] += 1
    t = time.monotonic()
    try:
        yield
    finally:
        _NEST[0] -= 1
        if outer:
            _SPENT[root] = _SPENT.get(root, 0.0) + time.monotonic() - t


def _ready(fsum) -> bool:
    if fsum.lazy is None:
        return True
    root = getattr(fsum, "_root", None)
    if root is None:
        return False
    if _over_budget(root):
        return False
    with _timed(root):
        fsum.ensure()
    return True


def live_of(path: Path, source: bytes | None = None) -> Live | None:
    key = str(path)
    now = time.monotonic()
    got = _SIGS.get(key)
    if got is not None and now - got[0] < STAT_TTL:  # a scan does not touch the files it reads: stat each once per STAT_TTL
        sig = got[1]
    else:
        sig = cf._sig(path)
        _SIGS[key] = (now, sig)
    hit = _LIVE.get(key)
    if hit is not None and hit.sig == sig:
        _LIVE[key] = _LIVE.pop(key)  # most recently used goes last
        return hit
    try:
        if source is None:
            source = path.read_bytes()
        root = cs_parser.parse(source).root_node
        lv = Live(path, source, root)
    except Exception:  # noqa: BLE001
        return None
    if len(_LIVE) >= MAX_LIVE:
        _LIVE.pop(next(iter(_LIVE)))
    _LIVE[key] = lv
    return lv


def is_http_items(an: TaintAnalyzer, recv) -> bool:
    """`<HttpContext>.Items`: the owner is the HttpContext itself (a property, a parameter, `x.HttpContext`)."""
    if recv is None:
        return False
    txt = node_text(recv, an.src).replace(" ", "")
    if not (txt == "Items" or txt.endswith(".Items")):
        return False
    owner = recv.child_by_field_name("expression") if recv.type == "member_access_expression" else (
        recv.child_by_field_name("condition") if recv.type == "conditional_access_expression" else None)  # ctx?.Items
    if owner is None:
        return txt == "Items" and an.class_of(recv) is not None  # a bare `Items` inside a class that is not known: not judged
    otxt = node_text(owner, an.src).replace(" ", "")
    return otxt.split(".")[-1] == "HttpContext" or (an.expr_type(owner, recv) or "") == "HttpContext"


def _bracket_arg(expr):
    """The index expression of `x[key]`."""
    bl = next((c for c in expr.children if c.type == "bracketed_argument_list"), None)
    arg = next((c for c in bl.children if c.type == "argument"), None) if bl is not None else None
    return next((c for c in arg.children if c.is_named), None) if arg is not None else None


def _modifiers(m, src: bytes) -> set[str]:
    return {node_text(c, src) for c in m.children if c.type == "modifier"}


def _param_infos(an: TaintAnalyzer, m) -> list[tuple[str, str, bool]]:
    out = []
    plist = m.child_by_field_name("parameters") or next((c for c in m.children if c.type == "parameter_list"), None)
    variadic = plist is not None and "params " in node_text(plist, an.src)
    for p in an._params(m):
        pt, pn = p.child_by_field_name("type"), p.child_by_field_name("name")
        txt = "".join(c.text.decode("utf-8", "ignore") for c in p.children if c.type != "attribute_list")
        out.append((node_text(pt, an.src) if pt is not None else "", node_text(pn, an.src) if pn is not None else "",
                    "=" in txt or variadic))
    return out


def _arity_ok(m: MethodInfo, argc: int) -> bool:
    variadic = any(opt and "params" in t for t, _, opt in m.params) or False
    if argc > len(m.params) and not variadic:
        return False
    return argc >= sum(1 for _, _, opt in m.params if not opt)


def _build_info(an: TaintAnalyzer, src: bytes) -> tuple[CsFile, dict[str, MethodInfo]]:
    info = CsFile()
    minfos: dict[str, MethodInfo] = {}
    for cname, cls_nodes in an.classes_by_name.items():
        for cn in cls_nodes:
            kind = {"interface_declaration": "interface", "struct_declaration": "struct"}.get(cn.type, "class")
            if cn.type in {"record_declaration", "record_struct_declaration"}:
                kind = "record"
            bases = []
            for bl in cn.children:
                if bl.type == "base_list":
                    bases += [type_core(node_text(b, src)) for b in bl.children if b.is_named]
            ci = ClassInfo(cname, kind, bases)
            for mname, ms in an.methods_by_class.get(cn.id, {}).items():
                for m in ms:
                    if m.type != "method_declaration":
                        continue
                    mods = _modifiers(m, src)
                    params = _param_infos(an, m)
                    body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
                    plist = m.child_by_field_name("parameters") or next((c for c in m.children if c.type == "parameter_list"), None)
                    first = next((c for c in plist.children if c.type == "parameter"), None) if plist is not None else None
                    ext = first is not None and any(c.type == "modifier" and node_text(c, src) == "this" for c in first.children)
                    key = f"{cname}.{mname}@{m.start_byte}"
                    private = kind != "interface" and not mods & {"public", "protected", "internal"}
                    mi = MethodInfo(mname, cname, key, m.start_byte, line_of(m), params, body is not None, private,
                                    "static" in mods, ext)
                    ci.methods.setdefault(mname, []).append(mi)
                    minfos[key] = mi
                    info.by_sb[m.start_byte] = key
            info.classes.setdefault(cname, []).append(ci)
    return info, minfos


INERT_TYPES = {"CancellationToken", "ILogger", "IConfiguration", "IWebHostEnvironment", "IHostEnvironment", "IServiceProvider",
               "LinkGenerator", "TimeSpan", "DateTime", "DateTimeOffset"}


def _safe_param(type_txt: str) -> bool:
    t = re.sub(r"\s+", "", type_txt).replace("System.", "")
    return bool(SAFE_TYPE_RE.match(t)) or type_core(t) in INERT_TYPES


def _norm_type(t: str) -> str:
    c = type_core(t)
    return TYPE_ALIASES.get(c, c)


# ---------------------------------------------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------------------------------------------

class Provider:
    language = "csharp"

    def resolve(self, importer: Path, spec: str):
        """A type name -> the project file that declares it (None when absent or ambiguous). C# has no imports."""
        idx = index_for(_root_of(importer))
        es = idx.lookup(spec, str(importer)) if idx else []
        return Path(es[0].path) if len({e.path for e in es}) == 1 else None

    def summarize(self, path: Path, source: bytes) -> FileSummary | None:
        if len(source) > MAX_SUMMARY_BYTES:  # unresolved (the call keeps the engine's own reading), never "clean"
            return None
        lv = live_of(path, source)
        if lv is None:
            return None
        info, minfos = _build_info(lv.an, source)
        fs = FileSummary(path=str(path), module=Export(kind="module"))
        fs.has_request = lv.has_request  # type: ignore[attr-defined]
        froot = _root_of(path)
        for key, mi in minfos.items():
            fsum = FnSummary(key=key, name=mi.name, params=[n for _, n, _ in mi.params], line=mi.line)
            fsum.lazy = self._filler(path, mi)
            fsum._root = froot  # type: ignore[attr-defined]
            fsum.mi = mi  # type: ignore[attr-defined]
            fsum.vp = {}  # type: ignore[attr-defined]
            fsum.throws = False  # type: ignore[attr-defined]
            fs.fns[key] = fsum
        fs.cs = info  # type: ignore[attr-defined]
        return fs

    @staticmethod
    def _filler(path: Path, mi: MethodInfo):
        def fill(fsum: FnSummary) -> None:
            lv = live_of(path)
            m = lv.node(mi.sb) if lv is not None else None
            if lv is None or m is None or not mi.has_body:
                return
            an = lv.an
            rf = ReturnFlow()
            saved = an.sink_kind
            try:
                if lv.has_request:
                    an.sink_kind = None
                    o = an.returns_source(m)
                    if o and common.UNVERIFIED not in o:
                        safe = []
                        for k in ENGINE_KINDS:  # a check inside the method (IsLocalUrl, GetFileName...) protects some sink classes
                            an.sink_kind = k
                            if not an.returns_source(m):
                                safe.append(k)
                        rf.whole.append(Carrier(origin=o, safe=tuple(safe)))
                for i, (tp, _, _) in enumerate(mi.params):
                    if _safe_param(tp):
                        continue
                    flows = {}
                    for k in (None, *ENGINE_KINDS):
                        an.sink_kind = k
                        flows[k] = i in an.returns_param(m)
                        if k is None and not flows[k]:
                            break
                    if flows.get(None):
                        rf.whole.append(Carrier(param=i, safe=tuple(k for k in ENGINE_KINDS if not flows.get(k, True))))
                an.sink_kind = None
                fsum.vp = an._validator_params(m)  # type: ignore[attr-defined]
                body = m.child_by_field_name("body")
                fsum.throws = body is not None and any(  # type: ignore[attr-defined]
                    n.type in {"throw_statement", "throw_expression"} for n in iter_nodes(body, FUNCTION_LIKE))
            except RecursionError:
                rf = ReturnFlow()
            finally:
                an.sink_kind = saved
            fsum.returns = rf
        return fill

    def compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None:
        root = _root_of(path)
        if _over_budget(root):
            raise RuntimeError("cross-file work budget used up")
        with _timed(root):
            self._compute_sinks(summary, path, source)

    def _compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None:
        from . import parity, security
        # every parameter of every method is a marked source here, so the cost grows with the file and with how deep the
        # call chain already is: big manager classes reached through two other files are not walked
        # Raising (not returning) keeps the summary unresolved: ensure_sinks leaves it not "done", so it is never taken for a
        # file without sinks and a shallower lookup recomputes it; the depth-dependent skip also marks the chain partial.
        if len(source) > MAX_SINK_BYTES:
            raise RuntimeError("callee too big for the marker analysis")
        if cf.depth() >= 2 and len(source) > MAX_NESTED_SINK_BYTES:
            cf._state.cutoff = True
            raise RuntimeError("callee too big for the marker analysis this deep")
        lv = live_of(path, source)
        if lv is None:
            return
        code = source.decode("utf-8", errors="ignore")
        by_sb = summary.cs.by_sb  # type: ignore[attr-defined]
        seen: set = set()
        most = 0

        def run(only: int | None) -> int:
            nonlocal most
            mx = XFile(path, lv.root, source, marker=True, only=only)
            with active(mx):
                try:
                    findings = security.analyze(lv.root, source, code, include_dapper=b"using Dapper" in source, path=str(path))
                    findings += parity.analyze_security(lv.root, source, code)
                except RecursionError:
                    return 0
            most = max(most, mx.most)
            found = 0
            for f in findings:
                kind = RULE_KINDS.get(f.get("rule"))
                text = f"{f.get('_origin') or ''} {f.get('source') or ''}"
                if kind is None or "@@P" not in text:
                    continue
                for sb, i in dict.fromkeys(MARK_RE.findall(text)):
                    key = by_sb.get(int(sb))
                    fsum = summary.fns.get(key) if key else None
                    if fsum is None:
                        continue
                    where = f.get("file") or str(path)
                    sig = (key, int(i), f["rule"], where, f["line"])
                    if sig in seen:
                        continue
                    seen.add(sig)
                    found += 1
                    chain = f.get("chain") or ""
                    if f.get("file") and f["file"] != str(path):
                        chain = f"{fsum.name} -> {Path(f['file']).name}" + (f" ({chain})" if chain else "")
                    fsum.sinks.append(SinkFlow(param=int(i), kind=kind, rule=f["rule"], file=where, line=f["line"],
                                               severity=f.get("severity", "medium"),
                                               confidence=float(f.get("confidence", 1.0) or 1.0), sink=str(f.get("sink") or ""),
                                               guard=str(f.get("guard") or ""), reason=str(f.get("reason") or ""),
                                               mode="leading" if kind in LEADING_KINDS else "any", chain=chain))
            return found

        # a finding names one origin: a sink fed by two parameters shows only the first, so each further index is seeded alone
        if run(None) and most > 1:
            for k in range(min(most, 4)):
                run(k)


PROVIDER = Provider()


# ---------------------------------------------------------------------------------------------------------------
# code graph (vetgate/graph): when the project has a fresh `.vetgate/graph.db`, the CLASS a call lands in is taken from
# the graph's resolver (receiver types from helper returns, `using static`, extension methods, measured on blind sets).
# The method is still chosen here (arity, body, interface -> implementers). Any doubt -> None: T4's own resolver.
# ---------------------------------------------------------------------------------------------------------------

GRAPH_SCHEMA = "8"   # pinned on purpose: refs / names / symbols / files as of graph store schema 8 (5.1 added x_di only)
GRAPH_STATS = {"graph": 0, "fallback": 0, "nodb": 0, "agree": 0, "differ": 0}
_GRAPHS: dict[str, object] = {}
_GLOCK = threading.Lock()


def _graph_on() -> bool:
    return os.environ.get("VETGATE_T4_GRAPH", "1") != "0"


class _GraphView:
    """Read-only window on a graph.db (never written, never migrated: another schema means no graph)."""

    def __init__(self, dbpath: Path):
        import sqlite3
        self.root = dbpath.parent.parent
        self.db = sqlite3.connect(f"file:{dbpath.as_posix()}?mode=ro", uri=True, check_same_thread=False, timeout=0.2)
        row = self.db.execute("SELECT v FROM meta WHERE k='schema'").fetchone()
        if not row or row[0] != GRAPH_SCHEMA:
            self.db.close()
            raise RuntimeError("graph schema")
        self._fid: dict[str, int | None] = {}

    def fresh_id(self, path) -> int | None:
        """files.id of `path` when the graph indexed this exact version of it (mtime + size), else None."""
        key = str(path)
        if key not in self._fid:
            fid = None
            try:
                rel = os.path.relpath(key, str(self.root)).replace("\\", "/")
                row = self.db.execute("SELECT id,mtime_ns,size FROM files WHERE path=?", (rel,)).fetchone()
                st = os.stat(key)
                if row and row[1] == st.st_mtime_ns and row[2] == st.st_size:
                    fid = row[0]
            except (OSError, ValueError):
                fid = None
            self._fid[key] = fid
        return self._fid[key]

    def call_target(self, fid: int, line: int, name: str):
        """(absolute file, class name, is extension method) of the one exact (`r`) destination of the call `name` on
        `line`; None when there is none, it is not a method of a type, or two calls there disagree."""
        rows = self.db.execute("SELECT r.dst,r.conf FROM refs r JOIN names n ON n.id=r.name_id WHERE r.file_id=? AND r.line=? "
                               "AND r.kind='call' AND n.name=?", (fid, line, name)).fetchall()
        if not rows or any(c != "r" or d is None for d, c in rows) or len({d for d, _ in rows}) != 1:
            return None
        s = self.db.execute("SELECT s.kind,s.parent,s.sig,f.path FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.id=?",
                            (rows[0][0],)).fetchone()
        if not s or s[0] not in ("method", "fn") or s[1] is None:
            return None
        p = self.db.execute("SELECT kind,name FROM symbols WHERE id=?", (s[1],)).fetchone()
        if not p or p[0] not in ("class", "iface", "struct", "record"):
            return None
        target = str(self.root / s[3])
        if self.fresh_id(target) is None:
            return None
        return target, p[1], bool(re.search(r"\(\s*this\s", s[2] or ""))


def _graph_view_unlocked(path: Path):
    """_GraphView of the nearest `.vetgate/graph.db` above `path`, or None (none, other schema, unreadable). Caller holds _GLOCK."""
    d = "@" + str(path.parent)
    gv = None
    if len(_GRAPHS) > 200:  # a long-lived process: drop the per-directory cache (open views are kept)
        for k in [k for k in _GRAPHS if k.startswith("@")]:
            del _GRAPHS[k]
    try:
        from ...graph.store import find_db
        db = find_db(path.parent)
        if db is not None:
            key = str(db)
            if key in _GRAPHS:
                gv = _GRAPHS[key]
            else:
                try:
                    gv = _GraphView(db)
                except Exception:  # noqa: BLE001
                    gv = None
                _GRAPHS[key] = gv
    except Exception:  # noqa: BLE001
        gv = None
    _GRAPHS[d] = gv
    return gv


def _same_file(a: str, b: str) -> bool:
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


_ROOTS: dict[str, str] = {}


def _root_of(path: Path) -> str:
    d = str(path.parent)
    got = _ROOTS.get(d)
    if got is None:
        try:
            from ...globallimit import project_root
            got = str(project_root(path))
        except Exception:  # noqa: BLE001
            got = str(path.resolve().parent)
        _ROOTS[d] = got
    return got


# ---------------------------------------------------------------------------------------------------------------
# the file being analyzed
# ---------------------------------------------------------------------------------------------------------------

class XFile:
    def __init__(self, path: Path, root, src: bytes, marker: bool = False, only: int | None = None):
        try:
            path = path.resolve()  # the index holds absolute paths; a relative scan target must compare equal to them
        except OSError:
            pass
        self.path, self.root, self.src = path, root, src
        self.marker = marker
        self.only = only
        self.most = 0
        self._root_key: str | None = None
        self._idx: object = False
        self._tc: dict[int, list] = {}
        self._items_cache: dict = {}
        self._cv: dict = {}
        self._idents: dict = {}
        self._seeds: dict | None = None
        self._reported: set = set()

    # ---- context
    @property
    def root_key(self) -> str:
        if self._root_key is None:
            self._root_key = _root_of(self.path)
        return self._root_key

    @property
    def index(self) -> ProjectIndex | None:
        if self._idx is False:
            self._idx = index_for(self.root_key)
        return self._idx  # type: ignore[return-value]

    def rel(self, p) -> str:
        key = (self.root_key, str(p))
        got = _RELS.get(key)
        if got is None:
            try:
                got = Path(p).resolve().relative_to(Path(self.root_key).resolve()).as_posix()
            except (ValueError, OSError):
                got = str(p)
            _RELS[key] = got
        return got

    def _summary(self, path: str) -> FileSummary | None:
        key = (self.root_key, path)
        got = _SUMMARIES.get(key)
        now = time.monotonic()
        if got is not None and now - got[0] < STAT_TTL:  # cf.summary_of stats the file on every lookup
            return got[1]
        if _over_budget(self.root_key):  # no new file is parsed / summarized once the budget is used; known ones stay usable
            hit = cf._state.by_root.get(self.root_key, {}).get(path)
            return hit[1] if hit is not None else None
        with _timed(self.root_key):
            fs = cf.summary_of(PROVIDER, Path(path), self.root_key)
        if cf.depth() == 0 or (fs is not None and not fs.partial):  # a result built under a depth cut is reused only at depth 0, where it was built
            _SUMMARIES[key] = (now, fs)
        return fs

    # ---- marker mode
    def marker_seeds(self, an: TaintAnalyzer) -> dict:
        if self._seeds is None:
            seeds: dict = {}
            for ms in an.methods.values():
                for m in ms:
                    if m.type != "method_declaration" or enclosing(m, CLASS_LIKE) is None:
                        continue
                    if not _modifiers(m, an.src) & {"public", "protected", "internal"}:
                        continue
                    if m.child_by_field_name("body") is None and not any(c.type == "arrow_expression_clause" for c in m.children):
                        continue
                    ps = an._params(m)
                    self.most = max(self.most, len(ps))
                    for i, p in enumerate(ps):
                        pt = p.child_by_field_name("type")
                        if self.only is not None and i != self.only:
                            continue
                        if pt is not None and _safe_param(node_text(pt, an.src)):
                            continue
                        seeds[(m.id, i)] = f"@@P{m.start_byte}:{i}@@"
            self._seeds = seeds
        return self._seeds

    # ---- call binding
    def targets(self, an: TaintAnalyzer, inv) -> list:
        """[(FileSummary, FnSummary, [(argument expression, parameter index)])] for a call into another project file."""
        hit = self._tc.get(inv.id)
        if hit is not None:
            return hit
        if _over_budget(self.root_key):
            return []  # unresolved for now (the engine's own reading); not remembered, so it can resolve when the budget allows
        self._tc[inv.id] = []
        try:
            with _timed(self.root_key):
                res = self._targets(an, inv)
        except Exception:  # noqa: BLE001  (RecursionError included)
            res = []
        if res or not _over_budget(self.root_key):
            self._tc[inv.id] = res
        else:
            self._tc.pop(inv.id, None)
        return res

    def _entries_of(self, an: TaintAnalyzer, inv, recv, rt: str) -> tuple[list[TypeEntry], bool]:
        """(candidate type declarations, extension methods possible)."""
        idx = self.index
        near = str(self.path)
        if recv is None or rt in {"this", "base"}:
            cls = an.class_of(inv)
            out: list[TypeEntry] = []
            if cls is not None:
                nm = cls.child_by_field_name("name")
                own = node_text(nm, an.src) if nm is not None else ""
                if rt != "base":  # partial declarations of the class in other files
                    out += [e for e in idx.lookup(own, near) if e.path != near and e.partial]
                for c in an._class_chain(cls):
                    for bl in c.children:
                        if bl.type == "base_list":
                            for b in bl.children:
                                if b.is_named:
                                    bn = type_core(node_text(b, an.src))
                                    if bn not in an.classes_by_name:
                                        out += idx.lookup(bn, near)
            return out, False
        if re.fullmatch(r"[A-Za-z_][\w.]*", rt):
            first, last = rt.split(".")[0], rt.split(".")[-1]
            if last in idx.types and an._decl_type(first, inv) is None and first not in an.prop_types:
                return idx.lookup(last, near), False
        tn = an.expr_type(recv, inv)
        if not tn:
            return [], True
        return idx.lookup(tn, near), True

    def _targets(self, an: TaintAnalyzer, inv) -> list:
        parts = an._call_parts(inv)
        if parts is None or self.index is None:
            return []
        name, recv = parts
        if an._local_callees(inv):
            return []
        args = call_arguments(inv)
        if _graph_on():
            try:
                with _GLOCK:  # one shared read-only connection per db
                    t = self._graph_lookup(inv, name)
                got = self._graph_targets(t, name, recv, args) if t is not None else None
            except Exception:  # noqa: BLE001  (locked / broken db: the graph says nothing, T4 decides)
                got = None
            if got:
                GRAPH_STATS["graph"] += 1
                if os.environ.get("VETGATE_T4_GRAPH_COMPARE") == "1":  # measurement only: does T4's own answer differ?
                    own = self._own_targets(an, inv, name, recv, args)
                    same = {id(t[1]) for t in own} == {id(t[1]) for t in got}
                    GRAPH_STATS["agree" if same else "differ"] += 1
                return got
            GRAPH_STATS["fallback"] += 1
        return self._own_targets(an, inv, name, recv, args)

    def _graph_lookup(self, inv, name: str):
        """(target file, class, is extension) from the code graph, or None. Caller holds _GLOCK."""
        gv = _GRAPHS.get("@" + str(self.path.parent))
        if gv is None and ("@" + str(self.path.parent)) not in _GRAPHS:
            gv = _graph_view_unlocked(self.path)
        if gv is None:
            GRAPH_STATS["nodb"] += 1
            return None
        fid = gv.fresh_id(self.path)
        if fid is None:
            return None
        return gv.call_target(fid, inv.start_point[0] + 1, name)

    def _graph_targets(self, t, name: str, recv, args: list) -> list | None:
        """Targets with the class taken from the code graph; None (T4's own resolver decides) on any doubt."""
        tpath, cname, ext = t
        argc = len(args)
        entries = [e for e in self.index.types.get(cname, []) if _same_file(e.path, tpath)]
        if not entries:
            return None
        if ext:
            if recv is None:
                return None
            fs = self._summary(entries[0].path)
            res = []
            for ci in (fs.cs.classes.get(cname, []) if fs is not None else []):  # type: ignore[attr-defined]
                for mi in ci.methods.get(name, []):
                    if mi.ext and mi.has_body and _arity_ok(mi, argc + 1):
                        res.append((fs, fs.fns[mi.key], [(recv, 0)] + [(a, i + 1) for i, a in enumerate(args)]))
            return res[:MAX_TARGETS] or None
        found = self._find(entries, name, argc, self._scope_dir(entries[0].path), set(), 0)
        return [(fs, fsum, [(a, i) for i, a in enumerate(args) if i < len(fsum.mi.params)])  # type: ignore[attr-defined]
                for fs, fsum in found[:MAX_TARGETS]] or None

    def _own_targets(self, an: TaintAnalyzer, inv, name: str, recv, args: list) -> list:
        idx = self.index
        argc = len(args)
        rt = node_text(recv, an.src) if recv is not None else ""
        entries, ext_ok = self._entries_of(an, inv, recv, rt)
        if entries:
            scope = self._scope_dir(entries[0].path)
            found = self._find(entries, name, argc, scope, set(), 0)
            res = [(fs, fsum, [(a, i) for i, a in enumerate(args) if i < len(fsum.mi.params)])  # type: ignore[attr-defined]
                   for fs, fsum in found[:MAX_TARGETS]]
            if res:
                return res
        if recv is not None and ext_ok and name in idx.ext_names:
            res = self._extension_targets(an, inv, recv, name, args)
            if res:
                return res
        if recv is not None and idx.by_arg:  # a message / request object handed to a handler found by its type (mediator style)
            res = self._handler_targets(an, inv, args)
            if res:
                return res
        return []

    def _extension_targets(self, an: TaintAnalyzer, inv, recv, name: str, args: list) -> list:
        idx = self.index
        tn = an.expr_type(recv, inv)
        tn = TYPE_ALIASES.get(tn, tn) if tn else tn
        res = []
        for ef in idx.ext_files:
            fs = self._summary(ef)
            if fs is None:
                continue
            for cis in fs.cs.classes.values():  # type: ignore[attr-defined]
                for ci in cis:
                    for mi in ci.methods.get(name, []):
                        if not (mi.ext and mi.has_body) or not _arity_ok(mi, len(args) + 1):
                            continue
                        ptype = _norm_type(mi.params[0][0])
                        if tn and ptype not in {tn, "object", ""} and not _generic_like(ptype, idx) and not any(
                                d.name == tn for d in idx.derived.get(ptype, [])):
                            continue
                        res.append((fs, fs.fns[mi.key], [(recv, 0)] + [(a, i + 1) for i, a in enumerate(args)]))
        return res[:MAX_TARGETS]

    def _handler_targets(self, an: TaintAnalyzer, inv, args: list) -> list:
        idx = self.index
        res = []
        for a in args:
            tn = an.expr_type(a, inv)
            if not tn or tn not in idx.by_arg or tn in {"string", "int"}:
                continue
            for e in idx.by_arg[tn][:6]:
                if e.kind == "interface":
                    continue
                fs = self._summary(e.path)
                if fs is None:
                    continue
                for ci in fs.cs.classes.get(e.name, []):  # type: ignore[attr-defined]
                    for ms in ci.methods.values():
                        for mi in ms:
                            if mi.has_body and not mi.private and mi.params and _norm_type(mi.params[0][0]) == tn:
                                res.append((fs, fs.fns[mi.key], [(a, 0)]))
            if res:
                break
        return res[:MAX_TARGETS]

    def _scope_dir(self, other: str) -> str:
        a, b = Path(str(self.path)).parent.parts, Path(other).parent.parts
        n = 0
        for x, y in zip(a, b):
            if x != y:
                break
            n += 1
        return str(Path(*a[:n])) if n else ""

    def _find(self, entries, name: str, argc: int, scope: str | None, seen: set, depth: int) -> list:
        out: list = []
        idx = self.index
        for e in entries[:8]:
            if (e.path, e.name) in seen or len(out) >= MAX_TARGETS:
                continue
            seen.add((e.path, e.name))
            fs = self._summary(e.path)
            if fs is None:
                continue
            for ci in fs.cs.classes.get(e.name, []):  # type: ignore[attr-defined]
                ms = [m for m in ci.methods.get(name, []) if _arity_ok(m, argc) and not m.ext]
                bodyful = [m for m in ms if m.has_body and not m.private]
                out += [(fs, fs.fns[m.key]) for m in bodyful]
                if depth < 4 and (ci.kind == "interface" or not bodyful):
                    impls = [d for d in idx.derived.get(ci.name, []) if d.kind != "interface"
                             and (not scope or _under(d.path, scope))]
                    out += self._find(impls[:8], name, argc, scope, seen, depth + 1)
                if depth < 4 and not bodyful:
                    for b in ci.bases:
                        out += self._find(idx.lookup(b, e.path), name, argc, scope, seen, depth + 1)
        return out

    # ---- request-scoped bag (HttpContext.Items): a filter / middleware stores request data, a controller reads it
    def item_keys(self, an: TaintAnalyzer, key) -> frozenset:
        if key.type in {"string_literal", "verbatim_string_literal"}:
            return frozenset({node_text(key, an.src).lstrip("@").strip('"')})
        name = node_text(key, an.src).split(".")[-1].strip()
        vals = self.index.consts.get(name) if self.index is not None else None
        return frozenset(vals) if vals else frozenset({"#" + name})

    def items_value(self, an: TaintAnalyzer, expr) -> str | None:
        idx = self.index
        if idx is None or not idx.items_files or self.marker:
            return None
        recv = expr.child_by_field_name("expression")
        key = _bracket_arg(expr)
        if recv is None or key is None or not is_http_items(an, recv):
            return None
        return self.items_origin(an, key)

    def http_items(self, an: TaintAnalyzer, base) -> bool:
        return self.index is not None and not self.marker and is_http_items(an, base)

    def items_origin(self, an: TaintAnalyzer, key) -> str | None:
        idx = self.index
        keys = self.item_keys(an, key)
        got = self._items_cache.get(keys, False)
        if got is not False:
            return got
        self._items_cache[keys] = None
        found = None
        for fp in idx.items_files[:12]:
            lv = live_of(Path(fp))
            if lv is None:
                continue
            for wkeys, origin, line in lv.item_writes(self):
                if origin and wkeys & keys:
                    found = f"{origin} -> stored in HttpContext.Items at {self.rel(fp)}:{line}"
                    break
            if found:
                break
        self._items_cache[keys] = found
        return found

    # ---- queue hand-off: a message type built from request data in one file and consumed by a hosted worker in another
    def typed_seeds(self, an: TaintAnalyzer, scope) -> dict:
        idx = self.index
        if idx is None or self.marker or scope.type != "method_declaration" or not an._in_background_worker(scope):
            return {}
        out = {}
        for p in an._params(scope):
            pt, pn = p.child_by_field_name("type"), p.child_by_field_name("name")
            if pt is None or pn is None:
                continue
            tn = type_core(node_text(pt, an.src))
            if tn in idx.types and tn not in an.classes_by_name:
                members = self.carried(tn)
                for m, o in (members or {}).items():
                    out[node_text(pn, an.src) if m == "*" else f"{node_text(pn, an.src)}.{m}"] = o
        return out

    def safe_member(self, an: TaintAnalyzer, recv, member: str, at) -> bool:
        """`paging.PageSize` where `paging` is typed by a class declared in ANOTHER project file that types `PageSize`
        as a number / bool / Guid / enum (own declaration or a base in that file): no text can come through it. Every
        declaration of the type name that `idx.lookup` returns (the closest ones when several projects reuse the name) must say so; anything unknown (type not found, member not found, parse failure)
        answers False, so the member keeps its ordinary taint."""
        idx = self.index
        if idx is None or recv is None:
            return False
        tn = an.expr_type(recv, at)
        if not tn or tn in an.classes_by_name or tn not in idx.types:
            return False  # same-file types are the engine's own business
        key = (self.root_key, tn, member)
        got = _MEMBER_SAFE.get(key)
        if got is None:
            got = _MEMBER_SAFE[key] = self._member_safe(idx, tn, member)
        return got

    def _member_safe(self, idx: ProjectIndex, tn: str, member: str) -> bool:
        ents = [e for e in idx.lookup(tn, str(self.path)) if e.kind != "interface"]
        if not ents or len({e.path for e in ents}) != len(ents):
            return False  # partial / repeated declarations: do not guess
        for e in ents:
            lv = live_of(Path(e.path))
            if lv is None:
                return False
            tp = None
            for c in lv.an.classes_by_name.get(tn, []):
                for cc in lv.an._class_chain(c):
                    tp = lv.an.members.get(cc.id, {}).get(member)
                    if tp:
                        break
                if tp:
                    break
            tp = type_core(tp) if tp else ""
            if not tp or not (SAFE_TYPE_RE.match(tp) or tp in lv.an.enum_names):
                return False
        return True

    def carried(self, tname: str) -> dict | None:
        key = (self.root_key, tname)
        if key in _CARRIED:
            return _CARRIED[key]
        _CARRIED[key] = None
        idx = self.index
        ents = [e for e in idx.lookup(tname, str(self.path)) if e.kind != "interface"]
        if not ents:
            return None
        params: list[str] = []
        tl = live_of(Path(ents[0].path))
        if tl is not None:
            for c in tl.an.classes_by_name.get(tname, []):
                params = [node_text(p.child_by_field_name("name"), tl.src) for p in tl.an._params(c)
                          if p.child_by_field_name("name") is not None]
                if not params:
                    ks = sorted(tl.an.ctors.get(c.id, []), key=lambda k: -len(tl.an._params(k)))
                    params = [node_text(p.child_by_field_name("name"), tl.src) for p in tl.an._params(ks[0])
                              if p.child_by_field_name("name") is not None] if ks else []
        res: dict[str, str] = {}
        for fp in idx.callers_of(tname)[:10]:
            lv = live_of(Path(fp))
            if lv is None or str(lv.path) == str(self.path):
                continue
            an = lv.an
            for n in iter_nodes(lv.root):
                if n.type != "object_creation_expression":
                    continue
                ct = n.child_by_field_name("type")
                if ct is None or type_core(node_text(ct, lv.src)) != tname:
                    continue
                scope = an.scope_of(n)
                if scope is None:
                    continue
                taint = an.tainted(scope)
                where = f"{self.rel(fp)}:{line_of(n)}"
                for i, a in enumerate(call_arguments(n)):
                    o = an.expr_taint(a, taint)
                    if o:
                        res.setdefault(params[i] if i < len(params) else "*", f"{o} -> queued in {tname} at {where}")
                init = n.child_by_field_name("initializer") or next((c for c in n.children if c.type == "initializer_expression"), None)
                for a in (init.children if init is not None else []):
                    if a.type == "assignment_expression":
                        l, r = a.child_by_field_name("left"), a.child_by_field_name("right")
                        o = an.expr_taint(r, taint) if l is not None and r is not None and l.type == "identifier" else None
                        if o:
                            res.setdefault(node_text(l, lv.src), f"{o} -> queued in {tname} at {where}")
        _CARRIED[key] = res or None
        return res or None

    # ---- values
    def call_value(self, an: TaintAnalyzer, inv, taint: dict):
        """Origin text when the call returns request data, None when it does not, NOT_RESOLVED when the call does not
        go into another project file. Memoized per (call, sink class, taint map): a chain of N calls reads each link once."""
        key = self.memo_key(an, inv, taint)
        hit = self._cv.get(key)
        if hit is not None and hit[0] is an:  # several analyzers of one file (stored-data reading...) may read a call differently
            return hit[1]
        out = self._call_value(an, inv, taint)
        self._cv[key] = (an, out)
        return out

    def memo_key(self, an: TaintAnalyzer, inv, taint: dict) -> tuple:
        """What a reading of this call depends on: the call, the sink class, and the entries of the taint map for the names
        the call mentions (contents, not size: an entry may be swapped for another while the map keeps its length)."""
        idents = self._idents.get(inv.id)
        if idents is None:
            idents = self._idents[inv.id] = frozenset(re.findall(r"[A-Za-z_]\w*", node_text(inv, an.src)))
        rel = frozenset((k, v) for k, v in taint.items() if k.split(".")[0] in idents)
        return (inv.id, an.sink_kind, rel)

    def _call_value(self, an: TaintAnalyzer, inv, taint: dict):
        try:
            tg = self.targets(an, inv)
            if not tg:
                return NOT_RESOLVED
            name = common.invocation_name(inv, an.src)[1]
            args_tainted = None
            for fs, fsum, binds in tg:
                if not fs.has_request:  # type: ignore[attr-defined]
                    if args_tainted is None:  # nothing in the callee produces request data: only a tainted argument can matter
                        args_tainted = any(an.expr_taint(a, taint) for a, _ in binds)
                    if not args_tainted:
                        continue
                if not _ready(fsum):
                    return NOT_RESOLVED  # over budget: the engine keeps its own reading of the call
                by_param = {i: a for a, i in binds}
                for c in fsum.returns.whole:
                    if an.sink_kind in c.safe:
                        continue
                    if c.param is None:
                        return f"{c.origin} -> returned by {name}() ({self.rel(fs.path)}:{fsum.line})"
                    a = by_param.get(c.param)
                    if a is None:
                        continue
                    o = an.expr_taint(a, taint)
                    if o:
                        return f"{o} -> returned by {name}()"
            if any(fsum.returns.whole for _, fsum, _ in tg) and not any(fsum.lazy for _, fsum, _ in tg):
                return None  # the summary knows what flows out of it and nothing of it reaches this call (cleaned / not request data)
            if not (name in common.STRING_BUILDERS or name in common.CLASS_SANITIZERS or name in common.NUMERIC_SANITIZERS
                    or name in common.DECODERS or name in common.DATA_DECODERS or common.SANITIZER_NAME_RE.match(name or "")):
                return NOT_RESOLVED  # nothing flows through it: the engine's ordinary reading of the call (queues, readers...) applies
            # a project method the engine would judge by its name (Format, Join, Sanitize...): its own body decides
            fn = inv.child_by_field_name("function")
            ext = any(fsum.mi.ext for _, fsum, _ in tg)  # type: ignore[attr-defined]
            if not ext and fn is not None and fn.type == "member_access_expression":
                recv = fn.child_by_field_name("expression")
                if recv is not None:
                    return an.expr_taint(recv, taint)  # an instance method on tainted data (a DTO / wrapper) keeps it
            return None
        except RecursionError:
            return NOT_RESOLVED
        except Exception:  # noqa: BLE001
            return NOT_RESOLVED

    def validators(self, an: TaintAnalyzer, inv, throwing: bool = False) -> list:
        try:
            tg = self.targets(an, inv)
            merged: dict | None = None
            binds0 = None
            for fs, fsum, binds in tg:
                if not _ready(fsum):
                    return []
                vp = fsum.vp  # type: ignore[attr-defined]
                if not vp or (throwing and not fsum.throws):  # type: ignore[attr-defined]
                    return []
                if merged is None:
                    merged, binds0 = {i: (n, set(k)) for i, (n, k) in vp.items()}, binds
                else:  # several implementations: only what every one of them validates
                    merged = {i: (merged[i][0] or n, merged[i][1] & set(k)) for i, (n, k) in vp.items() if i in merged}
            if not merged:
                return []
            return [({i: a for a, i in binds0}, {i: (n, frozenset(k)) for i, (n, k) in merged.items() if k})]  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001
            return []

    # ---- sinks reached through a call
    def rule(self, node, ctx, out: list) -> None:
        if self.index is None or node.type != "invocation_expression":
            return
        try:
            out.extend(self._sink_findings(node, ctx["taint"]))
        except Exception:  # noqa: BLE001
            return

    def _sink_findings(self, call, an: TaintAnalyzer) -> list[dict]:
        scope = an.scope_of(call)
        if scope is None:
            return []
        tg = self.targets(an, call)  # first: most calls go nowhere in the project, and reading the scope's taint is the costly part
        if not tg:
            return []
        taint = an.tainted(scope)
        fn = call.child_by_field_name("function")
        recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        heads = {k.split(".")[0] for k in taint}
        if all(_plainly_clean(an, a, heads) for a in [*call_arguments(call), *([recv] if recv is not None else [])]):
            return []  # nothing tainted goes in: no sink beyond this call can be fed by it
        pre = {}
        for _, fsum, binds in tg:
            for a, i in binds:
                if (id(a), i) not in pre:
                    pre[(id(a), i)] = an.expr_taint(a, taint)
        if not any(pre.values()):
            return []
        out: list[dict] = []
        for fs, fsum, binds in tg:
            if _over_budget(self.root_key) and fs.sinks_state != "done":
                continue
            if not cf.ensure_sinks(PROVIDER, fs, Path(fs.path)):
                continue
            by_param = {i: a for a, i in binds}
            for flow in fsum.sinks:
                a = by_param.get(flow.param)
                if a is None or not pre.get((id(a), flow.param)):
                    continue
                sig = (call.id, flow.file, flow.line, flow.rule)
                if sig in self._reported:
                    continue
                saved = an.sink_kind
                an.sink_kind = flow.kind if flow.kind in ENGINE_KINDS else None
                try:
                    if flow.mode == "leading":
                        origin = an.leading_taint(a, an.tainted(scope, "leading"))
                    else:
                        origin = an.expr_taint(a, an.tainted(scope))  # re-read per sink class: a cleaner for this kind may apply
                finally:
                    an.sink_kind = saved
                if not origin:
                    continue
                self._reported.add(sig)
                where = f"{self.rel(self.path)}:{line_of(call)}"
                chain = f" (through {flow.chain})" if flow.chain else ""
                sev = "low" if common.UNVERIFIED in origin else flow.severity
                fd = make_finding(flow.rule, flow.line, severity=sev, confidence=flow.confidence,
                                  source=f"{origin if self.marker else MARK_RE.sub('input', origin)} via {where}",
                                  guard=flow.guard, sink=f"{flow.sink} in {self.rel(flow.file)}{chain}", reason=flow.reason)
                fd["module"] = "csharp-security"
                fd["file"] = flow.file
                fd["chain"] = flow.chain
                fd["xfile"] = True
                out.append(fd)
        return out

    # ---- reverse: who calls this method, and with what
    def verdict(self, target: str, sb: int, name: str, idxs: list[int], depth: int = 0, seen=frozenset(),
                htype: str | None = None, argc: tuple = (0, 99)) -> str:
        """"request": some caller passes request data into one of `idxs`; "safe": every caller found passes none;
        "unknown": no caller found, too many, or a limit was hit."""
        idx = self.index
        key = (target, sb)
        if idx is None or depth > 3:
            return "unknown"
        if _over_budget(self.root_key) or self._summary(target) is None:
            return "unknown"  # callers cannot be bound without summaries: not knowing is not "every caller is safe"
        if key in seen:
            return "safe"
        files = list(idx.callers_of(name))
        if htype:  # a message handler is reached by the type of the message it takes, whatever the sending call is named
            files += [f for f in idx.callers_of(htype) if f not in files]
        if not files or len(files) > MAX_REVIEW_FILES:
            return "unknown"
        found = False
        for fp in files:
            if _is_test_path(fp, self.root_key):  # a test calling with literals says nothing about production callers
                continue
            lv = live_of(Path(fp))
            if lv is None:
                return "unknown"
            mx, an = lv.marker_analyzer()
            for inv in lv.invocations(None if htype else name):
                kind = _classify(mx, an, inv, target, sb, str(lv.path), argc, htype, idx)
                if kind == "unknown":
                    return "unknown"  # a call of that name that could not be bound: the caller set is not known
                if kind != "hit":
                    continue
                found = True
                args = call_arguments(inv)
                scope = an.scope_of(inv)
                if scope is None:
                    return "unknown"
                taint = an.tainted(scope)
                for i in idxs:
                    if i >= len(args):
                        continue
                    o = an.expr_taint(args[i], taint)
                    if not o:
                        if _clean(mx, an, args[i], 0):
                            continue
                        return "unknown"  # not request data as far as the engine can tell, but nothing proves it clean either
                    ms = MARK_RE.findall(o)
                    if not ms:
                        return "request"
                    for msb, j in ms:
                        mnode = lv.node(int(msb))
                        if mnode is None:
                            return "unknown"
                        sub = mx.verdict(str(lv.path), int(msb), node_text(mnode.child_by_field_name("name"), lv.src),
                                         [int(j)], depth + 1, seen | {key}, _handler_type(an, mnode, idx), _argc_range(an, mnode))
                        if sub != "safe":
                            return sub
        return "safe" if found else "unknown"


def _handler_type(an: TaintAnalyzer, m, idx: ProjectIndex) -> str | None:
    """The message type when `m` is the first-parameter handler of a class that lists that type in its base list."""
    ps = an._params(m)
    cls = enclosing(m, CLASS_LIKE)
    pt = ps[0].child_by_field_name("type") if ps else None
    if pt is None or cls is None:
        return None
    tn = _norm_type(node_text(pt, an.src))
    nm = cls.child_by_field_name("name")
    return tn if nm is not None and any(e.name == node_text(nm, an.src) for e in idx.by_arg.get(tn, [])) else None


def _generic_like(ptype: str, idx: ProjectIndex) -> bool:
    return ptype not in idx.types and (len(ptype) <= 2 or bool(re.fullmatch(r"T[A-Z]\w*", ptype)))


def _under(path: str, scope: str) -> bool:
    """`path` is inside the directory `scope` (plain string test: Path.is_relative_to was a hot spot)."""
    a, b = os.path.normcase(os.path.normpath(str(path))), os.path.normcase(os.path.normpath(str(scope)))
    return a == b or a.startswith(b.rstrip("/\\") + os.sep)


def _plainly_clean(an: TaintAnalyzer, e, heads: set) -> bool:
    """Cheap, syntactic: a literal, or a name / member chain none of whose names is tainted or looks like request data.
    Anything with a call or an operator is not judged here (False): the real reading decides."""
    if e is None:
        return True
    if e.type in common.LITERAL_NODES:
        return True
    if e.type in {"argument", "parenthesized_expression"}:
        kids = [c for c in e.children if c.is_named]
        return all(_plainly_clean(an, c, heads) for c in kids)
    if e.type in {"identifier", "this_expression", "member_access_expression"}:
        txt = node_text(e, an.src).replace(" ", "").removeprefix("this.")
        if REQ_TEXT_RE.search(txt) or an._is_request_source(txt):
            return False
        names = an.__dict__.get("_xf_fields")
        if names is None:  # members seeded by the engine (request-bound / assigned from request data) are read by bare name
            names = an.__dict__["_xf_fields"] = ({nm for (_, nm) in an.field_seeds} | {nm for m in an.source_members.values() for nm in m}
                                                 | set(an.request_names) | set(an.webform_inputs))
        return not any(w in names or w in heads for w in re.findall(r"[A-Za-z_]\w*", txt))
    return False


def _clean(mx: XFile, an: TaintAnalyzer, e, depth: int) -> bool:
    """Positive proof that a value cannot carry outside text: a literal / constant, a number / Guid / enum, the result of a
    numeric parse, a project method whose summary says nothing flows out of it, or text built only from such parts.
    "The engine saw no request data" is not proof (WebForms controls declared in a designer file, session or database
    values look untainted too)."""
    if e is None or depth > 5:
        return False
    t = e.type
    if t in common.LITERAL_NODES:
        return True
    if t in {"parenthesized_expression", "await_expression", "cast_expression", "as_expression", "checked_expression"}:
        inner = [c for c in e.children if c.is_named and c.type not in {"predefined_type", "identifier_name"}]
        if t == "cast_expression":
            ct = e.child_by_field_name("type")
            if ct is not None and _safe_param(node_text(ct, an.src)):
                return True
        return bool(inner) and _clean(mx, an, inner[-1] if t == "cast_expression" else inner[0], depth + 1)
    if t == "interpolated_string_expression":
        return all(_clean(mx, an, common._interp_expr(c), depth + 1) for c in e.children if c.type == "interpolation")
    if t == "binary_expression":
        return _clean(mx, an, e.child_by_field_name("left"), depth + 1) and _clean(mx, an, e.child_by_field_name("right"), depth + 1)
    if t == "conditional_expression":
        return all(_clean(mx, an, e.child_by_field_name(k), depth + 1) for k in ("consequence", "alternative"))
    if t in {"identifier", "member_access_expression"}:
        txt = node_text(e, an.src)
        if t == "member_access_expression":
            nm = e.child_by_field_name("name")
            if nm is not None and node_text(nm, an.src) in common.NON_PROPAGATING_MEMBERS:
                return True
        decl = an._decl_type(txt.split(".")[0], e) if t == "identifier" else None
        if decl and (SAFE_TYPE_RE.match(decl) or decl in an.enum_names):
            return True
        if t == "identifier":
            vals = common.resolve_values(e, an.src)
            if vals and not (len(vals) == 1 and vals[0] is e):
                return all(_clean(mx, an, v, depth + 1) for v in vals)
        consts = an.__dict__.get("_xf_consts")
        if consts is None:
            consts = an.__dict__["_xf_consts"] = common.collect_const_names(an.root, an.src)
        return txt.split(".")[-1] in consts
    if t == "invocation_expression":
        recv, name = common.invocation_name(e, an.src)
        fn = e.child_by_field_name("function")
        if name in common.NUMERIC_SANITIZERS and name not in {"Contains", "Equals", "StartsWith", "EndsWith", "Exists", "IsMatch"}:
            return True
        if name in {"ToString", "Trim", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant"} and fn is not None and                 fn.type == "member_access_expression":
            return _clean(mx, an, fn.child_by_field_name("expression"), depth + 1)
        tg = mx.targets(an, e)
        if tg and not an._local_callees(e):
            for fs, fsum, binds in tg:
                if not _ready(fsum):
                    return False
                if fsum.returns.whole or not fsum.mi.has_body:  # type: ignore[attr-defined]
                    return False
            return True
        return False
    if t in {"object_creation_expression", "implicit_object_creation_expression"}:
        ok = all(_clean(mx, an, a, depth + 1) for a in call_arguments(e))
        init = e.child_by_field_name("initializer") or next((c for c in e.children if c.type == "initializer_expression"), None)
        for a in (init.children if init is not None else []):
            if a.type == "assignment_expression" and a.child_by_field_name("right") is not None:
                ok = ok and _clean(mx, an, a.child_by_field_name("right"), depth + 1)
        return ok
    return False


def _is_test_path(fp: str, root: str) -> bool:
    try:
        return common.is_test_file(Path(os.path.relpath(fp, root)))
    except ValueError:
        return False


def _argc_range(an: TaintAnalyzer, m) -> tuple:
    ps = an._params(m)
    plist = m.child_by_field_name("parameters") or next((c for c in m.children if c.type == "parameter_list"), None)
    variadic = plist is not None and "params " in node_text(plist, an.src)
    required = sum(1 for p in ps if p.child_by_field_name("name") is not None and "=" not in "".join(
        c.text.decode("utf-8", "ignore") for c in p.children if c.type != "attribute_list"))
    return required, 999 if variadic else len(ps)


def _classify(mx: XFile, an: TaintAnalyzer, inv, target: str, sb: int, here: str, argc: tuple, htype: str | None,
              idx: ProjectIndex) -> str:
    """"hit": the call is a call of the target; "other": provably another method; "unknown": a call of that name that
    could not be bound to anything."""
    args = call_arguments(inv)
    if not htype and not argc[0] <= len(args) <= argc[1]:
        return "other"
    local = an._local_callees(inv)
    if here == target and any(m.start_byte == sb for m in local):
        return "hit"
    if local:
        return "other"
    tg = mx.targets(an, inv)
    if any(fs.path == target and fsum.mi.sb == sb for fs, fsum, _ in tg):  # type: ignore[attr-defined]
        return "hit"
    if tg:
        return "other"
    if htype:  # a message handler: only a call that hands over a value of the message type could reach it
        return "unknown" if any(an.expr_type(a, inv) == htype for a in args) else "other"
    parts = an._call_parts(inv)
    if parts is None:
        return "unknown"
    _, recv = parts
    if recv is None:
        return "unknown"
    tn = an.expr_type(recv, inv)
    if tn:
        return "other"  # a receiver of a known type that is not the target's class: another method of the same name
    if node_text(recv, an.src) in {"string", "int", "object", "char", "bool", "long", "double", "decimal", "byte", "short"}:
        return "other"  # a static call on a predefined type
    return "unknown"


# ---------------------------------------------------------------------------------------------------------------
# entry points used by the C# pack
# ---------------------------------------------------------------------------------------------------------------

def attach(path: Path, root, source: bytes, options: dict) -> XFile | None:
    """A resolver for the file about to be analyzed, or None (hook / --diff / --files-from scans: no project walk)."""
    try:
        from ...projectfacts import walk_allowed
        if not walk_allowed():
            return None
        xf = XFile(path, root, source)
        return xf if xf.index is not None else None
    except Exception:  # noqa: BLE001
        return None


def reset() -> None:
    _INDEX.clear()
    _LIVE.clear()
    _CARRIED.clear()
    _MEMBER_SAFE.clear()
    _SIGS.clear()
    _SUMMARIES.clear()
    _ROOTS.clear()
    _SPENT.clear()
    _STARTED.clear()
    _RELS.clear()
    with _GLOCK:
        for gv in set(_GRAPHS.values()):
            try:
                gv.db.close()  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                pass
        _GRAPHS.clear()


def rule_xfile(node, ctx, out) -> None:
    xf = ctx["taint"].xf
    if xf is not None:
        xf.rule(node, ctx, out)


def review(findings: list[dict], root, source: bytes, path: Path, xf: XFile | None) -> None:
    """Single-file SQL findings that rest only on "this public method takes a text parameter" are checked against the
    callers in the project: all callers found pass no request data -> low."""
    if xf is None:
        return
    path = xf.path
    spec = [f for f in findings if f.get("rule") == "SQL_INJ" and str(f.get("_origin") or "").startswith("text parameter '")]
    if not spec:
        return
    try:
        from .security import _innermost_scope
        lv = live_of(path, source)
        if lv is None:
            return
        an = lv.an
        for f in spec:
            m = _innermost_scope(lv.root, f["line"])
            while m is not None and m.type != "method_declaration":
                m = enclosing(m, FUNCTION_LIKE)
            if m is None or enclosing(m, CLASS_LIKE) is None:
                continue
            mods = _modifiers(m, source)
            if "override" in mods or "extern" in mods or not mods & {"public", "protected", "internal"}:
                continue
            if an._endpoint_kind(m) is not None or m.child_by_field_name("body") is None:
                continue
            if any(c.type == "attribute_list" for c in m.children):
                continue
            used = {node_text(n, source) for n in iter_nodes(m) if n.type == "identifier"}
            parts = {x.strip().split(".")[0].split("(")[0] for x in str(f.get("source") or "").split(",")}  # the dynamic parts of the SQL text
            named, idxs = [], []
            for i, p in enumerate(an._params(m)):
                pn, pt = p.child_by_field_name("name"), p.child_by_field_name("type")
                if pn is not None and node_text(pn, source) in used and not (pt is not None and _safe_param(node_text(pt, source))):
                    idxs.append(i)
                    if node_text(pn, source) in parts:
                        named.append(i)
            idxs = named or idxs  # the parameters named in the finding; when it names only locals, every parameter the body uses
            if not idxs:
                continue
            name = node_text(m.child_by_field_name("name"), source)
            if xf.verdict(str(path), m.start_byte, name, idxs, htype=_handler_type(an, m, xf.index), argc=_argc_range(an, m)) == "safe":
                f["severity"] = "low"
                f["confidence"] = 0.5
                f["guard"] = (f.get("guard") or "") + "; every caller found in the project passes values that are not request data"
    except Exception:  # noqa: BLE001
        return
