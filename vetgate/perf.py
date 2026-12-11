"""Function-structure and loop engine (report-only, low severity), shared by the C#, Node and PHP packs.

One tree walk per file tracks the enclosing function ("unit"), the control-flow nesting depth and the stack of
loops (statement loops plus iteration callbacks such as forEach / ForEach / array_map). Each language supplies a
`Spec` subclass with its node types and API knowledge. Rules (same id in every language):

focus quality (structure metrics; thresholds in vetgate/thresholds.py):
  DEEP_NESTING                 if/for/while/switch/try nesting deeper than max_nesting_depth in a function
  HIGH_COMPLEXITY              cyclomatic complexity above max_cyclomatic_complexity in a function

focus performance:
  NESTED_LOOP_SAME_COLLECTION  a loop inside a loop over the same collection (O(n^2))
  QUERY_IN_LOOP                DB / ORM / HTTP call inside a loop over a collection (N+1)
  LOOP_INVARIANT_WORK          work redone every iteration that can be hoisted (string += in C#, regex built
                               in a loop, count()/LINQ Count() in a for condition)
  LINEAR_LOOKUP_IN_LOOP        Contains / indexOf / includes / in_array on a list inside a loop (O(n*m))

Low noise beats recall: every rule needs positive evidence (declared list type, DB-looking receiver, ...).
"""
import re
from dataclasses import dataclass, field

from .core import make_finding
from .thresholds import get as threshold

LOGIC_OPS = {"&&", "||", "??", "and", "or"}
QUALITY_RULES = ("DEEP_NESTING", "HIGH_COMPLEXITY")
PERFORMANCE_RULES = ("NESTED_LOOP_SAME_COLLECTION", "QUERY_IN_LOOP", "LOOP_INVARIANT_WORK", "LINEAR_LOOKUP_IN_LOOP")
RULES = QUALITY_RULES + PERFORMANCE_RULES
WS_RE = re.compile(r"\s+")
BATCH_RE = re.compile(r"(?i)\.Chunk\(|array_chunk\(|\b\w*batch(?:es)?\b|\b\w*chunks?\b|\bpages?\b")  # batch loops already amortize the round-trip
BLOCK_BODIES = {"block", "statement_block", "compound_statement"}


def text(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore") if n is not None else ""


def norm(s: str) -> str:
    s = WS_RE.sub("", s)
    for p in ("this.", "$this->"):
        if s.startswith(p):
            s = s[len(p):]
    return s


def enclosing(n, types: set):
    p = n.parent
    while p is not None and p.type not in types:
        p = p.parent
    return p


def capped(call, name: str, funcs: set, src: bytes) -> bool:
    """True when the enclosing function compares `name.Count/Length/length` (a size cap: the list stays small)."""
    fn = enclosing(call, funcs)
    body = text(fn, src) if fn is not None else ""
    return bool(re.search(rf"\b{re.escape(name)}\.(?:Count|Length|length)\b(?:\(\))?\s*(?:<=?|>=?|==)\s*(?!0\b)[\w.]", body))


TABLE_VALUE_TYPES = {"string_literal", "verbatim_string_literal", "integer_literal", "real_literal", "boolean_literal",
                     "null_literal", "string", "number", "true", "false", "null", "encapsed_string", "integer", "float",
                     "boolean", "member_access_expression", "identifier", "member_expression", "class_constant_access_expression",
                     "name", "qualified_name", "interpolated_string_expression", "template_string"}
RETURN_TYPES = {"return_statement"}


def table_arm(n) -> bool:
    """A switch arm / case that only maps a key to a constant (`X => "x"`, `case X: return "x";`): table-like code,
    one lookup rather than an independent path to test. Counted once per switch, not per arm."""
    named = [c for c in n.named_children if c.type != "comment"]
    if n.type in {"switch_expression_arm", "match_conditional_expression"}:
        val = named[-1] if named else None
        return val is not None and val.type in TABLE_VALUE_TYPES
    body = [c for c in named if c.type not in {"case_switch_label", "switch_label", "constant_pattern", "default_switch_label"}]
    stmts = [c for c in body if c.type.endswith("statement")]
    if len(stmts) != 1 or stmts[0].type not in RETURN_TYPES:
        return False
    vals = [c for c in stmts[0].named_children if c.type != "comment"]
    return len(vals) == 1 and vals[0].type in TABLE_VALUE_TYPES


def logic_ops(n) -> int:
    """1 when `n` is a binary expression whose operator is a short-circuit / coalesce operator."""
    if n.type != "binary_expression":
        return 0
    return int(any(not c.is_named and c.type in LOGIC_OPS for c in n.children))


def identifiers(n, src: bytes, types=("identifier", "variable_name", "shorthand_property_identifier_pattern")):
    out, stack = set(), [n]
    while stack:
        x = stack.pop()
        if x.type in types:
            out.add(text(x, src))
        stack.extend(x.children)
    return out


@dataclass
class Frame:
    node: object
    coll: str | None = None          # normalized text of the iterated collection, when known
    vars: set = field(default_factory=set)  # loop variables (for "invariant" checks)
    each: bool = False               # iterates a collection (N+1 relevant); False for while/do/plain for
    body: object = None              # only this subtree runs per iteration


@dataclass
class Unit:
    node: object
    name: str
    cc: int = 1
    deep: tuple | None = None        # (node, depth) of the first node over the limit
    max_depth: int = 0


class Spec:
    MODULE = "?"                      # performance findings
    QUALITY_MODULE = "?"              # DEEP_NESTING / HIGH_COMPLEXITY findings
    FUNCS: set = set()
    ANON_FUNCS: set = set()
    UNIT_PARENTS: set = set()         # an anonymous function under one of these is its own unit
    NEST: set = set()
    LOOPS: set = set()
    CALLS: set = set()

    def prepare(self, root, src: bytes) -> dict:
        return {}

    def unit_name(self, n, src: bytes) -> str:
        name = n.child_by_field_name("name")
        return text(name, src) if name is not None else "<anonymous>"

    def is_else_if(self, n) -> bool:
        p = n.parent
        if n.type != "if_statement" or p is None:
            return False
        if p.type == "else_clause":
            return True
        alt = p.child_by_field_name("alternative") if p.type == "if_statement" else None
        return alt is not None and alt.id == n.id

    def decisions(self, n, src: bytes) -> int:
        return 0

    def loop_frame(self, n, src: bytes) -> Frame:
        return Frame(n, body=n.child_by_field_name("body"))

    def callback_frame(self, fn, src: bytes) -> Frame | None:
        return None

    def query_sink(self, call, src: bytes, ctx: dict) -> str | None:
        return None

    def lookup(self, call, src: bytes, ctx: dict) -> str | None:
        return None

    def invariant(self, n, src: bytes, ctx: dict, frames: tuple) -> tuple[str, str] | None:
        return None


def _finding(spec: Spec, rule: str, node, confidence: float, source: str, guard: str, sink: str, reason: str):
    f = make_finding(rule, node.start_point[0] + 1, severity="low", confidence=confidence,
                     source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = spec.QUALITY_MODULE if rule in QUALITY_RULES else spec.MODULE
    return f


def analyze(spec: Spec, root, src: bytes, thresholds: dict | None = None,
            focuses=("quality", "performance")) -> list[dict]:
    """Structure rules when "quality" is in `focuses`, loop rules when "performance" is."""
    max_depth = threshold(thresholds, "max_nesting_depth")
    max_cc = threshold(thresholds, "max_cyclomatic_complexity")
    out = _walk(spec, root, src, max_depth, max_cc)
    keep = (set(QUALITY_RULES) if "quality" in focuses else set()) |         (set(PERFORMANCE_RULES) if "performance" in focuses else set())
    return [f for f in out if f["rule"] in keep]


def _walk(spec: Spec, root, src: bytes, max_depth: int, max_cc: int) -> list[dict]:
    ctx = spec.prepare(root, src)
    out: list[dict] = []
    units: list[Unit] = []
    query_frames: set[int] = set()
    stack = [(root, None, 0, ())]
    while stack:
        n, unit, depth, frames = stack.pop()
        t = n.type
        body_frames = None  # frames that apply only to the loop body
        if t in spec.FUNCS:
            anon = t in spec.ANON_FUNCS
            fbody = n.child_by_field_name("body")
            # Block-bodied lambdas (route handlers, callbacks) are their own unit for nesting / complexity;
            # expression lambdas stay part of the enclosing function. Loop frames flow into lambdas only.
            own_unit = unit is None or not anon or (n.parent is not None and n.parent.type in spec.UNIT_PARENTS) \
                or (fbody is not None and fbody.type in BLOCK_BODIES)
            cb = spec.callback_frame(n, src)
            if own_unit:
                unit = Unit(n, spec.unit_name(n, src))
                units.append(unit)
                depth = 0
            if not anon:
                frames = ()
            if cb is not None:
                same = next((o for o in frames if cb.coll and o.coll == cb.coll), None)
                if same is not None:
                    out.append(_nested(spec, n, cb.coll))
                frames = frames + (cb,)
        elif unit is not None:
            unit.cc += spec.decisions(n, src)
        if t in spec.NEST and unit is not None and not spec.is_else_if(n):
            depth += 1
            unit.max_depth = max(unit.max_depth, depth)
            if depth > max_depth and unit.deep is None:
                unit.deep = (n, depth)
        if t in spec.LOOPS:
            fr = spec.loop_frame(n, src)
            if fr.coll and any(o.coll == fr.coll for o in frames):
                out.append(_nested(spec, n, fr.coll))
            body_frames = frames + (fr,)
        if frames:
            if t in spec.CALLS:
                each = next((f for f in reversed(frames) if f.each), None)
                q = spec.query_sink(n, src, ctx) if each is not None else None
                if q and each.node.id not in query_frames and not BATCH_RE.search(each.coll or ""):
                    query_frames.add(each.node.id)
                    out.append(_finding(
                        spec, "QUERY_IN_LOOP", n, 0.75, f"{q} inside a loop",
                        f"one call per item of {each.coll or 'the loop'}", "database / network round-trip",
                        "N+1: each iteration pays a round-trip. Load everything in one query (IN / JOIN / Include / "
                        "eager load / batch endpoint) before the loop, then look items up in memory."))
                lk = spec.lookup(n, src, ctx)
                if lk:
                    out.append(_finding(
                        spec, "LINEAR_LOOKUP_IN_LOOP", n, 0.7, f"{lk} inside a loop",
                        "linear scan of a list on every iteration (O(n*m))", "CPU",
                        "Build a set / dictionary / keyed array once before the loop and look up in O(1) "
                        "(HashSet, Set, Map, array_flip + isset)."))
        inv = spec.invariant(n, src, ctx, frames)
        if inv:
            out.append(_finding(spec, "LOOP_INVARIANT_WORK", n, 0.8, inv[0], inv[1], "CPU / allocations",
                                "This work is repeated on every iteration although its result does not change "
                                "(or grows quadratically); hoist it out of the loop or use a builder."))
        body = body_frames[-1].body if body_frames is not None else None
        for c in reversed(n.children):
            fr = body_frames if (body_frames is not None and body is not None and c.id == body.id) else frames
            stack.append((c, unit, depth, fr))
    for u in units:
        if u.deep is not None:
            node, d = u.deep
            out.append(_finding(
                spec, "DEEP_NESTING", node, 1.0, f"function '{u.name}' nests control flow {u.max_depth} levels deep",
                f"exceeds {max_depth} levels", "readability / reviewability",
                "Deeply nested branches hide edge cases; use guard clauses (early return / continue) or extract "
                "the inner block into a helper."))
        if u.cc > max_cc:
            out.append(_finding(
                spec, "HIGH_COMPLEXITY", u.node, 1.0, f"function '{u.name}' has cyclomatic complexity {u.cc}",
                f"exceeds {max_cc}", "testability / reviewability",
                "Too many independent paths to test or review; split by responsibility or replace branch "
                "chains with lookup tables / polymorphism."))
    return out


def _nested(spec: Spec, node, coll: str) -> dict:
    return _finding(spec, "NESTED_LOOP_SAME_COLLECTION", node, 0.8, f"inner loop over '{coll}'",
                    "an enclosing loop already iterates the same collection", "CPU (O(n^2))",
                    "Comparing every element with every other is quadratic; group or index the collection once "
                    "(dictionary / Set / GroupBy / keyed array) and do a single pass.")
