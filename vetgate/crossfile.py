"""Cross-file (inter-module) taint summaries, shared by every language pack.

A single-file rule cannot see `orderService.find(req.query.id)` land in a SQL string inside `services/orders.js`: each
file alone looks fine. This module holds the language-neutral half of the fix:

* the summary data shape: for every function a file exports, which parameters reach which sink kind without a guard
  (`SinkFlow`) and what its return value carries (`ReturnFlow`: request data produced inside, or a parameter, with the
  sink kinds it was already sanitized for);
* the cache: summaries are keyed by resolved path + (mtime, size) and held per project root, like
  `vetgate/projectfacts.py`. Every failure (unreadable file, parse error, too big, import cycle, depth limit, any
  exception inside a pack's builder) answers "no summary", and the caller falls back to single-file behaviour.

A language pack plugs in a `Provider` (see below) and keeps everything language-specific (import resolution, export
tables, the taint engine that builds a summary) to itself. The pack decides when a call needs a summary; this module
only guarantees bounded, cached, failure-silent lookups.

Pack contract (C# and PHP implement the same three methods):

    class Provider:
        language: str
        def resolve(self, importer: Path, spec: str) -> Path | None
            # import / require / using / use specifier -> the file that defines it (None: not a project file)
        def summarize(self, path: Path, source: bytes) -> FileSummary | None
            # cheap stage: exports + parameter names + ReturnFlow of every exported function
        def compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None
            # expensive stage, only asked for when a caller passes tainted data: fills FnSummary.sinks by running the
            # pack's existing per-file taint engine with every parameter of every exported function seeded
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_DEPTH = 3            # summaries built inside summaries (a -> b -> c -> d)
MAX_FILE_BYTES = 600_000  # bigger files are bundles / generated code: never summarized
MAX_FILES = 6000         # entries kept before the cache is dropped
MAX_SECONDS = None       # optional wall budget for one summary build (None: unlimited)


@dataclass
class Carrier:
    """One way a value carries data out of (or through) a function."""
    param: int | None = None       # parameter index the data comes from; None: produced inside the callee
    pfield: str | None = None      # field of the request-like parameter (body, query...) when only that field flows
    origin: str | None = None      # param is None: the callee's own origin text ("HTTP request data 'req.query.f'")
    safe: tuple[str, ...] = ()     # sink kinds the value is already sanitized for on its way out


@dataclass
class ReturnFlow:
    whole: list[Carrier] = field(default_factory=list)
    fields: dict[str, list[Carrier]] = field(default_factory=dict)
    # what the return carries for sinks where request data must control the START of the value (ssrf, redirect): a
    # guard like `p.startsWith('/') ? p : '/'` cleans it there and nowhere else
    lead_whole: list[Carrier] = field(default_factory=list)
    lead_fields: dict[str, list[Carrier]] = field(default_factory=dict)

    def empty(self) -> bool:
        return not (self.whole or any(self.fields.values()) or self.lead_whole or any(self.lead_fields.values()))


@dataclass
class SinkFlow:
    """Parameter `param` (or its `pfield` field) reaches a sink of `kind` at file:line with no guard on the way."""
    param: int
    kind: str                      # sql, cmd, path, ssrf, redirect, xss, code, nosql ...
    rule: str
    file: str                      # the file that holds the sink (the callee, or a file it calls into)
    line: int
    severity: str
    confidence: float
    sink: str
    guard: str
    reason: str
    pfield: str | None = None
    mode: str = "any"              # "leading": request data must control the start of the value (ssrf, redirect)
    chain: str = ""                # "services/orders.js:find -> db.js:run" for sinks reached through further files
    safe: tuple = ()               # pseudo kinds the probe origin carried (e.g. "uploadpath": the value was an uploaded file's server path)


@dataclass
class FnSummary:
    key: str
    name: str
    params: list[str]
    line: int
    returns: ReturnFlow = field(default_factory=ReturnFlow)
    sinks: list[SinkFlow] = field(default_factory=list)
    writes: dict[str, str] = field(default_factory=dict)  # "<param>:<path>" -> origin: request data the function stores on a parameter (middleware: req.x, res.locals.x, ctx.state.x)
    lazy: object = None            # callable(FnSummary) that fills `returns` and `writes` on first use (probing every function up front is the expensive part)
    guards: list[int] = field(default_factory=list)  # parameters this function validates: it throws, or returns a boolean, on a failed content check of them
    guard_text: str = ""          # source text of the checks behind `guards` (the caller matches its sink-specific patterns against it)
    unknown: bool = False          # the summary could not be built within budget: callers fall back to single-file behaviour (generic pass-through), never to "clean"
    strict_guards: list[int] = field(default_factory=list)  # subset of `guards` whose check is structural (fixed collection / anchored pattern): protects every sink kind
    readsrequest: bool = True      # the body mentions request-like data (a call with clean arguments may still return some)
    htmlish: bool = False          # the function builds HTML markup (a tag in its body): a caller may send what it returns
    sqlish: bool = False           # the function builds SQL text (its body holds SQL keywords): a caller may execute what it returns


def _ensure(self) -> None:
    f, self.lazy = self.lazy, None
    if f is not None:
        f(self)


FnSummary.ensure = _ensure  # type: ignore[attr-defined]


@dataclass
class Export:
    """What a name exported by a file stands for. Kinds: fn, class, instance, object, module, ref, interface."""
    kind: str
    fn: str | None = None                                  # fn: key in FileSummary.fns
    members: dict[str, "Export"] = field(default_factory=dict)  # class: methods / object: props / module: named exports
    ctor: str | None = None                                # class: key of its constructor
    ref: tuple[str, str] | None = None                     # ref: (specifier, imported name) resolved from the declaring file
    cls: "Export | None" = None                            # instance: its class
    default: "Export | None" = None                        # module: ESM default export
    value: "Export | None" = None                          # module: CommonJS `module.exports = value`
    star: list[str] = field(default_factory=list)          # module: `export * from 'spec'`
    ret: "Export | None" = None                            # fn: what calling it returns when that is an object of methods / an instance (factories)
    name: str = ""                                         # class / interface: its declared name


@dataclass
class FileSummary:
    path: str
    module: Export
    fns: dict[str, FnSummary] = field(default_factory=dict)
    sinks_state: str = ""          # "", "busy", "done"
    partial: bool = False          # built while a cycle / the depth limit cut a lookup short: not cached
    rel: str = ""                  # display path (relative to the project root)
    fill_seconds: float = 0.0      # wall time spent filling lazy per-function summaries of this file (per-file budget; dies with the cache entry)


class _State:
    def __init__(self):
        self.by_root: dict[str, dict[str, tuple[tuple, FileSummary | None]]] = {}
        self.stack: list[str] = []
        self.cutoff = False
        self.count = 0


_state = _State()


def reset() -> None:
    """Drop every cached summary and the work-budget clocks (tests, long-lived processes): the next scan starts fresh."""
    global _state
    _state = _State()
    # The work budget is process-wide: a long test run would otherwise carry the time of earlier cases into later ones
    # and cut their lazy stages short (as csharp.xfile.reset already does for its own budget).
    _spent.clear()
    _started.clear()
    _last.clear()


def _sig(path: Path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def depth() -> int:
    return len(_state.stack)


def can_descend(path: Path) -> bool:
    """False when building a summary for `path` now would loop or go too deep (the lookup is then cut short)."""
    key = str(path)
    if key in _state.stack or len(_state.stack) >= MAX_DEPTH:
        _state.cutoff = True
        return False
    return True


def summary_of(provider, path: Path, root: str = "") -> FileSummary | None:
    """Cheap-stage summary of `path`, cached by (resolved path, mtime, size). None on any failure."""
    try:
        key = str(path)
        sig = _sig(path)
        if sig is None or sig[1] > MAX_FILE_BYTES:
            return None
        bucket = _state.by_root.setdefault(root, {})
        hit = bucket.get(key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        if not can_descend(path):
            return None
        _state.stack.append(key)
        saved, _state.cutoff = _state.cutoff, False
        result = None
        try:
            try:
                source = path.read_bytes()
                result = provider.summarize(path, source)
            except Exception:  # noqa: BLE001  (a broken file or pack bug must never break the scan)
                result = None
            if result is not None:
                result.partial = _state.cutoff
        finally:
            _state.stack.pop()
            _state.cutoff = saved or _state.cutoff
        if result is None or not result.partial:
            if _state.count > MAX_FILES:
                _state.by_root.clear()
                _state.count = 0
            bucket = _state.by_root.setdefault(root, {})
            bucket[key] = (sig, result)
            _state.count += 1
        return result
    except Exception:  # noqa: BLE001
        return None


def ensure_sinks(provider, summary: FileSummary, path: Path) -> bool:
    """Run the expensive stage once per summary. False when it could not run (cycle, depth, failure)."""
    if summary.sinks_state == "done":
        return True
    if summary.sinks_state == "busy" or not can_descend(path):
        return False
    summary.sinks_state = "busy"
    _state.stack.append(str(path))
    saved, _state.cutoff = _state.cutoff, False
    ok = False
    try:
        source = path.read_bytes()
        provider.compute_sinks(summary, path, source)
        ok = True
    except Exception:  # noqa: BLE001
        for fn in summary.fns.values():
            fn.sinks = []
    finally:
        _state.stack.pop()
        if _state.cutoff:
            summary.partial = True
        _state.cutoff = saved or _state.cutoff
        summary.sinks_state = "done" if ok else ""
    return ok



# ---- work budget shared by the language packs
# The lazy stages (summaries of other files, return probing, marker analysis of callee files) can cost more than the
# single-file scan on a big repository. Their total wall time per project is capped to a share of the time since the
# first one ran (and at least `floor` seconds, so small projects and every test / fixture never meet it). A caller that
# is refused treats the callee as unresolved: the single-file result, never "clean".
_spent: dict[str, float] = {}
_started: dict[str, float] = {}
_last: dict[str, float] = {}
_nest = [0]
GRACE_S = float(os.environ.get("VETGATE_XFILE_GRACE", "30"))  # no limit during the first seconds of a key
IDLE_RESET_S = 120.0  # a key unused for this long belongs to an earlier scan of the same process: start its clock again


def reset_budgets() -> None:
    """Start every work-budget clock again (JS here, C# in its own module) without dropping cached summaries.
    Called at the start of each scan: in a long-lived process (MCP, tests, a caller of cli.run) the clocks of an
    earlier scan would otherwise count against this one and cut its cross-file flows."""
    _spent.clear()
    _started.clear()
    _last.clear()
    try:
        from .languages.csharp import xfile as cs_xfile
    except ImportError:
        return
    cs_xfile._SPENT.clear()
    cs_xfile._STARTED.clear()


def over_budget(key: str, share: float, floor: float) -> bool:
    now = time.monotonic()
    if now - _last.get(key, now) > IDLE_RESET_S:
        _started.pop(key, None)
        _spent.pop(key, None)
    _last[key] = now
    t0 = _started.setdefault(key, now)
    if now - t0 < GRACE_S:
        return False  # a small scan is never limited: the budget exists for the huge ones, and cutting a short scan loses real flows
    return _spent.get(key, 0.0) > max(floor, share * (now - t0))


class timed:
    """Context manager: the time spent inside (outermost use only) is charged to `key`."""

    def __init__(self, key: str):
        self.key = key

    def __enter__(self):
        self.outer = _nest[0] == 0
        _nest[0] += 1
        self.t = time.monotonic()
        return self

    def __exit__(self, *exc):
        _nest[0] -= 1
        if self.outer:
            _spent[self.key] = _spent.get(self.key, 0.0) + time.monotonic() - self.t
        return False

def now() -> float:
    return time.monotonic()
