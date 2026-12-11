"""csharp-quality: resilience and maintainability signals (low severity, opt-in)."""
import re

from ...thresholds import get as threshold
from .common import (HTTP_ATTR_NAMES, MAP_METHODS, call_arguments, enclosing, extract_attribute_names,
                     has_descendant_type, invocation_name, iter_nodes, line_of, make_finding, node_text)

MODULE = "csharp-quality"
SEVERITY = "low"


# Kinds an ASP.NET Core exception handler / filter covers (event handlers, hosted services and Functions it does not).
HTTP_KINDS = {"endpoint", "controller action", "minimal-API handler"}
# A file-local handler (minimal-API Program.cs) proves it even in hook / --diff scope, where the project walk is off.
EXC_HANDLER_RE = re.compile(r"\bUseExceptionHandler\b|\bAddExceptionHandler\b|\bIExceptionHandler\b|\bAddProblemDetails\b|"
                            r"\bUseProblemDetails\b|\bIAsyncExceptionFilter\b|\bIExceptionFilter\b|"
                            r"\bExceptionFilterAttribute\b|\bUseMiddleware\s*<\s*\w*Exception\w*\s*>")
EVENT_ARGS_RE = re.compile(r"object\??\s+\w+\s*,\s*[\w.]*EventArgs\b")
CONTROLLER_ATTRS = {"ApiController", "ApiControllerAttribute", "Controller", "ControllerAttribute"}



def _parse_only(catch, src: bytes) -> bool:
    from ...errdetail import parse_only_try
    return parse_only_try(catch, src)

def _map_groups(root, src: bytes) -> set[str]:
    """Method groups passed to app.Map*(route, Handler) (minimal-API endpoints declared as methods)."""
    out = set()
    for n in iter_nodes(root):
        if n.type == "invocation_expression" and invocation_name(n, src)[1] in MAP_METHODS:
            for a in call_arguments(n)[1:]:
                if a.type in {"identifier", "member_access_expression"}:
                    out.add(node_text(a, src).split(".")[-1])
    return out


def _is_controller(cls, src: bytes) -> bool:
    if cls is None:
        return False
    name = cls.child_by_field_name("name")
    if name is not None and node_text(name, src).endswith("Controller"):
        return True
    if extract_attribute_names(cls, src) & CONTROLLER_ATTRS:
        return True
    bl = next((c for c in cls.children if c.type == "base_list"), None)
    bases = [node_text(c, src).split("<")[0].strip() for c in bl.children if c.is_named] if bl is not None else []
    return any(b.endswith(("Controller", "ControllerBase")) for b in bases)


def _entry_point(n, src: bytes, mname: str, groups: set[str]) -> str | None:
    """Why an async method is an entry point whose exceptions reach the framework (None: an ordinary method,
    whose caller can still handle the exception)."""
    attrs = extract_attribute_names(n, src)
    mods = {node_text(c, src) for c in n.children if c.type == "modifier"}
    params = n.child_by_field_name("parameters")
    ptxt = node_text(params, src) if params is not None else ""
    if attrs & {"Function", "FunctionAttribute"}:  # Azure Functions: ASP.NET Core middleware does not run here
        return "function"
    if attrs & HTTP_ATTR_NAMES:  # [Http*] actions
        return "endpoint"
    if mname in groups:
        return "minimal-API handler"
    if mname == "ExecuteAsync" and "override" in mods:
        return "hosted service entry point"
    if EVENT_ARGS_RE.search(ptxt):
        return "event handler"
    if n.type == "method_declaration" and "public" in mods and not mods & {"static", "override", "abstract"} \
            and "NonAction" not in attrs and _is_controller(enclosing(n, {"class_declaration"}), src):
        return "controller action"
    return None


def _handler_lambda(n, src: bytes) -> str | None:
    """Async lambda passed to app.Map*(...) or subscribed to an event (x.Ev += async (s, e) => {...})."""
    parent = n.parent
    if parent is not None and parent.type == "argument":
        inv = enclosing(parent, {"invocation_expression"})
        if inv is not None and invocation_name(inv, src)[1] in MAP_METHODS:
            return "minimal-API handler"
    if parent is not None and parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if left is not None and "+=" in src[left.end_byte:n.start_byte].decode("utf-8", errors="ignore"):
            return "event handler"
    return None


def _unguarded(body) -> bool:
    return not has_descendant_type(body, "try_statement") and not has_descendant_type(body, "throw_statement")


def _async_finding(n, what: str, kind: str) -> dict:
    return make_finding(
        "ASYNC_NO_TRY_CATCH", line_of(n),
        source=f"async {kind} '{what}'",
        guard="no local try/catch or explicit throw boundary",
        sink="awaited I/O failure path",
        reason=("Exceptions from awaited calls reach the framework unhandled; acceptable when a global "
                "middleware / exception handler covers them, otherwise add a local error boundary."),
    )


HOST_ROOT_RE = re.compile(r"\bWebApplication\s*\.\s*Create(?:Slim)?Builder\b|\bWebHost\s*\.\s*CreateDefaultBuilder\b|"
                          r"\bConfigureWebHost(?:Defaults)?\b|\bUseStartup\s*<|\bvoid\s+Configure\s*\(\s*IApplicationBuilder\b")


def _framework_handles(code: str, path) -> bool:
    if EXC_HANDLER_RE.search(code):
        return True
    # Decision 6.1 (2026-12-10): no project context (hook / --diff, lone file, no git, overrun walk) counts as handled,
    # since an ASP.NET Core app almost always has a global handler; only a walked project without one is reported.
    from ...projectfacts import has_fact, proves_fact
    if not has_fact(path, "cs_exception_handler"):
        # r1-err: "no handler" is only knowable where the host is visible. A tree without Program.cs / Startup
        # (a class library, a slice of an app) registers its handler elsewhere: unknown counts as handled.
        return not (HOST_ROOT_RE.search(code) or proves_fact(path, "cs_host_root"))
    return True


def analyze(root, src: bytes, code: str, thresholds: dict | None = None, path=None, **_) -> list[dict]:
    max_lines = threshold(thresholds, "overlong_method_lines")
    out: list[dict] = []
    handled: list[bool] = []  # lazy: the project walk runs only when an HTTP handler would be reported

    def http_handled() -> bool:
        if not handled:
            handled.append(_framework_handles(code, path))
        return handled[0]

    groups = _map_groups(root, src) if "Map" in code else set()
    for n in iter_nodes(root):
        t = n.type
        if t == "lambda_expression":
            body = n.child_by_field_name("body")
            head = src[n.start_byte:body.start_byte].decode("utf-8", errors="ignore") if body is not None else ""
            if body is not None and body.type == "block" and re.search(r"\basync\b", head) and _unguarded(body):
                kind = _handler_lambda(n, src)
                if kind and not (kind in HTTP_KINDS and http_handled()):
                    out.append(_async_finding(n, "lambda", kind))
        if t in {"method_declaration", "local_function_statement"}:
            name_node = n.child_by_field_name("name")
            mname = node_text(name_node, src) if name_node is not None else "?"
            body = n.child_by_field_name("body")
            # modifiers, not the text before the first "{": a route template ([HttpPost("{id}")]) holds one (6.8 + 6.1)
            mods = {node_text(c, src) for c in n.children if c.type == "modifier"}
            # entry points only: an ordinary async method's caller can still handle the exception
            if "async" in mods and body is not None and body.type == "block" and _unguarded(body):
                kind = _entry_point(n, src, mname, groups)
                if kind and not (kind in HTTP_KINDS and http_handled()):
                    out.append(_async_finding(n, mname, kind))
            if body is not None:
                n_lines = body.end_point[0] - body.start_point[0] + 1
                if n_lines > max_lines:  # branch density is HIGH_COMPLEXITY (perf.py)
                    out.append(make_finding(
                        "OVERLONG_METHOD", line_of(n),
                        source=f"method '{mname}' ({n_lines} lines)",
                        guard=f"exceeds {max_lines} lines",
                        sink="maintainability / reviewability",
                        reason=("Long methods (common in unrefactored LLM output) hide edge cases "
                                "and make diffs hard to review; extract cohesive helpers."),
                    ))
        elif t == "catch_clause":
            body = n.child_by_field_name("body") or next((c for c in n.children if c.type == "block"), None)
            if body is None:
                continue
            inner = [c for c in body.children if c.is_named]
            decl = next((c for c in n.children if c.type == "catch_declaration"), None)
            # `catch { return; }` drops the exception exactly like an empty catch (r2-err); a cancellation catch that
            # just stops is the normal shutdown path
            bare_return = bool(inner) and all(c.type == "return_statement" and not c.named_children for c in inner) and \
                not (decl is not None and re.search(r"Cancel", node_text(decl, src))) and \
                not any(c.type == "catch_filter_clause" for c in n.children) and not _parse_only(n, src)
            if not inner or bare_return:
                out.append(make_finding(
                    "EMPTY_CATCH_BLOCK", line_of(n),
                    source=f"catch {node_text(decl, src) if decl is not None else '(all)'}" + (" { return; }" if inner else ""),
                    guard="exception swallowed: no logging, rethrow or recovery (and no explaining comment)",
                    sink="error handling",
                    reason=("Silently swallowed exceptions hide failures and leave state half-updated; log, "
                            "rethrow, or add a comment stating why ignoring is safe."),
                ))
    for f in out:
        f["severity"] = SEVERITY
        f["module"] = MODULE
    return out
