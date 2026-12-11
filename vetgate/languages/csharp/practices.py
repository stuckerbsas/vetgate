"""csharp-practices: .NET best-practice signals (low severity, opt-in / post-edit feedback)."""
import re

from .practices_more import analyze_more
from .common import (
    call_arguments, enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text,
)

MODULE = "csharp-practices"
SEVERITY = "low"

LOG_METHODS = {"LogTrace", "LogDebug", "LogInformation", "LogWarning", "LogError", "LogCritical", "Log"}
TASKISH_RE = re.compile(r"Async\(|\bTask\b|task\w*$|Task$", re.IGNORECASE)


def _is_async(method, src: bytes) -> bool:
    body = method.child_by_field_name("body")  # header up to the body: a route template `"{id}"` has a "{"
    header = src[method.start_byte:body.start_byte].decode("utf-8", errors="ignore") if body is not None         else node_text(method, src).split("{", 1)[0]
    header = header.split("=>", 1)[0]
    return bool(re.search(r"\basync\b", header))


def _await_outside_try(method) -> bool:
    """Some await in the method body (not in a nested lambda) is outside the body of a try that has a catch."""
    body = method.child_by_field_name("body")
    if body is None:
        return False
    stack = list(body.children)
    while stack:
        x = stack.pop()
        if x.type in {"lambda_expression", "anonymous_method_expression", "local_function_statement"}:
            continue
        if x.type == "try_statement" and any(c.type == "catch_clause" for c in x.children):
            continue  # its catch clauses / finally are not searched: a rare await there is accepted
        if x.type == "await_expression" and not re.match(rb"await\s+Task\s*\.\s*(?:Delay|Yield)\s*\(",
                                                          x.text or b""):
            return True  # Task.Delay / Task.Yield cannot fault (cancellation aside)
        stack.extend(x.children)
    return False


def _enclosing_method(node):
    return enclosing(node, {"method_declaration", "local_function_statement", "lambda_expression"})


def analyze(root, src: bytes, code: str, **_) -> list[dict]:
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t in {"method_declaration", "local_function_statement"}:
            ret = n.child_by_field_name("returns") or n.child_by_field_name("type")
            if ret is not None and node_text(ret, src) == "void" and _is_async(n, src):
                params = n.child_by_field_name("parameters")
                ptxt = node_text(params, src) if params is not None else ""
                # r3-err: qualified EventArgs types (System.Timers.ElapsedEventArgs) are event handlers too
                if not re.search(r"object\??\s+\w+\s*,\s*[\w.]*EventArgs", ptxt):
                    name = n.child_by_field_name("name")
                    out.append(make_finding(
                        "ASYNC_VOID", line_of(n),
                        source=f"async void '{node_text(name, src) if name else '?'}'",
                        guard="async method returns void (not an event handler)",
                        sink="unobserved exception path",
                        reason=("Exceptions from async void cannot be awaited or caught by the caller and crash the "
                                "process; return Task instead."),
                    ))
                elif _await_outside_try(n):
                    # r3-err: an event handler must be async void, so it has to catch its own failures
                    name = n.child_by_field_name("name")
                    out.append(make_finding(
                        "ASYNC_VOID", line_of(n),
                        source=f"async void event handler '{node_text(name, src) if name else '?'}'",
                        guard="await outside any try/catch in an async void event handler",
                        sink="unobserved exception path",
                        reason=("An exception escaping an async void handler is rethrown on the synchronization "
                                "context / thread pool and terminates the process. Wrap the handler body in "
                                "try/catch and log."),
                    ))
        elif t == "member_access_expression" and n.parent is not None and n.parent.type != "invocation_expression":
            # r1-err: `_repo.GetAsync(id).Result` blocks like .Wait() (a property, so not an invocation)
            nm, obj = n.child_by_field_name("name"), n.child_by_field_name("expression")
            if nm is not None and node_text(nm, src) == "Result" and obj is not None and \
                    obj.type == "invocation_expression" and invocation_name(obj, src)[1].endswith("Async"):
                out.append(make_finding(
                    "SYNC_OVER_ASYNC", line_of(n),
                    source=f"{invocation_name(obj, src)[1]}(...).Result",
                    guard="blocking wait on a Task instead of await",
                    sink="thread pool / request thread",
                    reason="Blocking on async work starves the thread pool and can deadlock; make the caller async and await.",
                ))
        elif t == "invocation_expression":
            recv, name = invocation_name(n, src)
            if name == "GetResult" and recv.endswith("GetAwaiter()") or (name == "Wait" and TASKISH_RE.search(recv)):
                out.append(make_finding(
                    "SYNC_OVER_ASYNC", line_of(n),
                    source=f"{recv.split('.')[-1] or recv}.{name}()",
                    guard="blocking wait on a Task instead of await",
                    sink="thread pool / request thread",
                    reason="Blocking on async work starves the thread pool and can deadlock; make the caller async and await.",
                ))
            elif recv.split(".")[-1] == "Thread" and name == "Sleep":
                m = _enclosing_method(n)
                if m is not None and _is_async(m, src):
                    out.append(make_finding(
                        "THREAD_SLEEP_IN_ASYNC", line_of(n),
                        source="Thread.Sleep(...) inside async method",
                        guard="blocking sleep instead of await Task.Delay",
                        sink="thread pool",
                        reason="Thread.Sleep blocks a pool thread for the whole delay; use await Task.Delay(..., ct).",
                    ))
            elif name in LOG_METHODS:
                args = call_arguments(n)
                msg = next((a for a in args if a.type in {"interpolated_string_expression", "string_literal",
                                                          "verbatim_string_literal", "binary_expression"}), None)
                if msg is not None and (msg.type == "interpolated_string_expression" or
                                        (msg.type == "binary_expression" and "+" in node_text(msg, src))):
                    out.append(make_finding(
                        "LOG_INTERPOLATION", line_of(n),
                        source=f"{name}({node_text(msg, src)[:50]}...)",
                        guard="interpolated/concatenated log message instead of a message template",
                        sink="structured logging",
                        reason=("Interpolation loses structured properties and always allocates; use "
                                "_log.LogX(\"... {Id}\", id)."),
                    ))
        elif t == "object_creation_expression":
            ctype = n.child_by_field_name("type")
            if ctype is not None and node_text(ctype, src).split(".")[-1] == "HttpClient":
                m = enclosing(n, {"method_declaration", "local_function_statement", "lambda_expression"})
                if m is not None and enclosing(n, {"constructor_declaration"}) is None:
                    out.append(make_finding(
                        "HTTPCLIENT_PER_CALL", line_of(n),
                        source="new HttpClient() inside a method",
                        guard="HttpClient created per call instead of IHttpClientFactory / shared instance",
                        sink="socket pool",
                        reason="Per-call HttpClient exhausts sockets (TIME_WAIT) under load; inject IHttpClientFactory.",
                    ))
        elif t == "throw_statement":
            catch = enclosing(n, {"catch_clause"})
            inner = [c for c in n.children if c.is_named]
            if catch is not None and inner and inner[0].type == "identifier":
                decl = next((c for c in catch.children if c.type == "catch_declaration"), None)
                dname = decl.child_by_field_name("name") if decl is not None else None
                if dname is not None and node_text(dname, src) == node_text(inner[0], src):
                    out.append(make_finding(
                        "THROW_EX_RESETS_STACK", line_of(n),
                        source=f"throw {node_text(inner[0], src)};",
                        guard="rethrow by variable instead of bare throw;",
                        sink="exception diagnostics",
                        reason="'throw ex;' resets the stack trace and hides where the error happened; use 'throw;'.",
                    ))
    out.extend(analyze_more(root, src))
    for f in out:
        f["severity"] = SEVERITY
        f["module"] = MODULE
    return out
