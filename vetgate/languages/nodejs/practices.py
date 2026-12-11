"""nodejs debug / quality / practices rules (all low; reported, never blocking)."""
import re

from .common import NEXT_HANDLER_NAMES, FUNCTION_LIKE, callee, call_args, enclosing, iter_nodes, line_of, make_finding, node_text

SYNC_FS = {"readFileSync", "writeFileSync", "appendFileSync", "existsSync", "readdirSync", "statSync",
           "mkdirSync", "unlinkSync", "copyFileSync", "execSync", "spawnSync"}


def _f(rule, node, module, **kw):
    f = make_finding(rule, line_of(node), severity="low", **kw)
    f["module"] = module
    return f


_REQ_PARAMS = {"req", "request", "ctx", "context"}
_RES_PARAMS = {"res", "response", "reply", "next"}
_NEST_ROUTE_DECORATORS = {"Get", "Post", "Put", "Patch", "Delete", "All", "Head", "Options"}


def _is_request_function(fn, src: bytes) -> bool:
    """A function that is a request handler by shape: Next.js `export function POST()`, Nest `@Get()` method, or the
    (req, res[, next]) / (request, reply) / (ctx, next) signature of Express, Fastify and Koa handlers and middleware."""
    name = _fn_name(fn, src)
    if name in NEXT_HANDLER_NAMES:
        return True
    if fn.type == "method_definition" and any(
            c.type == "decorator" and re.match(r"@(\w+)", node_text(c, src)) and
            re.match(r"@(\w+)", node_text(c, src)).group(1) in _NEST_ROUTE_DECORATORS for c in fn.children):
        return True
    plist = fn.child_by_field_name("parameters")
    if plist is None:
        return False
    names = []
    for c in plist.children:
        if c.type == "required_parameter" or c.type == "optional_parameter":
            c = c.child_by_field_name("pattern") or c
        if c.type == "identifier":
            names.append(node_text(c, src))
    return len(names) >= 2 and names[0] in _REQ_PARAMS and names[1] in _RES_PARAMS


def _in_handler(node, src: bytes) -> bool:
    fn = enclosing(node, FUNCTION_LIKE)
    while fn is not None:
        if _is_request_function(fn, src):
            return True
        p = fn.parent
        if p is not None and p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
            recv, name = callee(p.parent, src)
            if name in {"get", "post", "put", "patch", "delete", "all", "use"}:
                return True
        fn = enclosing(fn, FUNCTION_LIKE)
    return False


def _fn_name(n, src: bytes) -> str | None:
    if n.type in {"function_declaration", "method_definition", "generator_function_declaration"}:
        name = n.child_by_field_name("name")
        return node_text(name, src) if name is not None else None
    if n.type in {"arrow_function", "function_expression"} and n.parent is not None and             n.parent.type == "variable_declarator":
        name = n.parent.child_by_field_name("name")
        return node_text(name, src) if name is not None and name.type == "identifier" else None
    return None


def _self_call(fn, name: str, src: bytes):
    body = fn.child_by_field_name("body")
    if body is None:
        return None
    for c in iter_nodes(body):
        if c.type == "call_expression":
            recv, cname = callee(c, src)
            if cname == name and recv == ("this" if fn.type == "method_definition" else "") and enclosing(c, FUNCTION_LIKE).id == fn.id:
                return c
    return None


def _own_awaits(fn) -> bool:
    """An await in fn's own body (not in a nested function)."""
    stack = list(fn.children)
    while stack:
        c = stack.pop()
        if c.type == "await_expression":
            return True
        if c.type not in FUNCTION_LIKE:
            stack.extend(c.children)
    return False


def _async_callback_awaits(call, src: bytes) -> bool:
    args = call_args(call)
    return bool(args) and args[0].type in {"arrow_function", "function_expression"} and \
        node_text(args[0], src).lstrip().startswith("async") and _own_awaits(args[0])


def _in_async_fn(node, src: bytes) -> bool:
    fn = enclosing(node, FUNCTION_LIKE)
    if fn is None:
        return False
    if fn.type == "method_definition":
        return any(c.type == "async" for c in fn.children)
    return node_text(fn, src).lstrip().startswith("async")


def _catches_everything(fn) -> bool:
    """The whole body is one try/catch whose catch never rethrows: the returned promise cannot reject."""
    body = fn.child_by_field_name("body")
    stmts = [c for c in body.named_children if c.type != "comment"] if body is not None else []
    if len(stmts) != 1 or stmts[0].type != "try_statement":
        return False
    h = stmts[0].child_by_field_name("handler")
    return h is not None and not any(c.type == "throw_statement" for c in iter_nodes(h))


PROMISE_TYPE_RE = re.compile(r"=>\s*Promise\s*<")


def _promise_names(root, src: bytes) -> set[str]:
    """Names this file proves return a promise: async functions / methods / arrow constants, and parameters or
    fields typed `(...) => Promise<T>`."""
    out = set()
    for n in iter_nodes(root):
        t = n.type
        if t in {"function_declaration", "method_definition"} and any(c.type == "async" for c in n.children):
            nm = n.child_by_field_name("name")
            if nm is not None and not _catches_everything(n):
                out.add(node_text(nm, src))
        elif t == "variable_declarator":
            v, nm = n.child_by_field_name("value"), n.child_by_field_name("name")
            if v is not None and nm is not None and nm.type == "identifier" and \
                    v.type in {"arrow_function", "function_expression"} and node_text(v, src).lstrip().startswith("async") \
                    and not _catches_everything(v):
                out.add(node_text(nm, src))
        elif t in {"required_parameter", "optional_parameter", "public_field_definition", "property_signature"}:
            ty = n.child_by_field_name("type")
            nm = n.child_by_field_name("pattern") or n.child_by_field_name("name")
            if ty is not None and nm is not None and PROMISE_TYPE_RE.search(node_text(ty, src)):
                out.add(node_text(nm, src))
    return out


def _parse_only(catch, src: bytes) -> bool:
    from ...errdetail import parse_only_try
    return parse_only_try(catch, src)


def _only_bare_returns(body) -> bool:
    """A catch body that is nothing but `return;`: the error is dropped exactly as in an empty catch."""
    stmts = [c for c in body.named_children]
    return bool(stmts) and all(c.type == "return_statement" and not c.named_children for c in stmts)


def analyze(root, src: bytes, focuses: list[str], path=None, **_) -> list[dict]:
    out: list[dict] = []
    promise_names = None
    if "practices" in focuses:
        from . import errmw
        out += errmw.analyze(root, src, path)
    for n in iter_nodes(root):
        t = n.type
        if "quality" in focuses and t in FUNCTION_LIKE:
            name = _fn_name(n, src)
            call = _self_call(n, name, src) if name else None
            if call is not None:
                out.append(_f("SELF_RECURSION", call, "nodejs-quality", source=f"{name}() calls itself",
                              guard="recursion depth depends on the input", sink="call stack",
                              reason="Deep or malformed input (nested JSON, cyclic data) overflows the stack; use a loop "
                                     "with an explicit stack, or a depth limit."))
        if t == "call_expression":
            recv, name = callee(n, src)
            if "debug" in focuses and recv == "console" and name in {"log", "debug", "dir", "trace", "table"}:
                out.append(_f("DEBUG_CONSOLE_OUTPUT", n, "nodejs-debug", source=f"console.{name}(...)",
                              guard="debug print instead of a logger", sink="process stdout",
                              reason="Leftover console output skips log levels and redaction and can leak request data."))
            if "practices" in focuses:
                if name in SYNC_FS and _in_handler(n, src):
                    out.append(_f("SYNC_IO_IN_HANDLER", n, "nodejs-practices", source=f"{name}(...) inside a request handler",
                                  guard="blocking I/O on the event loop", sink="all concurrent requests",
                                  reason="Sync I/O in a handler blocks every other request until it finishes; use the async API."))
                if name == "then" and n.parent is not None and n.parent.type == "expression_statement" and \
                        ".catch(" not in node_text(n, src) and len(call_args(n)) < 2:
                    out.append(_f("PROMISE_WITHOUT_CATCH", n, "nodejs-practices", source=".then(...) with no .catch()",
                                  guard="rejection not handled", sink="unhandled promise rejection",
                                  reason="An unhandled rejection crashes the process (Node 15+) or silently loses the error. Add .catch or await in try/catch."))
                if name == "forEach" and _async_callback_awaits(n, src):
                    out.append(_f("ASYNC_FOREACH", n, "nodejs-practices", source="forEach(async (...) => { await ... })",
                                  guard="forEach ignores the promises its callback returns",
                                  sink="unawaited work and unhandled rejections",
                                  reason="The caller continues before the work finishes and a rejection is unhandled "
                                         "(it crashes Node 15+). Use a for-of loop with await, or await Promise.all(items.map(fn))."))
                if n.parent is not None and n.parent.type == "expression_statement" and _in_async_fn(n, src):
                    if promise_names is None:
                        promise_names = _promise_names(root, src)
                        from .errmw import imported_promise_names
                        promise_names |= imported_promise_names(root, src, path)
                    fnode = n.child_by_field_name("function")
                    if recv in {"", "this"} and name in promise_names and fnode is not None and \
                            fnode.type != "await_expression":  # TS reads `await f<T>(x)` as a call on the await
                        out.append(_f("FLOATING_PROMISE", n, "nodejs-practices", source=f"{name}(...) not awaited",
                                      guard="promise-returning call with no await, return, void or .catch",
                                      sink="unhandled promise rejection",
                                      reason="A rejection is never observed (it crashes Node 15+) and the response "
                                             "is sent before the work finishes. await it, or mark a deliberate "
                                             "fire-and-forget with void and a .catch that logs."))
                if name == "exit" and recv == "process" and _in_handler(n, src):
                    out.append(_f("PROCESS_EXIT_IN_HANDLER", n, "nodejs-practices", source="process.exit() in a request handler",
                                  guard="request input can stop the server", sink="service availability",
                                  reason="One bad request takes the whole server down; return an error response instead."))
        elif t == "new_expression":
            _, name = callee(n, src)
            if "practices" in focuses and name == "Buffer":
                out.append(_f("DEPRECATED_BUFFER_CTOR", n, "nodejs-practices", source="new Buffer(...)",
                              guard="deprecated, may expose uninitialized memory", sink="memory contents",
                              reason="new Buffer(n) can return uninitialized memory; use Buffer.alloc / Buffer.from."))
            if "practices" in focuses and name == "Promise":
                args = call_args(n)
                if args and args[0].type in {"arrow_function", "function_expression"} and \
                        node_text(args[0], src).lstrip().startswith("async"):
                    out.append(_f("ASYNC_PROMISE_EXECUTOR", n, "nodejs-practices", source="new Promise(async (...) => ...)",
                                  guard="async executor", sink="error propagation",
                                  reason="Errors thrown inside an async executor are not turned into rejections; the promise may never settle."))
        elif t == "catch_clause" and "quality" in focuses:
            body = n.child_by_field_name("body")
            if body is not None and (not [c for c in body.children if c.is_named] or _only_bare_returns(body) and
                                     not _parse_only(n, src)):
                out.append(_f("EMPTY_CATCH_BLOCK", n, "nodejs-quality",
                              source="catch { }" if not body.named_children else "catch { return; }",
                              guard="error swallowed with no logging, rethrow or comment", sink="error handling",
                              reason="Swallowed errors hide failures; log, rethrow, or add a comment saying why ignoring is safe."))
        elif t == "comment" and "debug" in focuses:
            txt = node_text(n, src)
            if re.search(r"^(?://+|/\*+|\*)\s*(TODO|FIXME|HACK|XXX)\b|\b(TODO|FIXME|HACK|XXX)\s*[:(]", txt) and \
                    re.search(r"(?i)auth|permission|role|admin|validat|sanitiz|csrf|cors|ssl|tls|cert|token|secret|password|security|bypass|skip|disable", txt):
                out.append(_f("SECURITY_BYPASS_TODO", n, "nodejs-debug", source=txt.strip("/* ")[:100],
                              guard="pending marker on a security-relevant path", sink="auth / validation control flow",
                              reason="TODO/FIXME next to auth or validation usually means a check was skipped to make code run."))
    return out
