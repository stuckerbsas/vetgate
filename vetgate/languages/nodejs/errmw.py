"""Express error-middleware wiring and cross-file promise callees (nodejs-practices, all low).

ERROR_MIDDLEWARE_ARITY          an error handler written `(err, req, res)`: Express tells error middleware apart only by
                                its four parameters, so a three-parameter one runs as ordinary middleware (with the
                                error in the `req` slot) and never on an error
ERROR_MIDDLEWARE_BEFORE_ROUTES  a four-parameter error handler mounted with `.use()` before the routes of the same app /
                                router: errors raised by routes registered after it never reach it
ERROR_CALLBACK_IGNORED          an error-first callback `(err, data) => ...` that uses its result but never reads err
CLIENT_RELEASE_SKIPPED_ON_ERROR `client = await pool.connect()` released only on the success path (not in finally /
                                catch): an error in between leaks the pooled connection

`imported_promise_names()` extends FLOATING_PROMISE to callees imported from a project file (`const { send } =
require('./mailer')`, `import { send } from './mailer'`) that the target file defines as async.
"""
import re
from pathlib import Path

from .common import FUNCTION_LIKE, call_args, callee, iter_nodes, line_of, make_finding, node_text, parser_for, unwrap

ERR_PARAM = {"err", "error", "e", "ex", "exception"}
REQ_PARAM = {"req", "request"}
RES_PARAM = {"res", "response"}
# a named error handler (not a helper such as handleError(err, req, res) called from catch blocks)
HANDLER_NAME_RE = re.compile(r"(?i)(?:err|error|exception)\w*(?:handler|middleware|mw)$")
TEST_PATH_RE = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|e2e|cypress)/|\.(?:test|spec|e2e)\.[cm]?[jt]sx?$")
ROUTE_VERBS = {"get", "post", "put", "patch", "delete", "all", "options", "head", "route"}

_file_cache: dict[str, tuple] = {}


def _f(rule, line, **kw):
    f = make_finding(rule, line, severity="low", **kw)
    f["module"] = "nodejs-practices"
    return f


def param_names(fn, src: bytes) -> list[str] | None:
    """Plain identifier parameter names, or None when a parameter is a pattern / rest / default."""
    plist = fn.child_by_field_name("parameters")
    if plist is None:  # `x => ...`
        p = fn.child_by_field_name("parameter")
        return [node_text(p, src)] if p is not None and p.type == "identifier" else None
    names = []
    for c in plist.named_children:
        if c.type == "comment":
            continue
        if c.type in {"required_parameter", "optional_parameter"}:
            c = c.child_by_field_name("pattern") or c
        if c.type != "identifier":
            return None
        names.append(node_text(c, src))
    return names


def _three_arg_error_handler(fn, src: bytes) -> bool:
    names = param_names(fn, src)
    return names is not None and len(names) == 3 and names[0] in ERR_PARAM and names[1] in REQ_PARAM and \
        names[2] in RES_PARAM


def _is_async(fn, src: bytes) -> bool:
    if fn.type == "method_definition":
        return any(c.type == "async" for c in fn.children)
    return node_text(fn, src).lstrip().startswith("async")


def local_functions(root, src: bytes) -> dict:
    """Top-level-ish named functions: `function f`, `const f = (..) =>`, `const f = function`."""
    out = {}
    for n in iter_nodes(root):
        if n.type in {"function_declaration", "generator_function_declaration"}:
            nm = n.child_by_field_name("name")
            if nm is not None:
                out.setdefault(node_text(nm, src), n)
        elif n.type == "variable_declarator":
            nm, v = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
            if nm is not None and nm.type == "identifier" and v is not None and v.type in FUNCTION_LIKE:
                out.setdefault(node_text(nm, src), v)
    return out


def _parsed(path: Path):
    key = str(path)
    if key not in _file_cache:
        try:
            src = path.read_bytes()
            if len(src) > 400_000:
                raise ValueError
            root = parser_for(path).parse(src).root_node
        except Exception:  # unreadable / unparsable import target: no answer, never a crash
            _file_cache[key] = (None, None, {})
        else:
            _file_cache[key] = (root, src, local_functions(root, src))
    return _file_cache[key]


def exported_function(path: Path, imported: str):
    """(fn node, src) of what `imported` ("module", "default" or a name) names in the file, or (None, None)."""
    root, src, fns = _parsed(path)
    if root is None:
        return None, None
    if imported not in {"module", "default"}:
        fn = fns.get(imported)
        if fn is not None:
            return fn, src
    for n in iter_nodes(root):
        target = None
        if n.type == "assignment_expression":
            left = node_text(n.child_by_field_name("left"), src).replace(" ", "")
            if (imported in {"module", "default"} and left in {"module.exports", "exports.default", "module.exports.default"}) or \
                    left in {f"module.exports.{imported}", f"exports.{imported}"}:
                target = unwrap(n.child_by_field_name("right"))
        elif n.type == "export_statement" and imported == "default" and \
                any(c.type == "default" for c in n.children):
            target = n.child_by_field_name("value") or n.child_by_field_name("declaration")
        if target is None:
            continue
        if target.type in FUNCTION_LIKE or target.type == "function_declaration":
            return target, src
        if target.type == "identifier" and node_text(target, src) in fns:
            return fns[node_text(target, src)], src
    return None, None


def _resolve_imported(path: Path | None, root, src: bytes, name: str):
    if path is None:
        return None, None
    from .xfile import import_bindings, resolve_specifier
    b = import_bindings(root, src).get(name)
    if b is None:
        return None, None
    target = resolve_specifier(path, b[0])
    if target is None:
        return None, None
    return exported_function(target, b[1])


def imported_promise_names(root, src: bytes, path: Path | None) -> set[str]:
    """Imported names whose project file defines them as async functions that can reject."""
    if path is None:
        return set()
    from .practices import _catches_everything
    from .xfile import import_bindings, resolve_specifier
    out = set()
    for local, (spec, imported) in import_bindings(root, src).items():
        if imported in {"module", "*"} or not spec.startswith((".", "@/", "~/")):
            continue
        target = resolve_specifier(path, spec)
        if target is None:
            continue
        fn, fsrc = exported_function(target, imported)
        if fn is not None and _is_async(fn, fsrc) and not _catches_everything(fn):
            out.add(local)
    return out


def _use_target_fn(arg, root, src: bytes, path: Path | None, fns: dict):
    """The function a `.use()` argument names: inline, same-file, or imported from a project file."""
    a = unwrap(arg)
    if a is None:
        return None, None
    if a.type in FUNCTION_LIKE:
        return a, src
    if a.type == "identifier":
        nm = node_text(a, src)
        if nm in fns:
            return fns[nm], src
        return _resolve_imported(path, root, src, nm)
    return None, None


def analyze(root, src: bytes, path: Path | None = None) -> list[dict]:
    out: list[dict] = []
    fns = local_functions(root, src)
    used_by_use: set[int] = set()
    # mount order per (enclosing function, receiver): (kind, node)
    order: dict[tuple, list] = {}
    # test callbacks ignore err on purpose (they assert on the result)
    in_test = path is not None and bool(TEST_PATH_RE.search(path.as_posix()))
    for n in iter_nodes(root):
        if n.type in {"arrow_function", "function_expression", "function"} and not in_test:
            f = error_callback_ignored(n, src)
            if f is not None:
                out.append(f)
        elif n.type == "variable_declarator":
            f = client_release_skipped(n, src)
            if f is not None:
                out.append(f)
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        if not recv or name not in ROUTE_VERBS | {"use"}:
            continue
        args = call_args(n)
        if not args:
            continue
        has_path = args[0].type in {"string", "template_string"}
        from .common import enclosing
        scope = enclosing(n, FUNCTION_LIKE)
        key = (scope.id if scope is not None else 0, recv)
        if name == "use":
            for a in args:
                fn, fsrc = _use_target_fn(a, root, src, path, fns)
                if fn is None:
                    continue
                if fsrc is src:
                    used_by_use.add(fn.id)
                names = param_names(fn, fsrc)
                if names is not None and len(names) == 4 and names[0] in ERR_PARAM and not has_path:
                    order.setdefault(key, []).append(("err", n))
                elif fsrc is src and _three_arg_error_handler(fn, src):
                    out.append(_bad_arity(fn, src))
            if has_path and len(args) > 1:
                order.setdefault(key, []).append(("route", n))
        elif has_path and len(args) > 1:
            order.setdefault(key, []).append(("route", n))
    for (_, recv), seq in order.items():
        for i, (kind, node) in enumerate(seq):
            if kind == "err" and any(k == "route" for k, _ in seq[i + 1:]):
                out.append(_f("ERROR_MIDDLEWARE_BEFORE_ROUTES", line_of(node),
                              source=f"{recv}.use(<error handler>) before later routes",
                              guard="error middleware mounted before the routes it should cover",
                              sink="errors of the later routes (default HTML error page / stack)",
                              reason="Express runs error middleware in mount order: errors from routes registered "
                                     "after it skip it. Mount the error handler last, after every route and router."))
    # exported named error handlers with three parameters (the mount lives in another file)
    reported = {f["line"] for f in out if f["rule"] == "ERROR_MIDDLEWARE_ARITY"}
    for nm, fn in fns.items():
        if fn.id in used_by_use or line_of(fn) in reported or not HANDLER_NAME_RE.search(nm) or \
                not _three_arg_error_handler(fn, src):
            continue
        if _called_directly(root, src, nm) or not _exported(root, src, nm):
            continue
        out.append(_bad_arity(fn, src))
    return out


def _bad_arity(fn, src: bytes) -> dict:
    return _f("ERROR_MIDDLEWARE_ARITY", line_of(fn), source="error handler declared (err, req, res)",
              guard="three parameters: Express does not treat it as error middleware",
              sink="unhandled errors (default HTML error page)",
              reason="Express recognises error middleware only by its four parameters (err, req, res, next). "
                     "With three it never runs on an error. Add the fourth parameter, even if unused.")


def _called_directly(root, src: bytes, name: str) -> bool:
    for n in iter_nodes(root):
        if n.type == "call_expression" and callee(n, src) == ("", name):
            return True
    return False


def _exported(root, src: bytes, name: str) -> bool:
    text = src.decode("utf-8", errors="ignore")
    e = re.escape(name)
    return bool(re.search(rf"module\.exports\s*=\s*{e}\b|module\.exports\s*=\s*\{{[^}}]*\b{e}\b|exports\.\w+\s*=\s*{e}\b|"
                          rf"export\s+default\s+(?:async\s+)?(?:function\s+)?{e}\b|export\s+(?:async\s+)?function\s+{e}\b|"
                          rf"export\s+(?:const|let|var)\s+{e}\b|export\s*\{{[^}}]*\b{e}\b", text))


ITERATION_METHODS = {"map", "forEach", "filter", "reduce", "some", "every", "find", "findIndex", "flatMap", "sort"}
CB_ERR_PARAM = {"err", "error", "er"}


def _references(body, name: str, src: bytes) -> bool:
    for n in iter_nodes(body):
        if n.type in {"identifier", "shorthand_property_identifier"} and node_text(n, src) == name:
            return True
    return False


def error_callback_ignored(n, src: bytes) -> dict | None:
    """ERROR_CALLBACK_IGNORED: an error-first callback `(err, data) => ...` that uses its result but never reads `err`:
    on failure it goes on with undefined data and the error is lost."""
    if n.type not in {"arrow_function", "function_expression", "function"}:
        return None
    args = n.parent
    if args is None or args.type != "arguments" or args.parent is None or args.parent.type != "call_expression":
        return None
    if callee(args.parent, src)[1] in ITERATION_METHODS:
        return None
    names = param_names(n, src)
    if not names or len(names) < 2 or names[0] not in CB_ERR_PARAM or names[1] in REQ_PARAM:
        return None
    body = n.child_by_field_name("body")
    if body is None or _references(body, names[0], src):
        return None
    if not any(_references(body, nm, src) for nm in names[1:]):
        return None
    return _f("ERROR_CALLBACK_IGNORED", line_of(n), source=f"callback ({', '.join(names[:2])}) never reads '{names[0]}'",
              guard="error-first callback ignores its error argument",
              sink="failure handled as success (undefined result used, error lost)",
              reason=f"When the operation fails, '{names[1]}' is undefined and the code goes on as if it worked. Check "
                     f"'{names[0]}' first: log it and return / pass it to next(err).")


def client_release_skipped(n, src: bytes) -> dict | None:
    """CLIENT_RELEASE_SKIPPED_ON_ERROR: `const client = await pool.connect()` released with `client.release()` only on
    the success path (not in finally / catch): any error in between leaks the pooled connection."""
    if n.type != "variable_declarator":
        return None
    nm, v = n.child_by_field_name("name"), n.child_by_field_name("value")
    if nm is None or v is None or nm.type != "identifier" or v.type != "await_expression":
        return None
    call = next((c for c in v.named_children if c.type == "call_expression"), None)
    if call is None:
        return None
    recv, cname = callee(call, src)
    if cname != "connect" or not re.search(r"(?i)pool", recv):
        return None
    from .common import enclosing
    fn = enclosing(n, FUNCTION_LIKE)
    if fn is None:
        return None
    client = node_text(nm, src)
    releases = [c for c in iter_nodes(fn) if c.type == "call_expression" and callee(c, src) == (client, "release")]
    if not releases:
        return None
    if any(enclosing(r, {"finally_clause", "catch_clause"}) is not None for r in releases):
        return None
    first = min(r.start_byte for r in releases)
    if not any(c.type == "await_expression" and n.end_byte < c.start_byte < first for c in iter_nodes(fn)):
        return None
    return _f("CLIENT_RELEASE_SKIPPED_ON_ERROR", line_of(n), source=f"{client} = await {recv}.connect(); "
                                                                       f"{client}.release() not in finally",
              guard="pooled client released only on the success path",
              sink="connection pool exhaustion",
              reason="If a query in between throws, release() never runs and the connection leaks; after a few "
                     "failures the pool is empty and every request hangs. Release in a finally block.")
