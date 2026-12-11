"""Baseline parity rules for Node.js (see docs/rules/baseline.md).

security: INSECURE_DESERIALIZATION, XXE, REGEX_INJECTION, ENDPOINT_NO_AUTH (low)
debug:    TEST_STUB_LEAK
quality:  ASYNC_NO_TRY_CATCH, OVERLONG_METHOD
"""
import re

from ..csharp.debug import STUB_NAME_RE, STUB_VALUE_RE
from ... import redos
from ...core import short
from ...thresholds import get as threshold
from .common import (FUNCTION_LIKE, STRING_NODES, TaintAnalyzer, callee, call_args, enclosing, iter_nodes, line_of,
                     literal_text, make_finding, node_text, object_props, unwrap)

MUTATING = {"post", "put", "patch", "delete", "del"}
ROUTER_RE = re.compile(r"^(?:app|router|server|api|routes?|fastify)$")
AUTH_HINT_RE = re.compile(r"(?i)auth|passport|session|jwt|guard|protect|requireUser|ensureLogged|isLogged|"
                          r"verifyToken|clerk|nextauth|getServerSession|currentUser|apiKey|requireAdmin|permission")
ASYNC_SAFE_RE = re.compile(r"express-async-errors|asyncHandler|catchAsync|wrapAsync|asyncWrap|"
                           r"fastify|@nestjs|hono|koa|next/server|express@5|\"express\":\s*\"\^?5")


def _f(rule, node, sev, module, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = module
    return f


def _mount_unknown(path, code: str) -> bool:
    """Whether a router module's routes are protected is decided where the app mounts it: quiet when some file mounts
    auth middleware with `.use(...)`, or when the app file is not in the scan and the project shows no authentication
    anywhere. Only a completed project walk proves it; hook / --diff scope and non-git paths answer False."""
    if path is None:
        return False
    from ...projectfacts import proves_absent, proves_fact
    return proves_fact(path, "js_global_auth") or proves_absent(path, ("js_app_root", "js_auth_used"), code)


def _route_out_of_scope(path, code: str, route: str) -> bool:
    """Login / sign-up / reset routes are anonymous by necessity; in an app where nothing authenticates (completed
    walk, no session / token / Authorization-header read, no auth middleware or package) a non-admin route is not
    "outside" any auth scheme."""
    from ...authscope import app_without_auth, is_admin_scope, is_anonymous_endpoint
    if is_anonymous_endpoint(route):
        return True
    from pathlib import Path
    return path is not None and not is_admin_scope(route, Path(str(path)).stem) and \
        app_without_auth(path, "js_inbound_auth", code)


def analyze_security(root, src: bytes, taint: TaintAnalyzer, path=None) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out = []
    no_comments = re.sub(r"/\*.*?\*/|//[^\n]*", "", code, flags=re.S)
    file_has_auth = bool(AUTH_HINT_RE.search(no_comments))
    for n in iter_nodes(root):
        if n.type not in {"call_expression", "new_expression"}:
            continue
        recv, name = callee(n, src)
        args = call_args(n)
        # INSECURE_DESERIALIZATION
        if (name in {"unserialize", "deserialize"} and re.search(r"node-serialize|serialize-javascript|funcster|cryo", code)) \
                or (recv in {"yaml", "YAML", "jsyaml", "jsYaml"} and name == "load" and args and
                    re.search(r"js-yaml['\"]", code) and re.search(r"DEFAULT_FULL_SCHEMA|unsafe", node_text(n, src))):
            origin = taint.taint_at(n, args[0]) if args else None
            out.append(_f("INSECURE_DESERIALIZATION", n, "high" if origin else "medium", "nodejs-security",
                          source=origin or f"{name}(...) of serialized data",
                          guard="deserializer that can run functions / build arbitrary objects",
                          sink=f"{recv + '.' if recv else ''}{name}",
                          reason="node-serialize style deserializers execute embedded functions: remote code "
                                 "execution if the data is attacker controlled. Use JSON.parse."))
        # XXE
        if name in {"parseXml", "parseXmlString", "parseXmlAsync"} and args[1:] and \
                re.search(r"\bnoent\s*:\s*true", node_text(args[1], src)):
            out.append(_f("XXE", n, "high", "nodejs-security", source=f"{name}(..., {{ noent: true }})",
                          guard="external entities expanded", sink="XML parser (libxmljs)",
                          reason="noent:true resolves external entities: local file read and SSRF from XML input."))
        elif name in {"parseXml", "parseXmlString", "parseXmlAsync"} and args[1:] and unwrap(args[1]) is not None and \
                unwrap(args[1]).type != "object":
            # parser settings built in steps (flag set later, by a helper, from a constant)
            flag = taint.const_field(n, args[1], ("noent",))
            if flag and any(v == "true" for v, _ in taint.lit_values(flag)):
                out.append(_f("XXE", n, "high", "nodejs-security", source=f"{name}(..., settings) with noent: true",
                              guard="external entities expanded", sink="XML parser (libxmljs)",
                              reason="noent:true resolves external entities: local file read and SSRF from XML input."))
        # REGEX_INJECTION (`new RegExp(x)` and the equivalent `RegExp(x)` call)
        if (n.type == "new_expression" or (n.type == "call_expression" and not recv)) and name == "RegExp" and args and                 not _engine_is_re2(root, src):
            origin = _regex_origin(taint, n, args[0])
            if origin:
                out.append(_f("REGEX_INJECTION", n, "low" if _length_capped(taint, n, args[0], src) else "medium", "nodejs-security", source=origin,
                              guard="request data compiled as a regex without escaping",
                              sink="new RegExp(...)",
                              reason="A crafted pattern causes catastrophic backtracking (ReDoS) that blocks the event "
                                     "loop; escape it (lodash.escapeRegExp) or use a literal string match."))
        # REGEX_INJECTION via String.prototype.match/search(x): a string argument is compiled with new RegExp(x)
        if n.type == "call_expression" and name in {"match", "search"} and recv and len(args) == 1:
            a0 = unwrap(args[0])
            if a0 is not None and a0.type not in {"regex", "new_expression"} | STRING_NODES:
                origin = _regex_origin(taint, n, a0)
                stringy = _is_string_value(n.child_by_field_name("function").child_by_field_name("object"), src)
                if origin and (stringy or name == "match"):
                    out.append(_f("REGEX_INJECTION", n, ("low" if _length_capped(taint, n, a0, src) else "medium") if stringy else "low", "nodejs-security", source=origin,
                                  guard=f"request data passed to String.{name}(), which compiles it as a regex",
                                  sink=f"{name}(...) -> new RegExp(...)",
                                  reason="A string argument to match()/search() becomes a regex: a crafted pattern causes "
                                         "catastrophic backtracking (ReDoS); use includes()/indexOf() or escape it."))
        # ENDPOINT_NO_AUTH (low)
        if n.type == "call_expression" and name in MUTATING and ROUTER_RE.match(recv) and len(args) == 2 and \
                args[0].type in STRING_NODES and args[1].type in FUNCTION_LIKE and not file_has_auth and \
                not _mount_unknown(path, code) and not _route_out_of_scope(path, code, literal_text(args[0], src)):
            out.append(_f("ENDPOINT_NO_AUTH", n, "low", "nodejs-security",
                          source=f"{recv}.{name}({literal_text(args[0], src)!r}) with no middleware",
                          guard="no authentication middleware in the route or the file",
                          sink="state-changing endpoint",
                          reason="A write endpoint with no auth middleware is callable by anyone; add one, or mark it "
                                 "public on purpose with a vetgate-ignore comment."))
    out.extend(_redos(root, src, taint))
    return out


def _regex_origin(taint: TaintAnalyzer, n, arg):
    """Taint of a pattern argument for the regex sink: escapers of the regex kind (same-file helper judged by its body, escapeRegExp,
    escape-string-regexp, RegExp.escape) and validated values are clean; other sanitisers (HTML, URL, SQL) are not."""
    from .common import ACTIVE_SINK
    saved, saved_active = taint.sink_kind, ACTIVE_SINK["kind"]
    taint.sink_kind = ACTIVE_SINK["kind"] = "regex"
    try:
        return taint.taint_at(n, arg)
    finally:
        taint.sink_kind, ACTIVE_SINK["kind"] = saved, saved_active


def _engine_is_re2(root, src: bytes) -> bool:
    """`RegExp` is rebound to the linear-time engine (`const RegExp = require('re2')`, `import RegExp from 're2'`)."""
    text = src.decode("utf-8", errors="ignore")
    if re.search(r"(?:RegExp\s*(?:=\s*require\(|,[^;]*from)|import\s+RegExp\s+from)\s*\(?\s*['\"]re2['\"]", text):
        return True
    names = set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"]re2['\"]", text)) | set(re.findall(r"import\s+(\w+)\s+from\s+['\"]re2['\"]", text))
    return any(re.search(r"(?:const|let|var)\s+RegExp\s*=\s*" + re.escape(nm) + r"\b", text) for nm in names)


def _length_capped(taint: TaintAnalyzer, n, arg, src: bytes) -> bool:
    """The pattern text was cut to a fixed length (`.slice(0, 20)`, `.substring(0, 20)`) and nothing else restricts it: a cap bounds
    the backtracking budget but not the pattern syntax, so the finding is reported at low severity only."""
    e = unwrap(arg)
    seen = 0
    while e is not None and seen < 4:
        seen += 1
        if e.type == "call_expression":
            _, nm = callee(e, src)
            if nm in {"slice", "substring", "substr"}:
                return True
            fn = e.child_by_field_name("function")
            e = unwrap(fn.child_by_field_name("object")) if fn is not None and fn.type == "member_expression" else None
        elif e.type == "identifier":
            fn = enclosing(e, FUNCTION_LIKE)
            nm = node_text(e, src)
            val = None
            for d in iter_nodes(fn, FUNCTION_LIKE) if fn is not None else ():
                if d.type == "variable_declarator" and d.start_byte < e.start_byte and d.child_by_field_name("name") is not None                         and node_text(d.child_by_field_name("name"), src) == nm:
                    val = d.child_by_field_name("value")
            e = unwrap(val)
        else:
            return False
    return False


def _is_string_value(expr, src: bytes) -> bool:
    """expr is a string literal / template, String(...) / .toString(), or a local initialised from a literal."""
    expr = unwrap(expr)
    if expr is None:
        return False
    if expr.type in STRING_NODES:
        return True
    if expr.type == "call_expression":
        return callee(expr, src)[1] in {"String", "toString", "toLowerCase", "toUpperCase", "trim"}
    if expr.type == "identifier":
        name = node_text(expr, src)
        fn = enclosing(expr, FUNCTION_LIKE)
        if fn is None:
            return False
        for d in iter_nodes(fn, FUNCTION_LIKE):
            if d.type == "variable_declarator" and d.start_byte < expr.start_byte:
                nm, val = d.child_by_field_name("name"), unwrap(d.child_by_field_name("value"))
                if nm is not None and node_text(nm, src) == name and val is not None and val.type in STRING_NODES:
                    return True
    return False


# ---------------------------------------------------------------------------------------- REDOS
JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
REGEX_OBJ_METHODS = {"test", "exec"}                      # re.test(subject)
REGEX_ARG_METHODS = {"match", "matchAll", "replace", "replaceAll", "split", "search"}   # subject.match(re)


def _js_string(expr, src: bytes) -> str | None:
    """Cooked value of a plain string / substitution-free template literal (`\\d` in a string is just `d`)."""
    if expr is None or expr.type not in {"string", "template_string"}:
        return None
    if expr.type == "template_string" and any(c.type == "template_substitution" for c in expr.children):
        return None
    txt = node_text(expr, src)[1:-1]
    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", lambda m: (
        chr(int(m.group(1).lstrip("ux{").rstrip("}"), 16)) if m.group(1)[0] in "ux" and len(m.group(1)) > 1
        else JS_ESCAPES.get(m.group(1), m.group(1))), txt, flags=re.S)


def _js_regex(expr, src: bytes, defs: dict):
    """(pattern, flags, node) of a regex expression: literal, `new RegExp('lit', flags)` or a name bound to one."""
    expr = unwrap(expr)
    if expr is None:
        return None
    if expr.type == "regex":
        pat = next((c for c in expr.children if c.type == "regex_pattern"), None)
        flg = next((c for c in expr.children if c.type == "regex_flags"), None)
        return (node_text(pat, src), node_text(flg, src) if flg is not None else "", expr) if pat is not None else None
    if expr.type in {"new_expression", "call_expression"} and callee(expr, src) == ("", "RegExp"):
        a = call_args(expr)
        pat = _js_string(unwrap(a[0]), src) if a else None
        flg = (_js_string(unwrap(a[1]), src) or "") if len(a) > 1 else ""
        return (pat, flg, expr) if pat else None
    if expr.type == "identifier":
        return defs.get(node_text(expr, src))
    return None


def _redos(root, src: bytes, taint: TaintAnalyzer) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    if "/" not in code or ("RegExp" not in code and not re.search(r"\.(?:test|exec|match|matchAll|replace|replaceAll|split|search)\(", code)):
        return []
    nodes = list(iter_nodes(root))
    defs: dict = {}
    for n in nodes:
        if n.type == "variable_declarator":
            name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            if name is not None and name.type == "identifier" and value is not None:
                r = _js_regex(value, src, {})
                if r:
                    defs[node_text(name, src)] = r
    out: list[dict] = []
    seen: set[int] = set()
    for n in nodes:
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            continue
        prop, obj = fn.child_by_field_name("property"), fn.child_by_field_name("object")
        mname = node_text(prop, src) if prop is not None else ""
        args = call_args(n)
        if not args or obj is None:
            continue
        if mname in REGEX_OBJ_METHODS:
            reg, subject = _js_regex(obj, src, defs), args[0]
        elif mname in REGEX_ARG_METHODS:
            reg, subject = _js_regex(args[0], src, defs), obj
        else:
            continue
        if reg is None or n.id in seen:
            continue
        a = redos.analyze(reg[0], "js", reg[1].replace("g", ""))
        if a is None or a.kind is None:
            continue
        subject = unwrap(subject)
        origin = taint.taint_at(n, subject) if subject is not None and subject.type not in STRING_NODES else None
        state = "tainted" if origin else "other"
        scope = taint.scope_of(n)
        if not origin and subject is not None and subject.type == "identifier" and scope is not None and \
                node_text(subject, src) in {node_text(p, src) for p in taint._params(scope)}:
            state, origin = "param", f"parameter '{node_text(subject, src)}' of the enclosing function"
        sev = redos.verdict(a, state)
        if sev is None:
            continue
        seen.add(n.id)
        out.append(_f("REDOS", n, sev, "nodejs-security",
                      **redos.fields(a, state, origin, f"regex {mname}() on /{short(reg[0], 60)}/")))
    return out


def analyze_practices(root, src: bytes, focuses: list[str], thresholds: dict | None = None, path=None) -> list[dict]:
    max_lines = threshold(thresholds, "overlong_method_lines")
    code = src.decode("utf-8", errors="ignore")
    out = []
    async_safe = bool(ASYNC_SAFE_RE.search(code))
    project_safe: list[bool] = []  # lazy: Express 5 / express-async-errors set up in another file (package.json, app.js)
    for n in iter_nodes(root):
        t = n.type
        if "debug" in focuses and t in {"variable_declarator", "pair", "assignment_expression"}:
            key = n.child_by_field_name("name") or n.child_by_field_name("key") or n.child_by_field_name("left")
            val = n.child_by_field_name("value") or n.child_by_field_name("right")
            if key is not None and val is not None and val.type in STRING_NODES:
                kname = node_text(key, src).split(".")[-1].strip("'\"")
                lit = literal_text(val, src)
                if STUB_NAME_RE.search(kname) and lit and STUB_VALUE_RE.match(lit):
                    out.append(_f("TEST_STUB_LEAK", n, "low", "nodejs-debug", source=f"{kname} = \"{lit}\"",
                                  guard="placeholder credential in non-test code",
                                  sink="authentication / credential use",
                                  reason="A dummy credential in production code either fails at runtime or becomes "
                                         "a guessable real one; load it from configuration."))
        if "quality" not in focuses or t not in FUNCTION_LIKE:
            continue
        body = n.child_by_field_name("body")
        if body is None:
            continue
        # Own size only: nested functions (callbacks, components, module wrappers) are measured on their own.
        lines = n.end_point[0] - n.start_point[0] + 1
        jsx, stack = False, list(body.children)
        while stack:
            c = stack.pop()
            if c.type in FUNCTION_LIKE or c.type in {"class_declaration", "class"}:
                lines -= c.end_point[0] - c.start_point[0] + 1
                continue
            if c.type in {"jsx_element", "jsx_self_closing_element"}:
                jsx = True
                continue
            stack.extend(c.children)
        if not jsx and lines > max_lines:  # branch density is HIGH_COMPLEXITY (perf.py)
            out.append(_f("OVERLONG_METHOD", n, "low", "nodejs-quality", source=f"function of {lines} lines",
                          guard=f"exceeds {max_lines} lines",
                          sink="maintainability", reason="Long functions hide bugs; split by responsibility."))
        # async Express handler with await and no try/catch: a rejection never reaches the error middleware (Express 4)
        p = n.parent
        if not async_safe and node_text(n, src).lstrip().startswith("async") and p is not None and \
                p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
            recv, name = callee(p.parent, src)
            inner = [c for c in iter_nodes(body) if c.type in {"await_expression", "try_statement"}]
            if name in MUTATING | {"get", "all", "use"} and ROUTER_RE.match(recv) and \
                    any(c.type == "await_expression" for c in inner) and not any(c.type == "try_statement" for c in inner):
                if not project_safe:
                    # r1-err: only Express 4 loses a rejected await (Express 5, the npm default since 2025, forwards it
                    # to the error middleware). The version is knowable only from a package.json in the walked project:
                    # unknown (no manifest, hook / --diff scope, lone file) counts as handled, like the C# rule.
                    from ...projectfacts import proves_fact
                    project_safe.append(proves_fact(path, "js_async_errors") or not proves_fact(path, "js_express4"))
                if project_safe[0]:
                    continue
                out.append(_f("ASYNC_NO_TRY_CATCH", n, "low", "nodejs-quality", source=f"async {recv}.{name} handler",
                              guard="await with no try/catch and no async error wrapper",
                              sink="Express error handling",
                              reason="In Express 4 a rejected await is an unhandled rejection: the request hangs or "
                                     "the process crashes. Wrap in try/catch, use asyncHandler, or upgrade to Express 5."))
        # r3-err: the same handler defined in a controller module (`exports.create = async (req, res) => ..`,
        # `async function show(req, res)`) and mounted elsewhere. Quiet unless the project pins Express 4 and no file
        # of it loads an async-error patch or wraps handlers (asyncHandler(..), fn(..).catch(next)).
        elif not async_safe and (p is None or p.type != "arguments") and \
                node_text(n, src).lstrip().startswith("async") and _req_res_params(n, src):
            inner = [c for c in iter_nodes(body) if c.type in {"await_expression", "try_statement"}]
            if any(c.type == "await_expression" for c in inner) and not any(c.type == "try_statement" for c in inner):
                from ...projectfacts import proves_fact
                if proves_fact(path, "js_express4") and not proves_fact(path, "js_async_errors") and \
                        not _has_project_fact(path, "js_async_wrapper"):
                    out.append(_f("ASYNC_NO_TRY_CATCH", n, "low", "nodejs-quality", source="async (req, res) handler",
                                  guard="await with no try/catch; Express 4 and no async error wrapper in the project",
                                  sink="Express error handling",
                                  reason="In Express 4 a rejected await is an unhandled rejection: the request hangs "
                                         "or the process crashes. Wrap in try/catch, use asyncHandler, or upgrade to "
                                         "Express 5."))
    return out


def _req_res_params(fn, src: bytes) -> bool:
    ps = fn.child_by_field_name("parameters")
    if ps is None:
        return False
    names = [node_text(c.child_by_field_name("pattern") or c, src).strip() for c in ps.named_children
             if c.type != "comment"]
    return 2 <= len(names) <= 3 and names[0] in {"req", "request"} and names[1] in {"res", "response"}


def _has_project_fact(path, fact: str) -> bool:
    """has_fact with the bias of a silencing fact: unknown (no walk) counts as present."""
    from ...projectfacts import has_fact
    return has_fact(path, fact)
