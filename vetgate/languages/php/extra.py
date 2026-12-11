"""Baseline parity rules for PHP (see docs/rules/baseline.md).

security: NOSQL_INJ, JWT_VALIDATION_DISABLED, CORS_PERMISSIVE, INSECURE_COOKIE, ENDPOINT_NO_AUTH (low)
debug:    SECURITY_BYPASS_TODO, TEST_STUB_LEAK (low)
"""
import re
from functools import lru_cache

from ... import redos
from ...core import make_finding, short
from ..csharp.debug import STUB_NAME_RE, STUB_VALUE_RE
from .common import CALL_TYPES, FUNCTION_LIKE, TaintAnalyzer, call_args, call_name, enclosing, iter_nodes, line_of, \
    node_text, string_value

MONGO_LIB_RE = re.compile(r"MongoDB\\|\bMongoClient\b|Jenssegers\\Mongodb|MongoDB\\Laravel|->selectCollection\(|"
                          r"->selectDatabase\(")
MONGO_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne",
                 "updateMany", "deleteOne", "deleteMany", "countDocuments", "count", "replaceOne", "aggregate",
                 "distinct"}
MUTATING = {"post", "put", "patch", "delete", "any", "match"}
ROUTER_RECV_RE = re.compile(r"^(?:Route|\$(?:app|router|route|routes|group|r))$")
AUTH_HINT_RE = re.compile(r"(?i)auth|middleware|sanctum|passport|guard|session|jwt|IsGranted|denyAccessUnlessGranted|"
                          r"getUser\(|current_user|is_user_logged_in|permission|can:|isAdmin|login|api_?key|token|"
                          r"nonce|csrf|signed")
CRED_TRUE_RE = re.compile(r"(?i)Access-Control-Allow-Credentials['\"]?\s*(?::|,)\s*['\"]?\s*true|"
                          r"['\"]supports_credentials['\"]\s*=>\s*true")
ORIGIN_CHECK_RE = re.compile(r"(?i)in_array|allow|whitelist|trusted|preg_match|===|==|str_ends_with|isset\(\$allowed")
AUTH_COOKIE_RE = re.compile(r"(?i)sess|token|auth|jwt|sid|remember|login|refresh")


def _f(rule, node, sev, module, **kw):
    if ("checked by guard helper" in str(kw.get("source", "")) or "queue job argument" in str(kw.get("source", ""))) \
            and sev in {"high", "medium"}:
        sev = "low"  # an unrecognised same-file validator ran between the source and this sink
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = module
    return f


def _sec(rule, node, sev, **kw):
    return _f(rule, node, sev, "php-security", **kw)


def _pairs(arr, src):
    """{key: value_node} of a literal array (string keys only)."""
    out = {}
    if arr is None or arr.type != "array_creation_expression":
        return out
    for el in arr.named_children:
        if el.type == "array_element_initializer" and len(el.named_children) == 2:
            k = string_value(el.named_children[0], src)
            if k is not None:
                out[k] = el.named_children[1]
    return out


def _is_false(n, src):
    return n is not None and node_text(n, src).strip().lower() in {"false", "0"}


# ------------------------------------------------------------------ NOSQL_INJ
def _unscalared(t: TaintAnalyzer, node):
    """Description of a request-data fact that was not forced to a scalar (cast, strval, is_string guard)."""
    for desc, _lead in t.comp_of(node).values():
        if "scalar-checked" not in desc:
            return desc
    return None


def _nosql(t: TaintAnalyzer, n, name, args, src, out):
    if n.type == "function_call_expression" or name not in MONGO_METHODS or not args:
        return
    a0 = args[0]
    sink = f"MongoDB query ({name})"
    if a0.type in {"variable_name", "subscript_expression"} or \
            (a0.type in CALL_TYPES and call_name(a0, src)[1] in {"json_decode", "all", "input", "json", "post", "query"}):
        inner = a0
        if a0.type == "function_call_expression" and call_name(a0, src)[1] == "json_decode" and call_args(a0):
            inner = call_args(a0)[0]
        origin = _unscalared(t, inner)
        if origin:
            out.append(_sec("NOSQL_INJ", n, "high", source=origin, guard="request data used directly as a query filter",
                            sink=sink, reason=("Arrays like ['$ne' => null] or ['$where' => ...] in the input become "
                                               "query operators: login bypass, data dump. Build the filter from "
                                               "validated scalar fields.")))
        return
    if a0.type != "array_creation_expression":
        return
    for key, val in _pairs(a0, src).items():
        if key == "$where":
            origin = _unscalared(t, val)
            if origin:
                out.append(_sec("NOSQL_INJ", n, "high", source=origin, guard="request data in $where (server-side "
                                "JavaScript)", sink=sink, reason="$where runs JavaScript on the database server."))
                return
        elif val.type in {"variable_name", "subscript_expression", "member_call_expression", "scoped_call_expression",
                          "function_call_expression"} and t.is_source(val) or \
                (val.type in {"variable_name", "member_access_expression", "subscript_expression"} and t.taint_of(val)):
            origin = _unscalared(t, val)
            if origin:
                out.append(_sec("NOSQL_INJ", n, "medium", confidence=0.8, source=origin,
                                guard=f"request value used as filter field '{key}' without (string) cast / validation",
                                sink=sink, reason=("PHP turns ?user[$ne]=x into an array, so an equality filter becomes "
                                                   "an operator (auth bypass). Cast with (string) or validate.")))
                return


# ------------------------------------------------------------------ JWT
def _jwt(n, recv, name, args, src, out):
    hit = None
    if n.type == "scoped_call_expression" and recv.rsplit("\\", 1)[-1] == "JWT" and name == "decode":
        for a in args[1:]:
            if re.search(r"""['"]none['"]""", node_text(a, src), re.I) and a.type == "array_creation_expression":
                hit = node_text(a, src)
    elif n.type == "object_creation_expression":
        cls = node_text(n.named_children[0], src).lstrip("\\") if n.named_children else ""
        if cls.rsplit("\\", 1)[-1] == "Key" and len(args) >= 2 and (string_value(args[1], src) or "").lower() == "none":
            hit = "new Key(..., 'none')"
    if hit:
        out.append(_sec("JWT_VALIDATION_DISABLED", n, "high", source=short(hit, 60),
                        guard="'none' algorithm accepted", sink="JWT verification",
                        reason="Unsigned tokens are accepted, so anyone can mint a session for any user. Pin a real "
                               "algorithm (HS256/RS256) and a key."))


# ------------------------------------------------------------------ CORS
def _cors_value_bad(val, src) -> str | None:
    txt = node_text(val, src)
    sv = string_value(val, src)
    if sv is not None:
        sv = re.sub(r"(?i)^\s*access-control-allow-origin\s*:\s*", "", sv).strip()
        return "*" if sv == "*" else None
    if "HTTP_ORIGIN" in txt or re.search(r"""headers->get\(\s*['"]Origin['"]|getHeaderLine\(\s*['"]Origin""", txt):
        return "reflected Origin header"
    return None


@lru_cache(maxsize=4)
def _cred_true(code) -> bool:
    return bool(CRED_TRUE_RE.search(code))


def _cors(code, n, name, args, src, out):
    if not args or not _cred_true(code):
        return
    what = None
    if n.type == "function_call_expression" and name == "header":
        first = node_text(args[0], src)
        if re.match(r"""(?i)['"]\s*access-control-allow-origin\s*:""", first):
            what = _cors_value_bad(args[0], src)
    elif n.type != "function_call_expression" and name in {"header", "set", "withHeader", "headers"} and len(args) >= 2:
        if (string_value(args[0], src) or "").lower() == "access-control-allow-origin":
            what = _cors_value_bad(args[1], src)
    if what and what != "*":
        cond = enclosing(n, {"if_statement", "conditional_expression", "else_if_clause"})
        if cond is not None and ORIGIN_CHECK_RE.search(node_text(cond.child_by_field_name("condition") or cond, src)[:300]):
            return
    if what:
        out.append(_cors_f(n, f"Access-Control-Allow-Origin: {what} with credentials"))


def _cors_f(n, what):
    return _sec("CORS_PERMISSIVE", n, "high", source=what, guard="credentials allowed for every origin",
                sink="cross-origin authenticated requests",
                reason="Any website can make credentialed requests to this API from a victim's browser and read "
                       "the responses. List trusted origins.")


# ------------------------------------------------------------------ INSECURE_COOKIE
def _cookie(n, name, args, src, out):
    if n.type != "function_call_expression" or name not in {"setcookie", "setrawcookie", "session_set_cookie_params"}:
        return
    is_session = name == "session_set_cookie_params"
    opts_idx = 0 if is_session else 2
    if len(args) == opts_idx + 1 and args[opts_idx].type in {"variable_name", "member_access_expression"}:
        return  # options array built elsewhere: the value-flow rule judges it
    cname = "session" if is_session else (string_value(args[0], src) or node_text(args[0], src) if args else "")
    auth = is_session or bool(AUTH_COOKIE_RE.search(cname))
    opts = next((a for a in args if a.type == "array_creation_expression"), None)
    secure = httponly = None
    if opts is not None:
        p = {k.lower(): v for k, v in _pairs(opts, src).items()}
        secure, httponly = p.get("secure"), p.get("httponly")
    else:
        base = 3 if is_session else 5  # (lifetime, path, domain, secure, httponly) / (name, value, exp, path, domain, ...)
        secure = args[base] if len(args) > base else None
        httponly = args[base + 1] if len(args) > base + 1 else None
    bad = None
    if _is_false(secure, src):
        bad = ("secure", "cookie sent over plain HTTP")
    elif _is_false(httponly, src) and auth:
        bad = ("httponly", "auth/session cookie readable from JavaScript")
    if not bad and not (not is_session and len(args) >= 2 and string_value(args[1], src) == ""):  # deletion
        missing = [k for k, v in (("secure", secure), ("httponly", httponly)) if v is None]
        if missing:
            out.append(_sec("INSECURE_COOKIE", n, "low", source=f"{name}(...) without {'/'.join(missing)}",
                            guard="cookie flags left to defaults (secure/httponly off)", sink="browser cookie",
                            reason="PHP defaults send the cookie over HTTP and expose it to JavaScript; pass "
                                   "['secure' => true, 'httponly' => true, 'samesite' => 'Lax']."))
        return
    if bad:
        out.append(_sec("INSECURE_COOKIE", n, "medium", source=f"{name}(...) {bad[0]}: false", guard=bad[1],
                        sink="browser cookie",
                        reason="secure=false leaks the session over HTTP; httponly=false on a session cookie lets any "
                               "XSS steal it."))


def _non_auth_cookie(arr, src) -> bool:
    """The options array is handed to setcookie() for a cookie whose literal name is not a session / auth cookie."""
    asg = arr.parent
    if asg is None or asg.type != "assignment_expression":
        return False
    left = asg.child_by_field_name("left")
    scope = enclosing(asg, FUNCTION_LIKE)
    if left is None or scope is None:
        return False
    var = node_text(left, src)
    for c in iter_nodes(scope):
        if c.type == "function_call_expression" and call_name(c, src)[1] in {"setcookie", "setrawcookie"}:
            a = call_args(c)
            if len(a) >= 3 and node_text(a[2], src) == var and a[0].type == "string":
                return not AUTH_COOKIE_RE.search(string_value(a[0], src) or "")
    return False


def _cookie_pair(n, src, out):
    kids = n.named_children
    if len(kids) != 2:
        return
    k = (string_value(kids[0], src) or "").lower()
    if k not in {"secure", "http_only", "httponly"} or not _is_false(kids[1], src):
        return
    holder = enclosing(n, {"function_call_expression", "return_statement", "assignment_expression"})
    ctxt = node_text(holder, src) if holder is not None else ""
    arr = enclosing(n, {"array_creation_expression"})  # 'secure' beside http_only / same_site: cookie settings
    siblings = node_text(arr, src) if arr is not None else ""
    if not re.search(r"(?i)cookie|session", ctxt) and \
            not re.search(r"(?i)['\"](?:http_?only|same_?site)['\"]", siblings):
        return
    if holder is not None and holder.type == "function_call_expression":
        return  # setcookie/session_set_cookie_params are handled by _cookie
    if arr is not None:
        from .optflow import OptFlow, tls_value
        if OptFlow(src, string_value(kids[0], src), tls_value).literal_is_hardened_later(arr):
            return  # the same options variable is later set to the safe value (checked on the AST)
        if k in {"http_only", "httponly"} and _non_auth_cookie(arr, src):
            return
    out.append(_sec("INSECURE_COOKIE", n, "medium", source=f"cookie option {k} => false",
                    guard=("cookie sent over plain HTTP" if k == "secure" else "session cookie readable from JavaScript"),
                    sink="browser cookie",
                    reason="secure=false leaks the session over HTTP; httponly=false on a session cookie lets any XSS "
                           "steal it."))


# ------------------------------------------------------------------ ENDPOINT_NO_AUTH
def _no_auth_f(n, what):
    return _sec("ENDPOINT_NO_AUTH", n, "low", source=what, guard="no authentication middleware or check in the file",
                sink="state-changing endpoint",
                reason="A write endpoint with no auth is callable by anyone; add middleware / an auth check, or mark "
                       "it public on purpose with a vetgate-ignore comment.")


def _out_of_scope(path, code: str, *scope: str) -> bool:
    """Login / sign-up / reset routes are anonymous by necessity; in an app where nothing authenticates (completed
    walk: no auth middleware, Auth::, session, Authorization header, password check) a non-admin route is not
    "outside" any auth scheme."""
    from ...authscope import app_without_auth, is_admin_scope, is_anonymous_endpoint
    if is_anonymous_endpoint(*scope[:1]):
        return True
    from pathlib import Path
    if path is None or not _whole_app(Path(str(path))):
        return False
    return not is_admin_scope(*scope, Path(str(path)).stem) and app_without_auth(path, "php_auth_used", code)


def _whole_app(p) -> bool:
    """The project root holds the app's manifest (composer.json / artisan): the scan is the app, not a few copied
    route files whose middleware groups live elsewhere."""
    from ...globallimit import project_root
    root = project_root(p)
    return (root / "composer.json").exists() or (root / "artisan").exists()


def _enclosing_class_name(n, src) -> str:
    cls = enclosing(n, {"class_declaration"})
    name = cls.child_by_field_name("name") if cls is not None else None
    return node_text(name, src) if name is not None else ""


def _routes(root, src, code, out, path=None):
    no_comments = re.sub(r"/\*.*?\*/|//[^\n]*|#(?!\[)[^\n]*", "", code, flags=re.S)
    if AUTH_HINT_RE.search(no_comments):
        return
    if path is not None:  # r3/r4: this routes file is loaded inside an auth middleware group elsewhere
        from pathlib import Path as _P
        from ...sec_r3 import _php_routes_file_mounted_with_auth
        if _P(str(path)).parent.name == "routes" and _php_routes_file_mounted_with_auth(_P(str(path))):
            return
    for n in iter_nodes(root):
        if n.type in {"scoped_call_expression", "member_call_expression"}:
            recv, name = call_name(n, src)
            args = call_args(n)
            if name.lower() in MUTATING and ROUTER_RECV_RE.match(recv.replace(" ", "")) and len(args) >= 2 and \
                    string_value(args[0], src) is not None and \
                    not _out_of_scope(path, code, string_value(args[0], src), node_text(args[1], src)):
                out.append(_no_auth_f(n, f"{recv}{'::' if n.type == 'scoped_call_expression' else '->'}{name}"
                                         f"('{string_value(args[0], src)}')"))
        elif n.type == "attribute":
            txt = node_text(n, src)
            if re.match(r"Route\b", txt) and re.search(r"""(?i)methods\s*:\s*\[?[^\]]*['"](?:POST|PUT|PATCH|DELETE)""",
                                                       txt) and \
                    not _out_of_scope(path, code, " ".join(re.findall(r"['\"]([^'\"]*)['\"]", txt)[:1]),
                                      txt + " " + _enclosing_class_name(n, src)):
                out.append(_no_auth_f(n, short(f"#[{txt}]", 60)))
    # plain script: top-level POST handler
    m = re.search(r"""\$_SERVER\[\s*['"]REQUEST_METHOD['"]\s*\]\s*===?\s*['"]POST['"]""", no_comments)
    if m and "function " not in no_comments[:m.start()].split("\n")[-1] and not _out_of_scope(path, code, ""):
        line = code[:code.find(m.group(0))].count("\n") if code.find(m.group(0)) >= 0 else 0
        for n in iter_nodes(root):
            if n.type == "binary_expression" and n.start_point[0] == line and enclosing(n, {"function_definition",
                                                                                          "method_declaration"}) is None:
                out.append(_no_auth_f(n, "top-level REQUEST_METHOD === 'POST' handler"))
                break


# ------------------------------------------------------------------ REGEX_INJECTION / REDOS
PREG_SUBJECT = {"preg_match": 1, "preg_match_all": 1, "preg_split": 1, "preg_grep": 1, "preg_replace": 2,
                "preg_filter": 2, "preg_replace_callback": 2}
PHP_DQ_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "v": "\v", "f": "\f", "e": "\x1b", "$": "$", '"': '"', "\\": "\\"}


def _php_literal(n, src: bytes) -> str | None:
    """Value of a plain PHP string literal with its quote-specific escapes applied."""
    raw = string_value(n, src)
    if raw is None:
        return None
    if node_text(n, src).startswith("'"):
        return raw.replace("\\\\", "\\").replace("\\'", "'")
    return re.sub(r"\\(.)", lambda m: PHP_DQ_ESCAPES.get(m.group(1), m.group(0)), raw, flags=re.S)



class _PregIndex:
    """File-level lookup: constants and single-assignment locals that hold a string literal."""

    def __init__(self, root, src: bytes):
        self.src = src
        self.consts: dict[str, str | None] = {}
        self.locals: dict[tuple[int, str], list] = {}
        for n in iter_nodes(root):
            if n.type == "const_element" and len(n.named_children) >= 2:
                key = node_text(n.named_children[0], src)
                self.consts[key] = None if key in self.consts else _php_literal(n.named_children[-1], src)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "variable_name":
                    sc = enclosing(n, FUNCTION_LIKE)
                    self.locals.setdefault((sc.id if sc is not None else 0, node_text(left, src)), []).append(
                        n.child_by_field_name("right"))
            elif n.type == "augmented_assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "variable_name":
                    sc = enclosing(n, FUNCTION_LIKE)
                    self.locals.setdefault((sc.id if sc is not None else 0, node_text(left, src)), []).append(None)

    def pattern(self, expr, at) -> str | None:
        v = _php_literal(expr, self.src)
        if v is not None:
            return v
        if expr.type == "variable_name":
            sc = enclosing(at, FUNCTION_LIKE)
            rights = self.locals.get((sc.id if sc is not None else 0, node_text(expr, self.src)), [])
            if len(rights) == 1 and rights[0] is not None:
                return _php_literal(rights[0], self.src)
        elif expr.type in {"class_constant_access_expression", "name", "argument"}:  # bare constants come as `argument`
            return self.consts.get(node_text(expr, self.src).split("::")[-1])
        return None


def _php_params(n, src: bytes) -> set[str]:
    fn = enclosing(n, FUNCTION_LIKE)
    names: set[str] = set()
    pl = fn.child_by_field_name("parameters") if fn is not None else None
    for p in (pl.named_children if pl is not None else []):
        v = p.child_by_field_name("name")
        if v is not None:
            names.add(node_text(v, src))
    return names


def _preg(t: TaintAnalyzer, idx: _PregIndex, n, name, args, src, out, raw=None):
    if n.type != "function_call_expression" or name not in PREG_SUBJECT or len(args) <= PREG_SUBJECT[name]:
        return
    pat_expr, subject = args[0], args[PREG_SUBJECT[name]]
    if pat_expr.type == "array_creation_expression":
        return
    literal = idx.pattern(pat_expr, n)
    if literal is None:
        origin = t.taint_of(pat_expr, "regex")
        if origin and "preg_quote" not in node_text(pat_expr, src):
            out.append(_sec("REGEX_INJECTION", n, "medium", source=origin,
                            guard="request data used as a regex pattern without preg_quote()", sink=f"{name}()",
                            reason="The caller controls the pattern: catastrophic backtracking (ReDoS) can hit the "
                                   "PCRE backtrack limit or pin the CPU, and metacharacters change what is matched. "
                                   "Escape it with preg_quote($value, '/') or compare as plain text."))
        return
    parts = redos.split_php_pattern(literal)
    a = redos.analyze(parts[0], "pcre", parts[1]) if parts else None
    if a is None or a.kind is None:
        return
    origin = t.taint_of(subject, "regex")
    if not origin and raw is not None and subject.type == "variable_name":
        # `if (preg_match($re, $q))` makes $q count as validated, but the match itself still runs on the raw value
        origin = raw().taint_of(subject, "regex")
    state = "tainted" if origin else "other"
    if not origin and subject.type == "variable_name" and node_text(subject, src) in _php_params(n, src):
        state, origin = "param", f"parameter '{node_text(subject, src)}' of the enclosing function"
    sev = redos.verdict(a, state)
    if sev:
        out.append(_sec("REDOS", n, sev, **redos.fields(a, state, origin, f"{name}() with {short(literal, 60)}")))


def analyze_security(root, src: bytes, taint: TaintAnalyzer, path=None) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out: list[dict] = []
    is_mongo = bool(MONGO_LIB_RE.search(code))
    preg_idx = _PregIndex(root, src) if "preg_" in code else None
    _raw: list = []

    def raw_taint():
        if not _raw:
            _raw.append(TaintAnalyzer(root, src, ignore_validators=frozenset(PREG_SUBJECT)))
        return _raw[0]

    for n in iter_nodes(root):
        if n.type in CALL_TYPES:
            recv, name = call_name(n, src)
            args = call_args(n)
            if is_mongo:
                _nosql(taint, n, name, args, src, out)
            if preg_idx is not None:
                _preg(taint, preg_idx, n, name, args, src, out, raw_taint)
            _jwt(n, recv, name, args, src, out)
            _cors(code, n, name, args, src, out)
            _cookie(n, name, args, src, out)
        elif n.type == "object_creation_expression":
            al = next((c for c in n.named_children if c.type == "arguments"), None)
            _jwt(n, "", "", [c.named_children[-1] if c.type == "argument" and c.named_children else c
                             for c in (al.named_children if al is not None else []) if c.type != "comment"], src, out)
        elif n.type == "array_element_initializer":
            _cookie_pair(n, src, out)
            kids = n.named_children
            if len(kids) == 2 and string_value(kids[0], src) == "allowed_origins" and CRED_TRUE_RE.search(code) and \
                    re.fullmatch(r"\[\s*['\"]\*['\"]\s*,?\s*\]", node_text(kids[1], src)):
                out.append(_cors_f(n, "'allowed_origins' => ['*'] with 'supports_credentials' => true"))
    _routes(root, src, code, out, path)
    return out


# ------------------------------------------------------------------ debug
TODO_RE = re.compile(r"^(?://+|/\*+|\*|#)\s*(TODO|FIXME|HACK|XXX)\b|\b(TODO|FIXME|HACK|XXX)\s*[:(]")
TODO_TOPIC_RE = re.compile(r"(?i)auth|permission|role|admin|validat|sanitiz|csrf|cors|ssl|tls|cert|token|secret|"
                           r"password|security|bypass|skip|disable")


def analyze_debug(root, src: bytes) -> list[dict]:
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t == "comment":
            txt = node_text(n, src)
            if TODO_RE.search(txt) and TODO_TOPIC_RE.search(txt):
                out.append(_f("SECURITY_BYPASS_TODO", n, "low", "php-debug", source=txt.strip("/*# ")[:100],
                              guard="pending marker on a security-relevant path", sink="auth / validation control flow",
                              reason="TODO/FIXME next to auth or validation usually means a check was skipped to make "
                                     "code run."))
            continue
        key = val = None
        if t == "assignment_expression":
            key, val = n.child_by_field_name("left"), n.child_by_field_name("right")
        elif t == "array_element_initializer" and len(n.named_children) == 2:
            key, val = n.named_children
        elif t in {"property_element", "const_element"} and len(n.named_children) >= 2:
            key, val = n.named_children[0], n.named_children[-1]
        if key is None or val is None:
            continue
        lit = string_value(val, src)
        if not lit:
            continue
        kname = (string_value(key, src) or node_text(key, src)).split("->")[-1].lstrip("$")
        if STUB_NAME_RE.search(kname) and STUB_VALUE_RE.match(lit):
            out.append(_f("TEST_STUB_LEAK", n, "low", "php-debug", source=f"{kname} = \"{lit}\"",
                          guard="placeholder credential in non-test code", sink="authentication / credential use",
                          reason="A dummy credential in production code either fails at runtime or becomes a "
                                 "guessable real one; load it from configuration."))
    return out
