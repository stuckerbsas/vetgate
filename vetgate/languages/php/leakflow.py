"""Information-leak flows for PHP, on the taint engine of taint.py with different sources and sinks.

ExcFlow:    exception details ($e->getTraceAsString(), getFile(), driver errorInfo, getMessage()) -> HTTP response,
            through arrays, DTOs, formatters and shared handlers.
SecretFlow: passwords, tokens, card data, authorization headers and whole request bodies -> log calls, through
            arrays, context arrays, formatted messages and helpers.
"""
import re

from ...core import make_finding
from ..nodejs.security import NOT_SENSITIVE_RE, SENSITIVE_NAME_RE
from . import common as _common
from .common import (CALL_TYPES, lazy_flow, FUNCTION_LIKE, SANITIZER_NAME_RE, SANITIZERS, call_args, call_name, enclosing,
                     iter_nodes, line_of, node_text, string_value)
from .taint import TaintAnalyzer

MODULE = "php-security"

EXC_TYPE_RE = re.compile(r"(?i)(?:^|\\)(?:Throwable|Exception|Error|\w+Exception|\w+Error)$")
EXC_METHODS = {"gettraceasstring", "gettrace", "getfile", "getline", "getmessage", "getprevious"}
EXC_DEEP_RE = re.compile(r"(?i)gettrace|getfile|getline|errorinfo|^\(string\)|getprevious")
DEBUG_COND_RE = re.compile(r"(?i)debug|display|verbose|environment\(|isLocal|APP_ENV|\bENV\b|isDev")
RESPONSE_FUNCS = {"response", "wp_send_json", "wp_send_json_error", "wp_send_json_success", "wp_die", "abort",
                  "json_response"}
RESPONSE_CLASSES = {"JsonResponse", "Response", "HtmlResponse", "TextResponse", "XmlResponse", "ResponseFactory"}
CARD_RE = re.compile(r"(?i)^(?:.*_)?(?:card_?(?:number|no|num)|cc_?num\w*|cvv|cvc|ssn|credit_?card|pan|iban|pin)$")
BODY_METHODS = {"all", "post", "getcontent", "getparsedbody", "toarray", "getbody", "getrawbody", "getpayload", "json",
                "getrawinput", "getjson", "get_params", "get_body_params", "get_json_params", "get_body"}
LOG_FUNCS = {"error_log", "syslog", "logger", "info", "debug", "warning", "error", "notice", "critical", "alert",
             "emergency", "log"}
LOG_RECV_RE = re.compile(r"(?i)^(?:Log|\\?Illuminate\\Support\\Facades\\Log|\$(?:this->)?(?:logger|log|audit\w*|\w*logger|"
                         r"\w*log)|logger\(\)|\$(?:this->)?container->get\(['\"]logger['\"]\))$")
MASK_NAME_RE = re.compile(r"(?i)^(?:mask|redact|obfuscat|anonymi[sz]e|censor|scrub|sanitiz|hash)")
WEAK_HELPER_RE = re.compile(r"(?i)filter|safe|strip|remov|clean|hid(?:e|den)|protect|secur|without|exclude|omit|public|"
                           r"limit|allow")
SECRET_URL_RE = re.compile(r"(?i)^\$?(?:\w*_)?(?:password|passwd|token|secret|reset|magic|signed)\w*(?:url|link|uri)$|"
                           r"^\$?\w*(?:Password|Token|Secret|Reset|Magic|Signed)\w*(?:Url|Link|Uri)$")
STRIPPERS = {"except", "forget", "array_diff_key", "array_diff_assoc", "omit", "array_except", "unset"}


ONE_WAY_RE = re.compile(r"(?i)^(?:hash\w*|md5|sha1|sha256|crc32|bcrypt\w*|password_hash|mask\w*|redact\w*|obfuscat\w*|"
                        r"strlen|mb_strlen|count|isset|empty|is_null|is_string|gettype|get_class)$")


def _partial_slice(args, src) -> bool:
    def num(a):
        t = node_text(a, src).strip()
        return int(t) if re.fullmatch(r"-?\d+", t) else None
    start = num(args[1])
    length = num(args[2]) if len(args) > 2 else None
    if length is not None:
        return 0 <= length <= 6
    return start is not None and -6 <= start < 0


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


def sensitive_key(name: str) -> bool:
    name = name.strip().lstrip("$")
    return bool((SENSITIVE_NAME_RE.match(name) and not NOT_SENSITIVE_RE.search(name)) or CARD_RE.match(name))


ENCODERS = {"json_encode", "serialize", "var_export", "print_r", "http_build_query", "implode", "join", "sprintf",
            "vsprintf", "strval", "array_values", "array_slice", "array_map", "explode"}


class ExcFlow(TaintAnalyzer):
    def comp(self, n, env) -> dict:
        if n is not None and n.type == "function_call_expression":
            low = call_name(n, self.src)[1].lower()
            a = call_args(n)
            if low in {"json_encode", "serialize", "var_export", "print_r", "http_build_query"} and a:
                return dict(self.comp(a[0], env))
        return super().comp(n, env)

    KIND_SAN = {}
    SAN = frozenset(SANITIZERS - {"json_encode", "serialize", "var_export", "print_r", "e", "htmlspecialchars",
                                  "htmlentities", "esc_html", "esc_attr", "urlencode", "rawurlencode",
                                  "http_build_query"})

    def _exc_vars(self, scope) -> set:
        got = self._exc_cache.get(scope.id)
        if got is None:
            got = set()
            if scope.type != "program":
                for p in self._params(scope):
                    ty = self._type_name(p.child_by_field_name("type"))
                    if ty and EXC_TYPE_RE.search(ty):
                        got.add(node_text(p.child_by_field_name("name"), self.src))
            for c in iter_nodes(scope):
                if c.type == "catch_clause":
                    for v in c.named_children:
                        if v.type == "variable_name":
                            got.add(node_text(v, self.src))
            self._exc_cache[scope.id] = got
        return got

    def _is_exc(self, var) -> bool:
        if var is None or var.type != "variable_name":
            return False
        a = var.parent
        while a is not None:
            if a.type in FUNCTION_LIKE or a.type == "program":
                if node_text(var, self.src) in self._exc_vars(a):
                    return True
            a = a.parent
        return False

    def is_source(self, n):
        t = n.type
        if t in {"member_call_expression", "nullsafe_member_call_expression"}:
            if call_name(n, self.src)[1].lower() in EXC_METHODS and self._is_exc(n.child_by_field_name("object")):
                return node_text(n, self.src)
        elif t in {"member_access_expression", "nullsafe_member_access_expression"}:
            nm = n.child_by_field_name("name")
            if nm is not None and node_text(nm, self.src) in {"errorInfo", "trace", "previous"} and \
                    self._is_exc(n.child_by_field_name("object")):
                return node_text(n, self.src)
        elif t == "cast_expression" and node_text(n, self.src).lstrip().lower().startswith("(string)") and \
                n.named_children and self._is_exc(n.named_children[-1]):
            return "(string) " + node_text(n.named_children[-1], self.src)
        return None

    def _route_params(self, sc) -> dict:
        return {}

    def __init__(self, root, src):
        self._exc_cache: dict = {}
        super().__init__(root, src)


class SecretFlow(TaintAnalyzer):
    KIND_SAN = {}
    SAN = frozenset(SANITIZERS - {"json_encode", "serialize", "var_export", "print_r", "e", "htmlspecialchars",
                                  "htmlentities", "esc_html", "esc_attr", "urlencode", "rawurlencode",
                                  "http_build_query", "isset", "empty"})

    def _sanitizes(self, low, name) -> bool:
        return low in self.SAN or bool(MASK_NAME_RE.match(name))

    def _unset(self, env, path):
        super()._unset(env, path)
        if "." in path and sensitive_key(path.rsplit(".", 1)[1]):
            env.kill(path.rsplit(".", 1)[0])  # a known secret is stripped from the body before it goes on

    def _store(self, env, path, comp, validated, append=False, main=False):
        if not comp and "." in path and sensitive_key(path.rsplit(".", 1)[1]):
            env.kill(path.rsplit(".", 1)[0])  # `$data['password'] = '***'` masks the key in the body
        super()._store(env, path, comp, validated, append=append, main=main)

    def _listed_keys(self, n):
        for a in call_args(n):
            for x in iter_nodes(a):
                if x.type in {"string", "encapsed_string"}:
                    v = string_value(x, self.src)
                    if v is not None:
                        yield v

    def is_source(self, n):
        d = super().is_source(n)
        t = n.type
        if not d:
            return None
        if t in CALL_TYPES:
            _, name = call_name(n, self.src)
            low = name.lower()
            args = call_args(n)
            if low in {"except", "only"}:
                listed = any(sensitive_key(k) for k in self._listed_keys(n))
                return d if (listed if low == "only" else not listed) else None
            if low in BODY_METHODS or (low in {"input", "get", "query"} and not args):
                return d
            key = string_value(args[0], self.src) if args else None
            if key is not None and sensitive_key(key):
                return d
            if low in {"bearertoken", "getbearertoken"}:
                return d
            return None
        if t in {"member_access_expression", "nullsafe_member_access_expression"}:
            nm = n.child_by_field_name("name")
            return d if nm is not None and sensitive_key(node_text(nm, self.src)) else None
        if t == "subscript_expression" and len(n.named_children) > 1:
            key = string_value(n.named_children[1], self.src)
            return d if key is not None and sensitive_key(key) else None
        if t == "variable_name":
            return d if node_text(n, self.src) in {"$_POST", "$_REQUEST", "$_COOKIE"} else None
        return d

    def comp(self, n, env) -> dict:
        t = n.type if n is not None else ""
        if t == "subscript_expression" and len(n.named_children) > 1:
            key = string_value(n.named_children[1], self.src)
            if key is not None and not sensitive_key(key):
                c = super().comp(n, env)
                if c and set(c) == {""} and all(_whole_body_read(d) for d, _ in c.values()):
                    return {}  # `$payload['memberId']`: one named, non-secret field picked out of the request body
                return c
        if t == "function_call_expression":
            low = call_name(n, self.src)[1].lower()
            a = call_args(n)
            if low in {"json_encode", "serialize", "var_export", "print_r", "http_build_query"} and a:
                return dict(self.comp(a[0], env))
        if t == "variable_name":
            c = super().comp(n, env)
            nm = node_text(n, self.src)
            if not c and sensitive_key(nm) and nm != "$this":
                if self._assigned_clean(n, nm, env):
                    return c
                return {"": (f"variable {nm}", False)}
            if not c and SECRET_URL_RE.match(nm):
                return {"": (f"variable {nm} (a link that may embed a secret)", False)}
            return c
        if t in {"member_access_expression", "nullsafe_member_access_expression"}:
            c = super().comp(n, env)
            nm = n.child_by_field_name("name")
            if not c and nm is not None and sensitive_key(node_text(nm, self.src)):
                return {"": (f"{node_text(n, self.src)}", False)}
            return c
        if t in CALL_TYPES:
            low = call_name(n, self.src)[1].lower()
            a_ = call_args(n)
            if low in {"substr", "mb_substr"} and len(a_) >= 2 and _partial_slice(a_, self.src):
                return {}  # the last / first few characters only (a masked card number)
            if low in STRIPPERS and any(sensitive_key(k) for k in self._listed_keys(n)):
                return {}  # the sensitive keys are removed before the value goes on
            if WEAK_HELPER_RE.search(call_name(n, self.src)[1]) and not self._sanitizes(low, call_name(n, self.src)[1]) \
                    and self._resolve(n) is None and low not in STRIPPERS:
                inner = {}
                for a in call_args(n):
                    self._merge(inner, self._whole(self.comp(a, env)))
                if inner:
                    f = self._collapse(inner)
                    return {"": (f"{f[0]} -> passed through unverified helper {call_name(n, self.src)[1]}()", False)}
        return super().comp(n, env)

    def _assigned_clean(self, n, nm, env) -> bool:
        """The variable named like a secret was last assigned a value that is provably not the secret (a literal,
        a cast, the result of a hashing / masking call or of a same-file helper that returns a clean value)."""
        sc = enclosing(n, FUNCTION_LIKE)
        last = None
        for a in iter_nodes(sc if sc is not None else self.root):
            if a.type == "assignment_expression" and a.end_byte <= n.start_byte:
                l = a.child_by_field_name("left")
                if l is not None and node_text(l, self.src) == nm and (last is None or a.start_byte > last.start_byte):
                    last = a
        if last is None:
            return False
        r = last.child_by_field_name("right")
        if r is None:
            return False
        if r.type in {"string", "integer", "float", "boolean", "null", "cast_expression"}:
            return True
        if r.type == "encapsed_string":
            return not any(c.type in {"variable_name", "member_access_expression"} for c in iter_nodes(r))
        if r.type in CALL_TYPES:
            recv, name = call_name(r, self.src)
            if self._sanitizes(name.lower(), name) or ONE_WAY_RE.match(name):
                return True
            if self._resolve(r) is not None and not self.comp(r, env):
                return True
        return False

    def _route_params(self, sc) -> dict:
        return {}


def _whole_body_read(desc: str) -> bool:
    """SecretFlow description of a whole request-body read ($request->all(), getContent(), $_POST, ...): it may hold a
    password somewhere, but a non-secret key picked out of it is that field only. Secret-named variables / properties
    and secret links are not body reads."""
    head = desc.split(" -> ", 1)[0].strip()
    if head.startswith("variable ") or "may embed a secret" in desc:
        return False
    if head in {"$_POST", "$_REQUEST", "$_COOKIE"}:
        return head != "$_COOKIE"
    m = re.search(r"(?:->|::)\s*(\w+)\s*\(\s*\)\s*$", head)
    return bool(m) and m.group(1).lower() in BODY_METHODS | {"input", "get", "query"}


def _exception_reads_guarded(n, src) -> bool:
    """r3-err: the detail is copied into the payload only under a debug check (`if (config('app.debug'))
    $body['debug'] = $e->getMessage();`) and the payload is sent outside it: every exception-method read in the
    enclosing catch sits under a debug guard."""
    c = enclosing(n, {"catch_clause"})
    body = c.child_by_field_name("body") if c is not None else None
    if body is None:
        return False
    reads = [m for m in iter_nodes(body) if m.type in {"member_call_expression", "nullsafe_member_call_expression"}
             and call_name(m, src)[1].lower() in EXC_METHODS]
    return bool(reads) and all(_under_debug_guard(m, src) for m in reads)


def _under_debug_guard(n, src) -> bool:
    p = n.parent
    while p is not None and p.type not in FUNCTION_LIKE:
        if p.type in {"if_statement", "else_if_clause", "conditional_expression"}:
            cond = p.child_by_field_name("condition") or (p.named_children[0] if p.named_children else None)
            if cond is not None and DEBUG_COND_RE.search(node_text(cond, src)):
                return True
        p = p.parent
    return False


EXC_TYPE_TEXT_RE = re.compile(r"(?i)Throwable|Exception|Error")


def _has_exception_var(root, src) -> bool:
    """ExcFlow's only sources are variables holding an exception: catch variables and exception-typed parameters."""
    for n in iter_nodes(root):
        if n.type == "catch_clause":
            return True
        if n.type in {"simple_parameter", "property_promotion_parameter", "variadic_parameter"}:
            ty = n.child_by_field_name("type")
            if ty is not None and EXC_TYPE_TEXT_RE.search(node_text(ty, src)):
                return True
    return False


def _has_exception_source(root, src) -> bool:
    """The node kinds ExcFlow.is_source starts from: exception methods, errorInfo / trace / previous, (string) casts."""
    for n in iter_nodes(root):
        t = n.type
        if t in {"member_call_expression", "nullsafe_member_call_expression"}:
            if call_name(n, src)[1].lower() in EXC_METHODS:
                return True
        elif t in {"member_access_expression", "nullsafe_member_access_expression"}:
            nm = n.child_by_field_name("name")
            if nm is not None and node_text(nm, src) in {"errorInfo", "trace", "previous"}:
                return True
        elif t == "cast_expression" and node_text(n, src).lstrip().lower().startswith("(string)"):
            return True
    return False


def _domain_exception_4xx(n, src) -> bool:
    """Message of a specific (domain / validation) exception caught by type and answered with an explicit 4xx:
    meant for the client (errdetail.py)."""
    from ...errdetail import client_error_4xx, specific_types
    c = enclosing(n, {"catch_clause"})
    if c is None or not client_error_4xx(node_text(n, src)):
        return False
    ty = c.child_by_field_name("type")
    return ty is not None and specific_types(node_text(ty, src).split("|"))


def _exception_sinks(root, src, out):
    if not (_common.FLOW_EAGER or (_has_exception_var(root, src) and _has_exception_source(root, src))):
        return
    flow = lazy_flow(lambda: ExcFlow(root, src))
    for n in iter_nodes(root):
        t = n.type
        targets = []
        sink = ""
        if t == "echo_statement":
            for c in n.named_children:
                targets += c.named_children if c.type == "sequence_expression" else [c]
            sink = "echo"
        elif t == "print_intrinsic" and n.named_children:
            targets, sink = [n.named_children[0]], "print"
        elif t == "exit_statement" and n.named_children:
            targets, sink = [n.named_children[0]], "exit()"
        elif t in CALL_TYPES:
            recv, name = call_name(n, src)
            low = name.lower()
            args = call_args(n)
            if t == "function_call_expression":
                if low in RESPONSE_FUNCS:
                    targets, sink = (args[1:] if low == "abort" else args[:1]), f"{name}()"
            elif low == "write" and re.search(r"(?i)body|stream", recv):
                targets, sink = args[:1], "response body"
            elif low in {"json", "withjson", "setcontent", "setdata", "response"} and \
                    re.search(r"(?i)response|\$this$|json", recv):
                targets, sink = args[:1], f"{name}()"
        elif t == "object_creation_expression":
            cn = next((c for c in n.named_children if c.type in {"name", "qualified_name"}), None)
            if cn is not None and node_text(cn, src).lstrip("\\").rsplit("\\", 1)[-1] in RESPONSE_CLASSES:
                targets, sink = call_args(n)[:1], "response"
        for a in targets:
            comp = flow.comp_of(a)
            if not comp:
                continue
            descs = [f[0] for f in comp.values()]
            if _under_debug_guard(n, src) or _exception_reads_guarded(n, src):
                continue
            deep = [d for d in descs if EXC_DEEP_RE.search(d)]
            if not deep and _domain_exception_4xx(n, src):
                break
            out.append(_f("EXCEPTION_DETAILS_IN_RESPONSE", n, "medium" if deep else "low",
                          source=(deep or descs)[0], guard="exception details sent to the client", sink=sink,
                          reason="Messages, file paths, traces and driver errors reveal internals to attackers. Log "
                                 "them and return a generic error."))
            break


def _redaction_installed(root, src) -> bool:
    """The file wires a log processor / formatter and holds a list of sensitive key names to mask (>= 2)."""
    has_processor = any(n.type in CALL_TYPES and call_name(n, src)[1] in {"pushProcessor", "setProcessors", "addProcessor"}
                        for n in iter_nodes(root))
    if not has_processor:
        return False
    for n in iter_nodes(root):
        if n.type == "array_creation_expression":
            names = [string_value(x.named_children[0], src) for x in n.named_children if x.type == "array_element_initializer" and
                     len(x.named_children) == 1 and x.named_children[0].type in {"string", "encapsed_string"}]
            if sum(1 for v in names if v and sensitive_key(v)) >= 2:
                return True
    return False


SECRET_CALLS = BODY_METHODS | {"input", "get", "query", "bearertoken", "getbearertoken", "only", "except", "compact"}


def _has_secret_candidate(root, src) -> bool:
    """The node kinds SecretFlow starts from: names / keys that look sensitive, request-body reads, bearer tokens,
    $_POST / $_REQUEST / $_COOKIE, secret-bearing link variables."""
    for n in iter_nodes(root):
        t = n.type
        if t in {"variable_name", "name"}:
            txt = node_text(n, src)
            if txt in {"$_POST", "$_REQUEST", "$_COOKIE"} or sensitive_key(txt) or SECRET_URL_RE.match(txt):
                return True
        elif t in {"string", "encapsed_string"}:
            v = string_value(n, src)
            if v is not None and sensitive_key(v):
                return True
        elif t in CALL_TYPES and call_name(n, src)[1].lower() in SECRET_CALLS:
            return True
    return False


def _log_sinks(root, src, out):
    if _redaction_installed(root, src):
        return
    if not _common.FLOW_EAGER and not _has_secret_candidate(root, src):
        return
    flow = lazy_flow(lambda: SecretFlow(root, src))
    for n in iter_nodes(root):
        if n.type not in CALL_TYPES:
            continue
        recv, name = call_name(n, src)
        if not ((n.type == "function_call_expression" and name in {"error_log", "syslog"}) or
                (name in LOG_FUNCS and LOG_RECV_RE.match(re.sub(r"\s+", "", recv)))):
            continue
        for a in call_args(n):
            comp = flow.comp_of(a)
            if comp:
                desc = next(iter(comp.values()))[0]
                weak = "unverified helper" in desc or "may embed a secret" in desc
                out.append(_f("LOG_SENSITIVE_DATA", n, "low" if weak else "medium", source=desc, guard="secret value written to the log",
                              sink=f"{name}()", reason="Logs are widely readable and retained; never log passwords, "
                                                       "tokens, card data or whole request bodies."))
                break




def analyze_leaks(root, src: bytes, text: str) -> list[dict]:
    out: list[dict] = []
    _exception_sinks(root, src, out)
    _log_sinks(root, src, out)
    return out
