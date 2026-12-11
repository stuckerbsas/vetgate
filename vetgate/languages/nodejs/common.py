"""Node.js / TypeScript pack: parsers, helpers and the intra-file taint engine.

Same model as the C# pack: one file, taint per function (closures inherit), request data followed through
locals, destructuring, template strings and well-known builders; same-file helper summaries for returns.
"""
import contextlib
import os
import re
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Parser

from ..csharp.common import enclosing, iter_nodes, line_of, node_text  # generic tree helpers  # noqa: F401
from ...core import make_finding, short  # noqa: F401

_JS = Language(tsjs.language())
_TS = Language(tsts.language_typescript())
_TSX = Language(tsts.language_tsx())
PARSERS = {
    ".js": Parser(_JS), ".mjs": Parser(_JS), ".cjs": Parser(_JS), ".jsx": Parser(_JS),
    ".ts": Parser(_TS), ".mts": Parser(_TS), ".cts": Parser(_TS), ".tsx": Parser(_TSX),
}

FUNCTION_LIKE = {"function_declaration", "function_expression", "arrow_function", "method_definition",
                 "generator_function_declaration", "generator_function", "function"}
STRING_NODES = {"string", "template_string"}
LITERAL_NODES = {"string", "number", "true", "false", "null", "undefined", "regex"}

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "del", "all", "options", "head", "use", "route"}
ROUTER_RECEIVER_RE = re.compile(r"(?i)^(?:app|router|server|api|routes?|fastify|instance|r|express\(\)|"
                                r"express\.Router\(\)|\w*router|\w*app)$")
NEXT_HANDLER_NAMES = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "handler", "middleware"}
NEST_PARAM_DECORATORS = {"Body", "Query", "Param", "Headers", "Req", "Request", "UploadedFile", "Cookies", "Args", "Arg",
                         "Payload", "MessageBody", "Ctx", "UploadedFiles", "Session"}
WEAK_HANDLER_NAMES = {"action", "loader", "load", "handle", "getServerSideProps", "getStaticProps", "onRequest", "actions"}
HANDLER_PARAM_NAMES = {"request", "req", "params", "url", "cookies", "locals", "query", "event", "context", "ctx", "input"}
SOCKET_SKIP_EVENTS = {"error", "close", "disconnect", "disconnecting", "open", "connect", "end", "drain", "finish", "listening"}
QUEUE_CALLBACK_KEYS = {"eachMessage", "eachBatch", "handleMessage", "handleMessageBatch", "processor", "onMessage", "onJob"}
REQ_DEFAULT_NAMES = {"req", "request", "ctx"}
H3_WRAPPERS = {"defineEventHandler", "eventHandler", "defineCachedEventHandler", "defineNuxtEventHandler", "defineLazyEventHandler",
               "defineWebSocketHandler", "defineResponseHandler"}
H3_READERS = ("readBody", "readRawBody", "readValidatedBody", "readFormData", "readMultipartFormData", "getQuery", "getValidatedQuery",
              "getRouterParams", "getRouterParam", "getValidatedRouterParams", "getHeader", "getHeaders", "getRequestHeader",
              "getRequestHeaders", "getCookie", "parseCookies", "getRequestURL", "getRequestPath")
LAMBDA_EVENT_PROPS = {"queryStringParameters", "pathParameters", "multiValueQueryStringParameters", "requestContext", "rawQueryString",
                      "Records", "httpMethod", "routeKey", "rawPath", "stageVariables"}
REQ_FIELDS = ("query", "body", "params", "headers", "cookies", "signedCookies", "files", "file", "url",
              "originalUrl", "path", "rawBody", "queryStringParameters", "pathParameters",
              "multiValueQueryStringParameters", "nextUrl", "Records")
CLIENT_SOURCE_RE = re.compile(r"^(?:window\.|document\.|globalThis\.)?location\.(?:search|hash|href|pathname)\b|"
                              r"^document\.(?:URL|documentURI|referrer|cookie)\b|^window\.name\b")
# pasted / dropped HTML (text/html only; plain text is usually sanitized or inserted as text): attacker-supplied HTML the page did not author (not URL data: no redirect findings)
BROWSER_INPUT_RE = re.compile(r"^(?:await\s+)?[\w$.?]*(?:clipboardData|dataTransfer)\.getData\(\s*['\"](?:text/html|html)['\"]\s*\)")
# Angular ActivatedRoute: this.route.snapshot.queryParams['x'], route.paramMap.get('id'), activatedRoute.fragment
ANGULAR_ROUTE_RE = re.compile(r"^(?:await)?(?:this\.)?\w*[Rr]oute\.(?:snapshot\.)?(?:queryParams|params|paramMap|queryParamMap|fragment)\b")
# text read back from the page (form fields, element text / attributes): reaching a markup sink = XSS through the DOM.
# Always reported low and only for XSS (nodejs/__init__.py): it is the page's own content, not request data.
DOM_TEXT_RE = re.compile(
    r"^(?:await)?(?:"
    r"\$\((?!this\))[^()]*\)(?:\.(?:find|closest|children|first|last|eq|parent)\([^()]*\))*\.(?:val|text)\(\)$|"
    r"\$\((?!this\))[^()]*\)(?:\.(?:find|closest|children|first|last|eq|parent)\([^()]*\))*\.(?:attr|prop)\(['\"][\w-]+['\"]\)$|"
    r"document\.(?:getElementById|querySelector)\([^()]*\)\.(?:innerText|textContent|value)$|"
    r"document\.(?:querySelectorAll|getElementsByName|getElementsByClassName|getElementsByTagName)\([^()]*\)\[\d+\]\.(?:innerText|textContent|value)$|"
    r"document\.(?:getElementById|querySelector)\([^()]*\)\.getAttribute\(['\"][\w-]+['\"]\)$|"
    r"(?:e|ev|evt|event)\.target\.(?:value|files\[0\]\.name)$)")
ARCHIVE_LIB_RE = re.compile(r"""['"](?:unzip|unzipper|tar-stream|tar|yauzl|adm-zip|decompress-zip|node-stream-zip)['"]""")
SEARCH_PARAMS_RE = re.compile(r"searchParams\s*\.\s*(?:get|getAll)\s*\(|URLSearchParams\(")

SANITIZERS = {"parseInt", "parseFloat", "Number", "Boolean", "encodeURIComponent", "encodeURI", "escape",
              "escapeHtml", "basename", "isNaN", "isFinite", "includes", "startsWith", "endsWith", "test",
              "has", "indexOf", "isValid", "isUUID", "isInt", "isEmail", "toNumber", "BigInt", "sanitize",
              "purify", "stringify_safe", "ObjectId", "isValidObjectId"}
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|escape|encode|clean|safe|whitelist|allowlist|normaliz\w*path)")
STRING_BUILDERS = {"join", "resolve", "format", "concat", "String", "toString", "trim", "trimStart", "trimEnd",
                   "toLowerCase", "toUpperCase", "replace", "replaceAll", "slice", "substring", "substr", "split",
                   "decodeURIComponent", "decodeURI", "stringify", "from", "padStart", "padEnd", "normalize",
                   "at", "flat", "map", "filter", "dirname", "relative", "toNamespacedPath", "realpathSync", "realpath",
                   "unescape", "sprintf", "printf", "trimLeft", "trimRight", "trunc", "truncate", "ellipsize", "abbreviate"}
# parse(x) keeps the taint of x for these libraries: JSON.parse(req.body.s), require("query-string").parse(req.url)
PARSE_RECV_RE = re.compile(r"(?:^|[.(/\"'`-])(?:url|querystring|querystringify|qs|JSON|query-string|queryString|yaml|YAML)[\"'`)]*$")
# callbacks whose first parameter receives the (tainted) receiver value or its elements
# calls whose errors do not quote their arguments
NO_THROW_ON_INPUT = {"assign", "pick", "omit", "join", "val", "text", "attr", "setItem", "getItem", "push", "concat",
                     "keys", "values", "entries", "log", "info", "warn", "error", "debug"}
CALLBACK_METHODS = {"then", "forEach", "map", "filter", "some", "every", "find", "findIndex", "flatMap", "reduce",
                    "reduceRight", "findLast", "findLastIndex", "sort", "toSorted"}
CALLBACK_ELEMENT_PARAM = {"reduce": 1, "reduceRight": 1}  # (accumulator, element): the element is the second parameter
WHITELIST_STRIP_RE = re.compile(r"^/\[\^(?:[A-Za-z0-9_\-]|\\w|a-z|A-Z|0-9)+\]\+?/[gimsuy]*$")
UPLOAD_SERVER_PROPS = {"path", "filepath", "tempFilePath", "destination"}  # multer disk storage: set by the server, not the client
UPLOAD_PATH_MARK = "uploadpath"  # pseudo "safe kind": the value is the server-made path of an uploaded file (cross-file probes)
UPLOAD_ORIGIN_RE = re.compile(r"'(?:req|request|ctx(?:\??\.request)?)\??\.files?\b")  # origin text of an uploaded-file object
NON_PROPAGATING = {"length", "size"}
# checks that, when they reject the value (early return / throw) before a `return v`, make v a validated value:
# containment (startsWith), pattern (.test), allow-list membership, host checks, `..` checks, isValid*()
RETURN_GUARDS = [re.compile(p) for p in (
    r"\.startsWith\(", r"\.test\(", r"\.(?:includes|has)\(", r"\.indexOf\(\s*['\"]\.\.", r"\.hostname\b", r"\.host\b",
    r"\.origin\b", r"\.protocol\b", r"\bis(?:Valid|Safe|Allowed|Trusted|Permitted|Inside|Within|Contained)\w*\(", r"\.match\(",
    r"\btimingSafeEqual\(", r"\.verify(?:Sync)?\(", r"\.compare(?:Sync)?\(")]
SOCKETIO_RE = re.compile(r"socket\.io|from\s+['\"]socket\.io|require\(\s*['\"]socket\.io")
COERCED = " (as text)"  # appended to a stored origin that went through String() / a template / concatenation: no longer an object
COERCE_CALLS = {"String", "toString", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "replace", "replaceAll",
                "slice", "substring", "substr", "padStart", "padEnd", "normalize", "format", "sprintf", "concat"}
ESCAPE_REPLACEMENT_RE = re.compile(r"\$&|\$1|^\s*['\"]\\+['\"]")
COMPARISON_OPS = {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "&&", "||", "instanceof", "in"}


def parser_for(path: Path):
    return PARSERS.get(path.suffix.lower(), PARSERS[".js"])


def callee(call, src: bytes) -> tuple[str, str]:
    """(receiver_text, name) of a call/new expression."""
    fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    # tree-sitter-typescript reads `await pool.query<Row>(...)` as a call whose function is the `await ...` expression
    while fn is not None and fn.type == "await_expression" and call.type == "call_expression":
        inner = [c for c in fn.children if c.is_named]
        fn = inner[0] if inner else None
    if fn is None:
        return "", ""
    if fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        return (node_text(obj, src) if obj is not None else ""), (node_text(prop, src) if prop is not None else "")
    if fn.type in {"identifier", "property_identifier"}:
        return "", node_text(fn, src)
    return node_text(fn, src), ""


def call_args(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None or args.type == "template_string":
        return []
    return [c for c in args.children if c.is_named and c.type != "comment"]


def is_tagged_template(call) -> bool:
    args = call.child_by_field_name("arguments")
    return args is not None and args.type == "template_string"


def unwrap(expr):
    """Strip TS/JS wrappers that do not change the value: parentheses, await, `as`, `!`, `satisfies`."""
    while expr is not None and expr.type in {"parenthesized_expression", "await_expression", "as_expression",
                                             "non_null_expression", "satisfies_expression", "type_assertion"}:
        inner = [c for c in expr.children if c.is_named and c.type not in {"type_identifier", "predefined_type",
                                                                           "generic_type", "type_annotation"}]
        expr = inner[0] if inner else None
    return expr


def object_props(obj, src: bytes) -> dict:
    """{key: value_node} for an object literal (shorthand `{ secret }` maps key -> identifier)."""
    out = {}
    if obj is None or obj.type != "object":
        return out
    for c in obj.children:
        if c.type == "pair":
            k = c.child_by_field_name("key")
            v = c.child_by_field_name("value")
            if k is not None and v is not None:
                out[node_text(k, src).strip("'\"`")] = v
        elif c.type == "shorthand_property_identifier":
            out[node_text(c, src)] = c
    return out


def collect_const_names(root, src: bytes) -> set[str]:
    """Names bound once to a literal/constant expression and never reassigned in this file."""
    reassigned: set[str] = set()
    decls: list[tuple[str, object]] = []
    for n in iter_nodes(root):
        if n.type in {"assignment_expression", "augmented_assignment_expression"}:
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                reassigned.add(node_text(left, src))
        elif n.type == "update_expression":
            arg = n.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                reassigned.add(node_text(arg, src))
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name")
            value = n.child_by_field_name("value")
            if name is not None and name.type == "identifier" and value is not None:
                decls.append((node_text(name, src), value))
    names: set[str] = set()
    dynamic: set[str] = set()
    for name, value in decls:
        if name not in reassigned and name not in dynamic and is_constant(value, names, src):
            names.add(name)
        else:
            dynamic.add(name)
            names.discard(name)
    return names


def is_constant(expr, consts: set[str], src: bytes) -> bool:
    expr = unwrap(expr)
    if expr is None:
        return False
    t = expr.type
    if t in LITERAL_NODES:
        return True
    if t == "template_string":
        return all(is_constant(_subst_expr(c), consts, src) for c in expr.children if c.type == "template_substitution")
    if t == "binary_expression":
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        return bool(left and right) and is_constant(left, consts, src) and is_constant(right, consts, src)
    if t == "identifier":
        return node_text(expr, src) in consts
    if t == "member_expression":
        prop = expr.child_by_field_name("property")
        obj = expr.child_by_field_name("object")
        txt = node_text(expr, src)
        # SCREAMING_CASE constants and enum-like members (Config.TABLE, Tables.users)
        return bool(prop) and (node_text(prop, src).isupper() or (obj is not None and node_text(obj, src) in consts)
                               or re.match(r"^[A-Z][A-Za-z]+\.[A-Za-z_]+$", txt) is not None)
    return False


def _subst_expr(sub):
    inner = [c for c in sub.children if c.is_named]
    return inner[0] if inner else sub


def dynamic_parts(expr, consts: set[str], src: bytes) -> list[str]:
    expr = unwrap(expr)
    parts: list[str] = []
    if expr is None:
        return parts
    if expr.type == "template_string":
        for c in expr.children:
            if c.type == "template_substitution":
                e = _subst_expr(c)
                if not is_constant(e, consts, src) and not _is_sanitized(e, src):
                    parts.append(node_text(e, src))
    elif expr.type == "binary_expression" and node_text(expr.child_by_field_name("operator"), src) == "+":
        for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
            if side is not None:
                parts.extend(dynamic_parts(side, consts, src))
    elif not is_constant(expr, consts, src):
        parts.append(node_text(expr, src))
    return parts


HOST_CHECK_KINDS = frozenset({"ssrf", "redirect"})  # sink kinds a URL-host allow-list protects
ACTIVE_SINK = {"kind": None}  # kind of the sink rule that is running (set by security._with_sink_kind)
SCHEME_CHECK_RE = re.compile(r"\.protocol\b|\.startsWith\(\s*['\"`]https?:?(?:\/\/)?['\"`]\s*\)")
SAFE_MARK_RE = re.compile(r" \[safe:([\w,]+)\]")
KIND_BY_NAME = [
    (re.compile(r"(?i)reg(?:ex|exp|ular)|^re(?:Escape|Quote)|escapeRe$"), frozenset({"regex"})),
    (re.compile(r"(?i)html|xss|dompurify|purify"), frozenset({"xss"})),
    (re.compile(r"(?i)sql|escapeLiteral|escapeIdentifier|sqlstring"), frozenset({"sql"})),
    (re.compile(r"(?i)shell|quote$|^quote"), frozenset({"cmd"})),
    (re.compile(r"^(?:basename|sanitizeFilename|sanitize-filename|filenamify)$"), frozenset({"path"})),
    (re.compile(r"^encodeURIComponent$"), frozenset({"xss", "redirect", "path", "ssrf"})),
    (re.compile(r"^encodeURI$"), frozenset({"xss"})),  # leaves / ? # & : alone: it does not stop a traversal, a redirect target or a host
]


def sanitizer_kinds(name: str, recv: str):
    """Sink kinds a sanitizer neutralises, or None when it cleans for every kind (coercions, validators, generic sanitize/clean)."""
    last = recv.split(".")[-1] if recv else ""
    if last == "RegExp" and name == "escape":
        return frozenset({"regex"})
    if last in {"DOMPurify", "xss", "sanitizeHtml", "he", "_", "lodash", "validator", "entities"} and name in {
            "escape", "sanitize", "encode", "encodeHTML", "escapeHtml", "unescape"} or last in {"DOMPurify", "xss", "sanitizeHtml"}:
        return frozenset({"xss"})
    if name in {"escape", "escapeId", "format"} and re.search(r"(?i)sql|pool|conn|db$|client|knex|sequelize", last):
        return frozenset({"sql"})  # mysql.escape(x), connection.escape(x), SqlString.escape(x)
    for rx, kinds in KIND_BY_NAME:
        if rx.search(name):
            return kinds
    return None


def add_safe_kinds(origin, kinds):
    if not origin:
        return None
    m = SAFE_MARK_RE.search(origin)
    have = set(m.group(1).split(",")) if m else set()
    base = (origin[:m.start()] + origin[m.end():]) if m else origin
    return f"{base} [safe:{','.join(sorted(have | set(kinds)))}]"


def _is_sanitized(e, src: bytes) -> bool:
    e = unwrap(e)
    if e is None or e.type != "call_expression":
        return False
    recv, name = callee(e, src)
    hit = name in SANITIZERS or bool(SANITIZER_NAME_RE.match(name or "")) or \
        bool(re.search(r"(?i)escape|quote|identifier|placeholder", name or ""))
    if hit and ACTIVE_SINK["kind"]:
        kinds = sanitizer_kinds(name or "", recv)
        if kinds is not None and ACTIVE_SINK["kind"] not in kinds:
            return False  # an HTML encoder does not make a SQL / shell string safe
    return hit


def is_string_building(expr, consts: set[str], src: bytes) -> bool:
    expr = unwrap(expr)
    if expr is None:
        return False
    if expr.type == "template_string":
        return bool(dynamic_parts(expr, consts, src))
    if expr.type == "binary_expression" and node_text(expr.child_by_field_name("operator"), src) == "+":
        return bool(dynamic_parts(expr, consts, src))
    return False


def literal_text(expr, src: bytes) -> str:
    """Concatenated literal fragments of a string-building expression (for keyword checks)."""
    expr = unwrap(expr)
    if expr is None:
        return ""
    if expr.type == "string":
        return node_text(expr, src).strip("'\"")
    if expr.type == "template_string":
        return "".join(node_text(c, src) for c in expr.children if c.type == "string_fragment")
    if expr.type == "binary_expression":
        return literal_text(expr.child_by_field_name("left"), src) + " " + literal_text(expr.child_by_field_name("right"), src)
    return ""


# --------------------------------------------------------------------------------------
# Taint
# --------------------------------------------------------------------------------------

def _is_regex_receiver(fn) -> bool:
    """fn is `<regex literal>.exec` or `new RegExp(...).exec`: the match groups are slices of the argument."""
    if fn is None or fn.type != "member_expression":
        return False
    obj = unwrap(fn.child_by_field_name("object"))
    if obj is None:
        return False
    if obj.type == "regex":
        return True
    if obj.type == "new_expression":
        c = obj.child_by_field_name("constructor")
        return c is not None and c.type == "identifier" and c.text == b"RegExp"
    return False


_NO_PGF = object()


class TaintAnalyzer:
    def __init__(self, root, src: bytes):
        self.root, self.src = root, src
        self.text = src.decode("utf-8", errors="ignore")
        # hapi hands the parsed body over as `request.payload`
        hapi_ns, hapi_fns = module_bindings(root, src, {"@hapi/hapi", "hapi", "@hapi/boom"})
        self.req_fields = REQ_FIELDS + (("payload",) if hapi_ns or hapi_fns or re.search(r"@hapi/hapi|require\(['\"]hapi['\"]\)", self.text) else ())
        self._cache: dict[tuple, dict] = {}
        self._scope_memo: dict[int, object] = {}
        self._alias_cache: dict[int, set] = {}
        self.functions: dict[str, list] = {}
        all_nodes = list(iter_nodes(root))
        for n in all_nodes:
            if n.type in {"function_declaration", "generator_function_declaration", "method_definition"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.functions.setdefault(node_text(name, src), []).append(n)
            elif n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
                if name is not None and name.type == "identifier" and value is not None and value.type in {
                        "arrow_function", "function_expression", "function"}:
                    self.functions.setdefault(node_text(name, src), []).append(value)
        # classes: methods by name (typed receivers), constructor, `this.x` state shared by the methods of a class
        self.classes: dict[str, object] = {}
        self.class_methods: dict[int, dict[str, list]] = {}
        self.method_class: dict[int, object] = {}
        for n in all_nodes:
            if n.type in {"class_declaration", "class"}:
                cname = n.child_by_field_name("name")
                if cname is not None:
                    self.classes.setdefault(node_text(cname, src), n)
                body = n.child_by_field_name("body")
                table = self.class_methods.setdefault(n.id, {})
                for m in (body.children if body is not None else []):
                    if m.type == "method_definition":
                        mn = m.child_by_field_name("name")
                        if mn is not None:
                            table.setdefault(node_text(mn, src), []).append(m)
                            self.method_class[m.id] = n
                    elif m.type in {"public_field_definition", "field_definition"}:
                        mv = unwrap(m.child_by_field_name("value"))
                        mn = m.child_by_field_name("name") or m.child_by_field_name("property")
                        if mv is not None and mv.type in {"arrow_function", "function_expression"} and mn is not None:
                            table.setdefault(node_text(mn, src), []).append(mv)
                            self.method_class[mv.id] = n
        # module-level containers / variables that functions write to (`const queue = []`, `const cache = new Map()`):
        # what one function stores in them is what another function reads back
        self.module_names: set[str] = set()
        for c in root.children:
            d = c.child_by_field_name("declaration") if c.type == "export_statement" else c
            if d is not None and d.type in {"lexical_declaration", "variable_declaration"}:
                for v in d.children:
                    if v.type != "variable_declarator":
                        continue
                    nm, val = v.child_by_field_name("name"), unwrap(v.child_by_field_name("value"))
                    if nm is None or nm.type != "identifier" or val is None:
                        continue
                    if val.type in {"array", "object"} or (val.type == "new_expression" and callee(val, src)[1] in {
                            "Map", "Set", "WeakMap", "WeakSet", "Array", "Object"}) or d.children[0].type in {"let", "var"}:
                        self.module_names.add(node_text(nm, src))
        self.global_writers: list = []
        if self.module_names:
            for n in all_nodes:
                if n.type in FUNCTION_LIKE and self._writes_module_state(n):
                    self.global_writers.append(n)
        self.global_state: dict[str, dict] = {}
        self._types: dict[int, dict] = {}
        self._field_types: dict[int, dict] = {}
        self._blocked: set[str] = set()
        self._guard_cache: dict = {}
        self._schema_ns = None
        self._ipc_fns = None
        self._blocked_paths: frozenset = frozenset()  # value paths an allow-list / anchored-pattern check protects at the sink being read
        self._summaries: dict[tuple, set[int]] = {}
        self._busy: set[tuple] = set()
        # Call-site seeding: a same-file helper's parameter is tainted when some caller in this file passes
        # request data in that position ((fn.id, index, mode) -> (whole origin, {field: origin})). Single-file.
        self.call_seeds: dict[tuple, tuple] = {}
        self.alias_seeds: dict[int, frozenset] = {}  # fn.id -> parameter indexes that receive the request object itself
        self.class_state: dict[tuple, dict] = {}  # (class.id, mode) -> {"this.x": origin}
        self._call_cache: dict[tuple, tuple] = {}
        self._cur_mode = "any"  # mode of the expression being evaluated (request / rand / err flows share expr_taint)
        self._seeded: set = set()
        self._flowing = 0  # >0 while taint is being propagated / summarised: markers travel, they are only judged at a sink
        self.sink_kind = None  # kind of sink the rule being run reports (cmd, sql, path, xss, redirect, ssrf ...)
        # Cross-file (vetgate/crossfile.py): `xf` resolves calls to functions imported from other project files;
        # `ext_seeds` are call seeds injected from outside (summary builds seed every parameter of an exported function)
        self.xf = None
        self.upload_path_clean = False  # probing: a marked parameter's `.path` counts as clean (see xfile.compute_sinks)
        self.ext_seeds: dict[tuple, tuple] = {}
        self.ext_scope_taint: dict[int, dict] = {}  # fn.id -> {path: origin}: request data a middleware stored for this handler

    def scope_of(self, node):
        """Enclosing function, or the program node for module-level code (scripts, client bundles)."""
        hit = self._scope_memo.get(node.id, 0)
        if hit != 0:
            return hit
        fn = enclosing(node, FUNCTION_LIKE)
        if fn is None and node.id != self.root.id:
            fn = self.root
        self._scope_memo[node.id] = fn
        return fn

    # ---------------------------------------------------------------- request objects
    def aliases_for(self, scope, mode: str) -> set[str]:
        """Names the sources of `mode` are read through: request objects for the request modes, a marker for the
        flows that start at `Math.random()` ("rand"); the error and value modes read no aliases."""
        if mode == "rand":
            return {"#rand"}
        if mode in {"err", "const"}:
            return set()
        return self.request_aliases(scope)

    def request_aliases(self, scope) -> set[str]:
        """Names that hold the framework request object in this scope (req, request, ctx, custom names)."""
        if scope is None:
            return set(REQ_DEFAULT_NAMES)
        if scope.id in self._alias_cache:
            return self._alias_cache[scope.id]
        aliases = set(self.request_aliases(self.scope_of(scope)))
        params = self._params(scope)
        if params and self._is_handler(scope):
            first = params[0]
            if first.type == "identifier":
                aliases.add(node_text(first, self.src))
            elif first.type == "object_pattern":
                aliases |= {n for n in self._pattern_names(first) if n in REQ_DEFAULT_NAMES | {"event"}}
        if params and not self._is_handler(scope) and any(self._locally_typed_param(p_) for p_ in params) and not self._has_local_callers(scope):
            # `function f(request: RetryFilterRequest)` where the type is an interface declared in this file: a plain data shape
            aliases -= {nm for i, nm in ((i, self._locally_typed_param(p_)) for i, p_ in enumerate(params)) if nm
                        and i not in self.alias_seeds.get(scope.id, ()) and not any(k[:2] == (scope.id, i) for k in self.call_seeds)}
        for i in self.alias_seeds.get(scope.id, ()):  # a caller passes the request object itself
            if i < len(params) and params[i].type == "identifier":
                aliases.add(node_text(params[i], self.src))
        self._alias_cache[scope.id] = aliases
        return aliases

    def _has_local_callers(self, fn) -> bool:
        key = (fn.id, "callers")
        if key not in self._summaries:
            nm = self._fn_label(fn)
            self._summaries[key] = bool(nm) and any(
                n.type == "call_expression" and fn in self._local_callees(n) for n in iter_nodes(self.root)
                if n.type == "call_expression" and callee(n, self.src)[1] == nm)
        return self._summaries[key]

    def _locally_typed_param(self, prm) -> str | None:
        """Name of a parameter annotated with an interface / type alias that is declared (as an object shape) in this file."""
        holder = prm.parent
        if holder is None or holder.type not in {"required_parameter", "optional_parameter"} or prm.type != "identifier":
            return None
        ann = holder.child_by_field_name("type")
        if ann is None:
            return None
        tn = re.sub(r"[^\w$]", "", node_text(ann, self.src))
        if not tn:
            return None
        decls = self.__dict__.setdefault("_local_types", None)
        if decls is None:
            decls = self._local_types = set()
            for d in iter_nodes(self.root):
                if d.type not in {"interface_declaration", "type_alias_declaration"} or d.child_by_field_name("name") is None:
                    continue
                if any(c.type == "extends_type_clause" for c in d.children):
                    continue  # extends a library type: may be a request
                shape = d.child_by_field_name("body") if d.type == "interface_declaration" else d.child_by_field_name("value")
                if shape is None or shape.type not in {"object_type", "interface_body"}:
                    continue  # `Request & {...}`, `Request<P, B>`: built from a library type
                members = {node_text(m.child_by_field_name("name"), self.src) for m in shape.children
                           if m.type == "property_signature" and m.child_by_field_name("name") is not None}
                if members & {"body", "query", "params", "headers", "cookies", "payload", "raw", "socket", "session"}:
                    continue  # the shape itself looks like a request
                decls.add(node_text(d.child_by_field_name("name"), self.src))
        return node_text(prm, self.src) if tn in decls else None

    def _params(self, fn) -> list:
        """Parameter name/pattern nodes (identifier, object_pattern, ...) in order."""
        plist = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if plist is None:
            return []
        if plist.type == "identifier":  # x => ...
            return [plist]
        out = []
        for c in plist.children:
            if c.type in {"required_parameter", "optional_parameter"}:
                pat = c.child_by_field_name("pattern")
                out.append(pat if pat is not None else c)
            elif c.type in {"identifier", "object_pattern", "array_pattern", "assignment_pattern", "rest_pattern"}:
                out.append(c)
        return out

    def _registration_call(self, fn):
        """(call or new expression, argument node id) where a same-file function is handed over by name, when that is its only use as an argument."""
        label = self._fn_label(fn)
        if not label or fn.type == "method_definition":
            return None
        key = ("regcalls",)
        table = self._summaries.get(key)
        if table is None:
            table = {}
            for n in iter_nodes(self.root):
                if n.type in {"call_expression", "new_expression"}:
                    for a in call_args(n):
                        if a.type == "identifier":
                            table.setdefault(node_text(a, self.src), []).append((n, a.id))
            self._summaries[key] = table
        hits = table.get(label, [])
        return hits[0] if len(hits) == 1 else None

    def _fn_label(self, fn) -> str | None:
        """Name a function is known by: declaration name, `const x = fn`, `key: fn`, method name."""
        if fn.type in {"function_declaration", "method_definition"}:
            nm = fn.child_by_field_name("name")
            return node_text(nm, self.src) if nm is not None else None
        par = fn.parent
        if par is not None and par.type == "variable_declarator":
            return node_text(par.child_by_field_name("name"), self.src)
        if par is not None and par.type == "pair":
            return node_text(par.child_by_field_name("key"), self.src).strip("'\"")
        return None

    def _route_path_arg(self, call) -> bool:
        args = call_args(call)
        if not args:
            return False
        a0 = unwrap(args[0])
        return a0 is not None and a0.type in {"string", "template_string", "regex"} and \
            bool(re.match(r"^['\"`]?(?:/|\*|:)", node_text(a0, self.src))) or \
            (a0 is not None and a0.type == "array" and bool(a0.named_children) and
             all(c.type == "string" and node_text(c, self.src)[1:2] == "/" for c in a0.named_children))

    def _is_handler(self, fn) -> bool:
        """Route handler: callback of x.get('/path', fn) on any object, a route object's `handler`, a Next.js / Remix /
        SvelteKit export, a Worker's `fetch`, a Lambda `handler`."""
        key = ("handler", fn.id)
        if key in self._types:
            return self._types[key]
        self._types[key] = False
        res = self._is_handler_uncached(fn)
        self._types[key] = res
        return res

    def _is_handler_uncached(self, fn) -> bool:
        arg_list = fn.parent
        if arg_list is not None and arg_list.type == "arguments":
            call = arg_list.parent
            if call is not None and call.type == "call_expression":
                recv, name = callee(call, self.src)
                if name in HTTP_VERBS and (ROUTER_RECEIVER_RE.match(recv.split(".")[-1] or "app") or self._route_path_arg(call)):
                    return True
                if not recv and name in H3_WRAPPERS and call_args(call) and call_args(call)[0].id == fn.id:
                    return True  # h3 / Nitro / Nuxt: defineEventHandler(async (event) => ...)
        plist0 = self._params(fn)
        if plist0 and plist0[0].type == "identifier" and fn.type in FUNCTION_LIKE:
            p0 = node_text(plist0[0], self.src)  # AWS trigger events have a recognisable shape whatever the function is called
            body0 = fn.child_by_field_name("body")
            if body0 is not None and any(m.type == "member_expression" and node_text(m.child_by_field_name("property"), self.src) in LAMBDA_EVENT_PROPS
                                         and node_text(m.child_by_field_name("object"), self.src) == p0 for m in iter_nodes(body0, FUNCTION_LIKE)):
                return True
        if plist0:
            ann = fn.child_by_field_name("parameters")
            first = next((c for c in (ann.children if ann is not None else []) if c.type in {"required_parameter", "optional_parameter"}), None)
            tn = first.child_by_field_name("type") if first is not None else None
            if tn is not None and re.search(r"\b(?:APIGateway\w*Event\w*|ALB\w*Event|LambdaFunctionURLEvent|Lambda\w*Event)\b", node_text(tn, self.src)):
                return True
        label = self._fn_label(fn)
        if label is None:
            return False
        par = fn.parent
        if label in NEXT_HANDLER_NAMES and (fn.type == "function_declaration" or (par is not None and par.type == "variable_declarator")):
            return True
        params = self._params(fn)
        if label in WEAK_HANDLER_NAMES or label == "default":
            if params and params[0].type == "object_pattern" and any(
                    n in HANDLER_PARAM_NAMES for n in self._pattern_names(params[0])):
                return True
        if par is not None and par.type == "pair" and label == "handler":
            obj = par.parent
            keys = {node_text(c.child_by_field_name("key"), self.src).strip("'\"") for c in (obj.children if obj is not None else [])
                    if c.type == "pair" and c.child_by_field_name("key") is not None}
            return bool(keys & {"path", "url", "method", "config", "options"})
        if label == "fetch" and fn.type == "method_definition" and par is not None and par.type == "object":
            return True  # export default { fetch(request, env, ctx) {} }  (Cloudflare Workers / Bun)
        return False

    def source_of(self, expr, aliases: set[str]) -> str | None:
        """Origin if expr *is* request data (req.query.x, request.json(), searchParams.get(...))."""
        txt = node_text(expr, self.src).replace("?.", ".")
        txt = re.sub(r"\s+", "", txt)
        if "#rand" in aliases:
            return f"Math.random() at line {line_of(expr)}" if re.match(r"^Math\.random\(\)", txt) and \
                expr.type == "call_expression" else None
        for a in aliases:
            if re.match(rf"^(?:await)?(?:{'|'.join(H3_READERS)})\({re.escape(a)}[,)]", txt):
                return f"HTTP request data '{short(node_text(expr, self.src), 60)}'"
            if re.match(rf"^(?:await)?{re.escape(a)}\.(?:request\.|req\.)?(?:{'|'.join(self.req_fields)})\b", txt) or \
                    re.match(rf"^(?:await)?{re.escape(a)}\.(?:req\.)?(?:get|header|param|json|formData|text|query|queries|parseBody|"
                             r"arrayBuffer|blob|valid)\(", txt):
                return f"HTTP request data '{short(node_text(expr, self.src), 60)}'"
        if expr.type == "member_expression" and txt.endswith(".searchParams") and "#rand" not in aliases:
            return f"user-controlled URL data '{short(node_text(expr, self.src), 60)}'"  # the whole URLSearchParams handed on
        if SEARCH_PARAMS_RE.search(txt) or CLIENT_SOURCE_RE.match(txt) or ANGULAR_ROUTE_RE.match(txt):
            return f"user-controlled URL data '{short(node_text(expr, self.src), 60)}'"
        if (txt.endswith(".getEntries()") or re.match(r"^(?:await)?\w+\.Open\.(?:buffer|file|url|s3|custom|stream)\(", txt)) and ARCHIVE_LIB_RE.search(self.text):
            return f"archive entries '{short(node_text(expr, self.src), 60)}'"
        if re.fullmatch(r"(?:window\.|document\.|globalThis\.)?location", txt):
            return "DOM text read from the page (location object)"
        if DOM_TEXT_RE.match(txt):
            return f"DOM text read from the page '{short(node_text(expr, self.src), 60)}'"
        if BROWSER_INPUT_RE.match(txt):
            return f"pasted / dropped content '{short(node_text(expr, self.src), 60)}'"
        return None

    # ---------------------------------------------------------------- propagation
    def tainted(self, scope, mode: str = "any") -> dict[str, str]:
        if scope is None:
            return {}
        key = (scope.id, mode)
        self._ensure_seeds(mode)
        if key in self._cache:
            return self._cache[key]
        parent = self.scope_of(scope)
        taint = dict(self.tainted(parent, mode)) if parent is not None else {}
        if scope is not self.root:
            taint.update(self._global_seed(scope, mode))
        taint.update(self._seed(scope, mode))
        taint.update(self._class_seed(scope, mode))
        self._ctor_properties(scope, taint)
        self._cache[key] = taint
        body = scope.child_by_field_name("body") or scope
        self._propagate(body, taint, mode, self.aliases_for(scope, mode))
        self._cache[key] = taint
        return taint

    def _writes_module_state(self, fn) -> bool:
        body = fn.child_by_field_name("body")
        if body is None:
            return False
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n is not body and n.type in FUNCTION_LIKE:
                continue
            if n.type == "call_expression":
                recv, name = callee(n, self.src)
                if name in self.MUTATORS | {"set", "splice"} and recv.split(".")[0] in self.module_names:
                    return True
            elif n.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = n.child_by_field_name("left")
                p = self._path(left) if left is not None else None
                if p and p.split(".")[0] in self.module_names:
                    return True
                ul = unwrap(left) if left is not None else None
                if ul is not None and ul.type == "subscript_expression":  # registry[key] = value
                    base = self._path(ul.child_by_field_name("object"))
                    if base and base.split(".")[0] in self.module_names:
                        return True
        return False

    def _local_names(self, fn) -> set[str]:
        key = (fn.id, "locals")
        if key in self._summaries:
            return self._summaries[key]
        names = set()
        for prm in self._params(fn):
            for n in iter_nodes(prm):
                if n.type in {"identifier", "shorthand_property_identifier_pattern"}:
                    names.add(node_text(n, self.src))
        body = fn.child_by_field_name("body")
        for n in iter_nodes(body, FUNCTION_LIKE) if body is not None else []:
            if n is not body and n.type in FUNCTION_LIKE:
                fnm = n.child_by_field_name("name")
                if n.type in {"function_declaration", "generator_function_declaration"} and fnm is not None:
                    names.add(node_text(fnm, self.src))
            elif n.type == "variable_declarator":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    for i in iter_nodes(nm):
                        if i.type in {"identifier", "shorthand_property_identifier_pattern"}:
                            names.add(node_text(i, self.src))
        self._summaries[key] = names
        return names

    def _global_seed(self, scope, mode: str) -> dict:
        state = self.global_state.get(mode)
        if not state:
            return {}
        out = {}
        for k, v in state.items():
            root = k.split(".")[0]
            sc, shadowed = scope, False
            while sc is not None and sc is not self.root:
                if root in self._local_names(sc):
                    shadowed = True
                    break
                sc = self.scope_of(sc)
            if not shadowed:
                out[k] = v
        return out

    def _class_seed(self, scope, mode: str) -> dict:
        cls = self.method_class.get(scope.id)
        return dict(self.class_state.get((cls.id, mode), {})) if cls is not None else {}

    def _ctor_properties(self, scope, taint: dict):
        """constructor(private readonly cfg: Cfg): the parameter is also the field `this.cfg`."""
        if scope.type != "method_definition" or node_text(scope.child_by_field_name("name"), self.src) != "constructor":
            return
        plist = scope.child_by_field_name("parameters")
        for c in (plist.children if plist is not None else []):
            if c.type in {"required_parameter", "optional_parameter"} and any(
                    d.type == "accessibility_modifier" or d.type == "readonly" for d in c.children):
                pat = c.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier":
                    nm = node_text(pat, self.src)
                    for k, v in list(taint.items()):
                        if k == nm or k.startswith(nm + "."):
                            taint["this." + k] = v

    # ---------------------------------------------------------------- types of receivers (same-file classes only)
    def _type_name(self, t):
        """Class node named by a TS type annotation (`x: Foo`, `x: Foo | null`, `Foo<T>`)."""
        for n in iter_nodes(t) if t is not None else []:
            if n.type == "type_identifier":
                cls = self.classes.get(node_text(n, self.src))
                if cls is not None:
                    return cls
        return None

    def _scope_types(self, scope) -> dict:
        """name -> class node for locals and parameters of `scope` (`const j = new Job()`, `(j: Job)`, `const j = make()`)."""
        key = scope.id
        if key in self._types:
            return self._types[key]
        out: dict = {}
        self._types[key] = out
        for prm in ([] if scope is self.root else
                    (scope.child_by_field_name("parameters").children if scope.child_by_field_name("parameters") is not None else [])):
            if prm.type in {"required_parameter", "optional_parameter"}:
                pat = prm.child_by_field_name("pattern")
                cls = self._type_name(prm.child_by_field_name("type"))
                if pat is not None and pat.type == "identifier" and cls is not None:
                    out[node_text(pat, self.src)] = cls
        body = scope.child_by_field_name("body") or scope
        for d in iter_nodes(body, FUNCTION_LIKE):
            if d.type == "variable_declarator":
                nm = d.child_by_field_name("name")
                if nm is None or nm.type != "identifier":
                    continue
                cls = self._type_name(d.child_by_field_name("type"))
                if cls is None and d.child_by_field_name("value") is not None:
                    cls = self._class_of(d.child_by_field_name("value"), scope)
                if cls is not None:
                    out.setdefault(node_text(nm, self.src), cls)
        return out

    def _class_fields(self, cls) -> dict:
        """`this.f` -> class node: typed fields, `this.f = new C()`, constructor parameter properties."""
        if cls.id in self._field_types:
            return self._field_types[cls.id]
        out: dict = {}
        self._field_types[cls.id] = out
        body = cls.child_by_field_name("body")
        for m in (body.children if body is not None else []):
            if m.type in {"public_field_definition", "field_definition"}:
                nm = m.child_by_field_name("name") or m.child_by_field_name("property")
                c = self._type_name(m.child_by_field_name("type"))
                if c is None and m.child_by_field_name("value") is not None:
                    c = self._class_of(m.child_by_field_name("value"), None)
                if nm is not None and c is not None:
                    out[node_text(nm, self.src)] = c
            elif m.type == "method_definition":
                if node_text(m.child_by_field_name("name"), self.src) == "constructor":
                    plist = m.child_by_field_name("parameters")
                    for prm in (plist.children if plist is not None else []):
                        if prm.type in {"required_parameter", "optional_parameter"} and any(
                                d.type in {"accessibility_modifier", "readonly"} for d in prm.children):
                            pat = prm.child_by_field_name("pattern")
                            c = self._type_name(prm.child_by_field_name("type"))
                            if pat is not None and pat.type == "identifier" and c is not None:
                                out[node_text(pat, self.src)] = c
                for a in iter_nodes(m, FUNCTION_LIKE):
                    if a.type == "assignment_expression":
                        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
                        lp = self._path(left) if left is not None else None
                        if lp and lp.startswith("this.") and lp.count(".") == 1 and right is not None:
                            c = self._class_of(right, m)
                            if c is not None:
                                out.setdefault(lp[5:], c)
        return out

    def _returns_this(self, m) -> bool:
        body = m.child_by_field_name("body")
        if body is None:
            return False
        for r in iter_nodes(body, FUNCTION_LIKE):
            if r.type == "return_statement":
                v = next((c for c in r.children if c.is_named), None)
                v = unwrap(v)
                if v is not None and v.type == "this":
                    return True
        return False

    def _class_of(self, expr, scope=None, depth: int = 0):
        """Class node of the object `expr` evaluates to, when the file says so: `new C()`, `this`, a local /
        parameter typed or initialised with one, `this.f` with a known field type, a method that returns `this`."""
        e = unwrap(expr)
        if e is None or depth > 4:
            return None
        t = e.type
        if t == "new_expression":
            c = e.child_by_field_name("constructor")
            return self.classes.get(node_text(c, self.src)) if c is not None and c.type == "identifier" else None
        if t == "this":
            return enclosing(e, {"class_declaration", "class"})
        if t == "identifier":
            nm = node_text(e, self.src)
            sc = scope if scope is not None else self.scope_of(e)
            while sc is not None:
                cls = self._scope_types(sc).get(nm)
                if cls is not None:
                    return cls
                sc = self.scope_of(sc) if sc is not self.root else None
            return None
        if t == "member_expression":
            obj = unwrap(e.child_by_field_name("object"))
            prop = e.child_by_field_name("property")
            if obj is not None and prop is not None:
                oc = self._class_of(obj, scope, depth + 1)
                if oc is not None:
                    return self._class_fields(oc).get(node_text(prop, self.src))
            return None
        if t == "call_expression":
            fn = e.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression":
                fobj = unwrap(fn.child_by_field_name("object"))
                if fobj is not None and fobj.type == "identifier" and node_text(fobj, self.src) in self.classes:
                    sc = self.classes[node_text(fobj, self.src)]  # Settings.get(): a static factory / singleton accessor
                    sname = node_text(fn.child_by_field_name("property"), self.src)
                    sms = self.class_methods.get(sc.id, {}).get(sname, [])
                    if sms and all(self._returns_instance(m, sc) for m in sms):
                        return sc
                oc = self._class_of(fn.child_by_field_name("object"), scope, depth + 1)
                name = node_text(fn.child_by_field_name("property"), self.src)
                if oc is not None:
                    ms = self.class_methods.get(oc.id, {}).get(name, [])
                    if ms and all(self._returns_this(m) for m in ms):
                        return oc
            return None
        return None

    SCHEDULERS = {"setTimeout", "setImmediate", "setInterval", "nextTick", "queueMicrotask"}

    def _indirect_calls(self) -> list:
        """(call, function, argument nodes, scope) for calls that reach a same-file function without naming it as the callee:
        `f.call(thisArg, ...)`, `f.apply(thisArg, [...])`, `setTimeout(f, ms, ...)` / `process.nextTick(f, ...)`, and a callback passed by name
        to a same-file function that invokes that parameter (`withCmd(x, done)` where `done(c)` is called inside)."""
        out = []
        for call in iter_nodes(self.root):
            if call.type != "call_expression":
                continue
            recv, name = callee(call, self.src)
            args = call_args(call)
            scope = self.scope_of(call)
            if scope is None:
                continue
            if name in {"call", "apply"} and recv in self.functions and args:
                rest = args[1:]
                if name == "apply" and rest and unwrap(rest[0]) is not None and unwrap(rest[0]).type == "array":
                    rest = list(unwrap(rest[0]).named_children)
                for m in self.functions[recv]:
                    out.append((call, m, rest, scope))
            elif name in self.SCHEDULERS and args and unwrap(args[0]) is not None and unwrap(args[0]).type == "identifier"                     and node_text(unwrap(args[0]), self.src) in self.functions:
                rest = args[2:] if name in {"setTimeout", "setInterval"} else args[1:]
                for m in self.functions[node_text(unwrap(args[0]), self.src)]:
                    out.append((call, m, rest, scope))
            for j, a in enumerate(args):
                ua = unwrap(a)
                if ua is None or ua.type != "identifier" or node_text(ua, self.src) not in self.functions:
                    continue
                for callee_fn in self._local_callees(call):
                    prm = self._params(callee_fn)
                    if j >= len(prm) or prm[j].type != "identifier":
                        continue
                    pname = node_text(prm[j], self.src)
                    cbody = callee_fn.child_by_field_name("body")
                    for inner in (iter_nodes(cbody, FUNCTION_LIKE) if cbody is not None else []):
                        if inner.type == "call_expression" and callee(inner, self.src) == ("", pname):
                            for target in self.functions[node_text(ua, self.src)]:
                                out.append((inner, target, call_args(inner), callee_fn))
        return out

    def _returns_instance(self, m, cls) -> bool:
        """Every `return` of `m` is `new C()`, `this`, or `cache || (cache = new C())` for class `cls`."""
        body = m.child_by_field_name("body")
        rets = [r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement" and r.named_children] if body is not None else []

        def inst(e, depth=0) -> bool:
            e = unwrap(e)
            if e is None or depth > 4:
                return False
            if e.type == "new_expression":
                c = e.child_by_field_name("constructor")
                return c is not None and node_text(c, self.src) == node_text(cls.child_by_field_name("name"), self.src)
            if e.type == "this":
                return True
            if e.type == "assignment_expression":
                return inst(e.child_by_field_name("right"), depth + 1)
            if e.type == "binary_expression" and node_text(e.child_by_field_name("operator"), self.src) in {"||", "??"}:
                return inst(e.child_by_field_name("right"), depth + 1)
            return False
        return bool(rets) and all(inst(r.named_children[0]) for r in rets)

    def _local_callees(self, call) -> list:
        """Same-file functions a call may reach: `f(x)`, `this.m(x)`, `obj.m(x)` / `C.m(x)` when the receiver's class
        is known, `new C(x)` (its constructor). Arity-compatible only."""
        argc = len(call_args(call))
        if call.type == "new_expression":
            c = call.child_by_field_name("constructor")
            cls = self.classes.get(node_text(c, self.src)) if c is not None and c.type == "identifier" else None
            return [m for m in self.class_methods.get(cls.id, {}).get("constructor", [])
                    if len(self._params(m)) >= argc] if cls is not None else []
        if call.type != "call_expression":
            return []
        recv, name = callee(call, self.src)
        fn = call.child_by_field_name("function")
        if not recv:  # a bare call reaches a function, never a method (`fetch(x)` inside `{ fetch() {} }` is the global)
            return [m for m in self.functions.get(name, []) if len(self._params(m)) >= argc
                    and m.type != "method_definition" and m.id not in self.method_class]
        if fn is None or fn.type != "member_expression":
            return []
        if recv == "this":
            cls = enclosing(call, {"class_declaration", "class"})
            if cls is not None:
                ms = self.class_methods.get(cls.id, {}).get(name)
                if ms is not None:
                    return [m for m in ms if len(self._params(m)) >= argc]
            return [m for m in self.functions.get(name, []) if len(self._params(m)) >= argc]
        obj = unwrap(fn.child_by_field_name("object"))
        cls = self.classes.get(recv) if obj is not None and obj.type == "identifier" and recv in self.classes and \
            self._class_of(obj) is None else self._class_of(obj)
        if cls is None:
            return []
        return [m for m in self.class_methods.get(cls.id, {}).get(name, []) if len(self._params(m)) >= argc]

    def _ensure_seeds(self, mode: str = "any"):
        group = (mode,) if mode in {"const", "err", "rand", "leading"} else ("any",)
        if mode == "leading":
            self._ensure_seeds("any")  # the request-object aliases come from the "any" pass
        if group in self._seeded:
            return
        self._seeded.add(group)  # first: tainted() below re-enters _seed()
        if self.functions or self.classes or self.ext_seeds:
            self._run_seeds(group)

    def _run_seeds(self, modes: tuple):
        lists = self._summaries.get("seedlists")
        if lists is None:  # the shape of the file does not change between modes or passes: one walk
            allnodes = list(iter_nodes(self.root))
            calls = [n for n in allnodes if n.type in {"call_expression", "new_expression"} and self._local_callees(n)]
            indirect = self._indirect_calls()
            cbcalls = [n for n in allnodes if n.type == "call_expression" and n.child_by_field_name("function") is not None
                       and n.child_by_field_name("function").type == "member_expression"
                       and callee(n, self.src)[1] in CALLBACK_METHODS and call_args(n) and unwrap(call_args(n)[0]) is not None
                       and unwrap(call_args(n)[0]).type == "identifier"]
            scopes = [n for n in allnodes if n.type in FUNCTION_LIKE] + [self.root]
            emit_calls = [n for n in allnodes if n.type == "call_expression" and callee(n, self.src)[1] in {"emit", "dispatchEvent", "$emit"}]
            on_calls = [n for n in allnodes if n.type == "call_expression" and callee(n, self.src)[1] in {"on", "once", "addListener", "prependListener"}
                        and len(call_args(n)) >= 2 and call_args(n)[0].type == "string"] if emit_calls else []
            classes = [n for n in allnodes if n.type in {"class_declaration", "class"}]
            lists = self._summaries["seedlists"] = (calls, indirect, cbcalls, scopes, emit_calls, on_calls, classes)
        calls, indirect, cbcalls, scopes, emit_calls, on_calls, classes = lists
        prev = None
        for _ in range(4):  # small fixed point: helper -> helper chains, object state across methods
            self._cache.clear()
            self._alias_cache.clear()
            self._call_cache.clear()
            seeds: dict[tuple, tuple] = {}
            alias_seeds: dict[int, set] = {}
            for call in calls:
                scope = self.scope_of(call)
                if scope is None:
                    continue
                name = callee(call, self.src)[1] or "constructor"
                args = call_args(call)
                for mode in modes:
                    taint, aliases = self.tainted(scope, mode), self.aliases_for(scope, mode)
                    for m in self._local_callees(call):
                        for i, a in enumerate(args):
                            if a.type == "spread_element":
                                continue
                            ua = unwrap(a)
                            if mode == "any" and ua is not None and ua.type == "identifier" and \
                                    node_text(ua, self.src) in aliases:
                                alias_seeds.setdefault(m.id, set()).add(i)
                            if (m.id, i, mode) in seeds:
                                continue
                            w, f = self._value(a, taint, aliases, mode)
                            if mode != "const" and ua is not None and ua.type == "identifier" and node_text(ua, self.src) in aliases:
                                f = {**{fld: f"HTTP request data '{node_text(ua, self.src)}.{fld}'" for fld in REQ_FIELDS}, **f}
                            if w or any(f.values()):
                                suffix = "" if mode == "const" else f" -> passed to {name}() at line {line_of(call)}"
                                seeds[(m.id, i, mode)] = (w + suffix if w else None,
                                                          {k: (v + suffix if v else v) for k, v in f.items()})
            for call, m, iargs, scope in indirect:  # f.call(this, x) / f.apply(null, [x]) / setTimeout(f, 0, x) / withCb(x, f) where withCb calls its param
                for mode in modes:
                    taint, aliases = self.tainted(scope, mode), self.aliases_for(scope, mode)
                    for i, a in enumerate(iargs):
                        if a is None or a.type == "spread_element" or (m.id, i, mode) in seeds:
                            continue
                        w, f = self._value(a, taint, aliases, mode)
                        if w or any(f.values()):
                            suffix = "" if mode == "const" else f" -> passed to {m.child_by_field_name('name') and node_text(m.child_by_field_name('name'), self.src) or 'callback'}() at line {line_of(call)}"
                            seeds[(m.id, i, mode)] = (w + suffix if w else None, {k: (v + suffix if v else v) for k, v in f.items()})
            for call in cbcalls:  # items.forEach(handler) / p.then(handler) / xs.reduce(fold, 0): `handler` is a local function
                scope = self.scope_of(call)
                fnname = node_text(unwrap(call_args(call)[0]), self.src)
                cname = callee(call, self.src)[1]
                recv_node = call.child_by_field_name("function").child_by_field_name("object")
                for mode in modes:
                    taint, aliases = self.tainted(scope, mode), self.aliases_for(scope, mode)
                    w, f = self._value(recv_node, taint, aliases, mode)
                    if not w:
                        continue
                    for m in self.functions.get(fnname, []):
                        key = (m.id, CALLBACK_ELEMENT_PARAM.get(cname, 0), mode)
                        if key not in seeds:
                            seeds[key] = (w if mode == "const" else w + f" -> passed to {fnname}() at line {line_of(call)}", {})
            emits: dict[str, list] = {}
            for e in emit_calls:
                ea = call_args(e)
                if ea and ea[0].type == "string":
                    emits.setdefault((callee(e, self.src)[0], node_text(ea[0], self.src).strip("'\"`")), []).append(e)
            for oc in on_calls:  # `.on('evt', handler)` receives the arguments of every `.emit('evt', ...)` in this file
                oa = call_args(oc)
                evt = node_text(oa[0], self.src).strip("'\"`")
                hfn = unwrap(oa[1])
                targets = [hfn] if hfn is not None and hfn.type in FUNCTION_LIKE else                     (self.functions.get(node_text(hfn, self.src), []) if hfn is not None and hfn.type == "identifier" else [])
                for m in targets:
                    for e in emits.get((callee(oc, self.src)[0], evt), []):  # same emitter object only
                        escope = self.scope_of(e)
                        for mode in modes:
                            et, ea2 = self.tainted(escope, mode), self.aliases_for(escope, mode)
                            for i, a in enumerate(call_args(e)[1:]):
                                w, f = self._value(a, et, ea2, mode)
                                key = (m.id, i, mode)
                                if (w or any(f.values())) and key not in seeds:
                                    seeds[key] = (w if mode == "const" or not w else w + f" -> emitted as '{evt}' at line {line_of(e)}", f)
            for k, v in self.ext_seeds.items():  # seeds from outside (cross-file summaries): a caller in this file wins
                if k[2] in modes:
                    seeds.setdefault(k, v)
            frozen = {k: frozenset(v) for k, v in alias_seeds.items()}
            state: dict[tuple, dict] = {}
            self.call_seeds = {**{k: v for k, v in self.call_seeds.items() if k[2] not in modes}, **seeds}
            if "any" in modes:
                self.alias_seeds = frozen
            self._cache.clear()
            self._alias_cache.clear()
            outside: dict[tuple, dict] = {}
            for sc in scopes:  # `Settings.get().cmd = req.body.c`: write through an accessor that returns an instance
                accs = self._summaries.get((sc.id, "accwrites"))
                if accs is None:
                    body = sc.child_by_field_name("body") if sc is not self.root else sc
                    accs = []
                    for a in (iter_nodes(body, FUNCTION_LIKE) if body is not None and self.classes else []):
                        if a.type != "assignment_expression":
                            continue
                        lf = unwrap(a.child_by_field_name("left"))
                        lo = unwrap(lf.child_by_field_name("object")) if lf is not None and lf.type == "member_expression" else None
                        if lo is not None and lo.type == "call_expression":
                            accs.append((a, lf, lo))
                    self._summaries[(sc.id, "accwrites")] = accs
                for a, lf, lo in accs:
                    ocls = self._class_of(lo, sc)
                    if ocls is None:
                        continue
                    for mode in modes:
                        w, f = self._value(a.child_by_field_name("right"), self.tainted(sc, mode), self.aliases_for(sc, mode), mode)
                        if w:
                            outside.setdefault((ocls.id, mode), {}).setdefault("this." + node_text(lf.child_by_field_name("property"), self.src), w)
            for sc in scopes:  # `const j = new Job(); j.name = req.query.n;` outside the class sets the state of every Job
                types = self._scope_types(sc)
                if not types:
                    continue
                for mode in modes:
                    for k, v in self.tainted(sc, mode).items():
                        root, _, rest = k.partition(".")
                        if rest and v and root in types:
                            outside.setdefault((types[root].id, mode), {}).setdefault("this." + rest, v)
            for cls in classes:
                for mode in modes:
                    cur: dict[str, str] = dict(outside.get((cls.id, mode), {}))
                    for ms in self.class_methods.get(cls.id, {}).values():
                        for m in ms:
                            for k, v in self.tainted(m, mode).items():
                                if k.startswith("this.") and v:
                                    cur.setdefault(k, v)
                    if cur:
                        state[(cls.id, mode)] = cur
            gstate: dict[str, dict] = {}
            for mode in modes:
                cur = {}
                for w in self.global_writers:
                    for k, v in self.tainted(w, mode).items():
                        root = k.split(".")[0]
                        if root in self.module_names and v:
                            sc = w
                            while sc is not None and sc is not self.root:
                                if root in self._local_names(sc):
                                    break
                                sc = self.scope_of(sc)
                            else:
                                cur.setdefault(k, v)
                if cur:
                    gstate[mode] = cur
            now = (state, gstate, seeds, frozen)
            self.class_state = {**{k: v for k, v in self.class_state.items() if k[1] not in modes}, **state}
            self.global_state = {**{k: v for k, v in self.global_state.items() if k not in modes}, **gstate}
            if now == prev:
                break
            if prev is None and not seeds and not alias_seeds and not state and not gstate:
                break  # the first pass found nothing to carry between functions: a second pass would be identical
            prev = now
        self._cache.clear()
        self._alias_cache.clear()
        self._call_cache.clear()

    def _seed(self, scope, mode: str = "any") -> dict[str, str]:
        out = {}
        for i, prm in enumerate(self._params(scope)):
            hit = self.call_seeds.get((scope.id, i, mode))
            if hit:
                self._bind_pattern(prm, hit[0], hit[1], out)
        if mode in {"const", "rand"}:
            return out
        if mode == "err":
            self._err_seed(scope, out)
            return out
        if self.ext_scope_taint:
            out.update(self.ext_scope_taint.get(scope.id, {}))
        self._framework_seed(scope, out)
        # NestJS: @Body() dto, @Query('q') q, @Param('id') id
        if scope.type == "method_definition":
            plist = scope.child_by_field_name("parameters")
            for c in (plist.children if plist is not None else []):
                if c.type not in {"required_parameter", "optional_parameter"}:
                    continue
                decos = [node_text(d, self.src) for d in c.children if d.type == "decorator"]
                pat = c.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier" and any(
                        re.match(rf"@(?:{'|'.join(NEST_PARAM_DECORATORS)})\(", d) for d in decos):
                    out[node_text(pat, self.src)] = f"request parameter '{node_text(pat, self.src)}' ({decos[0][:30]})"
                    tn = c.child_by_field_name("type")
                    if tn is not None:
                        for fld in self._dto_clean_fields(re.sub(r"[^\w$]", "", node_text(tn, self.src))):
                            out[f"{node_text(pat, self.src)}.{fld}"] = ""  # class-validator decorators bound this field to a safe alphabet
        # Angular: route.queryParams.subscribe(p => ...), route.params.pipe(map(p => ...))
        if scope.type in {"arrow_function", "function_expression"} and self._is_route_callback(scope):
            params = self._params(scope)
            if params:
                label = "route data (Angular ActivatedRoute)"
                if params[0].type == "identifier":
                    out[node_text(params[0], self.src)] = label
                elif params[0].type == "object_pattern":
                    for name in self._pattern_names(params[0]):
                        out[name] = label
        # Callbacks of tainted values: tainted.forEach(x => ...), load(req.query.p).then(v => ...)
        if scope.type in {"arrow_function", "function_expression", "function"}:
            recv_node = self._callback_receiver(scope)
            params = self._params(scope)
            if recv_node is not None and params:
                parent = self.scope_of(scope)
                ptaint = self.tainted(parent, mode) if parent is not None else {}
                paliases = self.aliases_for(parent, mode)
                held, held_path = self.allowlist_guard_paths(parent, recv_node, True) if parent is not None and mode in {"any", "leading"} else (set(), set())
                saved_bp = self._blocked_paths
                self._blocked_paths = set(saved_bp) | held  # elements validated before the callback is created are clean in it
                if held_path:
                    ptaint = dict(ptaint)
                    for hp in held_path:
                        if ptaint.get(hp):
                            ptaint[hp] = add_safe_kinds(ptaint[hp], {"path"})
                try:
                    origin = (self.leading_taint(recv_node, ptaint, paliases) if mode == "leading"
                              else self.expr_taint(recv_node, ptaint, paliases))
                finally:
                    self._blocked_paths = saved_bp
                if origin:
                    cb = callee(scope.parent.parent, self.src)[1]
                    pi = CALLBACK_ELEMENT_PARAM.get(cb, 0)
                    if pi < len(params):
                        self._bind_pattern(params[pi], origin, {}, out)
        # Archive extraction: .on('entry', entry => ...) of unzip / unzipper / tar-stream / yauzl: the entry name is attacker data
        if scope.type in {"arrow_function", "function_expression", "function"} and ARCHIVE_LIB_RE.search(self.text):
            call = scope.parent.parent if scope.parent is not None and scope.parent.type == "arguments" else None
            if call is not None and call.type == "call_expression":
                crecv, cname = callee(call, self.src)
                cargs = call_args(call)
                if cname == "on" and len(cargs) >= 2 and node_text(cargs[0], self.src).strip("'\"`") == "entry" and                         cargs[1].id == scope.id and self._params(scope) and self._params(scope)[0].type == "identifier":
                    out[node_text(self._params(scope)[0], self.src)] = "archive entry (name chosen by whoever built the archive)"
        # Handler destructuring the request: ({ query, body }) => ...
        if self._is_handler(scope):
            params = self._params(scope)
            if params and params[0].type == "object_pattern":
                self._bind_pattern(params[0], None, {f: f"HTTP request data '{f}'" for f in REQ_FIELDS}, out)
        return out

    def _is_ipc_listener(self, fn) -> bool:
        """`fn` is registered with ipcMain.on / handle / once / handleOnce, inline or by name."""
        if self._ipc_fns is None:
            ids = set()
            for n in iter_nodes(self.root):
                if n.type != "call_expression":
                    continue
                recv, name = callee(n, self.src)
                if recv.split(".")[-1] != "ipcMain" or name not in {"on", "handle", "once", "handleOnce", "addListener"}:
                    continue
                args = call_args(n)
                if len(args) < 2:
                    continue
                last = unwrap(args[-1])
                if last is None:
                    continue
                if last.type == "identifier":
                    ids |= {m.id for m in self.functions.get(node_text(last, self.src), [])}
                else:
                    ids.add(last.id)
            self._ipc_fns = ids
        return fn.id in self._ipc_fns

    def _call_chain_text(self, call) -> str:
        return re.sub(r"\s+", "", node_text(call.child_by_field_name("function"), self.src)) if call is not None else ""

    def _is_socket_var(self, name: str, scope) -> bool:
        """`socket` is the parameter of an `.on('connection' | 'connect', socket => ...)` callback, or a `new WebSocket(...)`."""
        sc = scope
        while sc is not None and sc is not self.root:
            for prm in self._params(sc):
                if prm.type == "identifier" and node_text(prm, self.src) == name and sc.parent is not None and sc.parent.type == "arguments":
                    call = sc.parent.parent
                    cargs = call_args(call) if call is not None else []
                    if call is not None and call.type == "call_expression" and callee(call, self.src)[1] in {"on", "once", "addListener", "connection"} and \
                            cargs and node_text(cargs[0], self.src).strip("'\"`") in {"connection", "connect", "upgrade", "client"}:
                        return True
            sc = self.scope_of(sc)
        for d in iter_nodes(self.root):
            if d.type == "variable_declarator" and node_text(d.child_by_field_name("name"), self.src) == name:
                v = unwrap(d.child_by_field_name("value"))
                if v is not None and v.type == "new_expression" and re.search(r"(?i)websocket|socket", callee(v, self.src)[1] or ""):
                    a0 = unwrap(call_args(v)[0]) if call_args(v) else None
                    if a0 is not None and a0.type == "object" and re.search(r"\bfd\s*[:,}]", node_text(a0, self.src)):
                        continue  # new Socket({ fd }): an inherited descriptor (the parent process's control channel), not a network peer
                    return True
        return False

    def _framework_seed(self, scope, out: dict):
        """Entry points that are not `app.get(path, fn)`: Server Actions, tRPC procedures, GraphQL resolvers, socket
        messages, queue / stream consumers. Their data parameters carry attacker-controlled values."""
        if scope.type not in {"arrow_function", "function_expression", "function", "function_declaration", "method_definition", "generator_function"}:
            return
        params = self._params(scope)
        if not params:
            return
        body = scope.child_by_field_name("body")
        label = f"{self._fn_label(scope) or 'callback'}"
        # React Server Action: 'use server' as the first statement of the function (or of the file for exported functions)
        first_stmt = body.named_children[0] if body is not None and body.type == "statement_block" and body.named_children else None
        directive = first_stmt is not None and first_stmt.type == "expression_statement" and \
            node_text(first_stmt, self.src).strip().strip(";").strip("'\"") == "use server"
        if not directive and re.match(r"""\s*(?:['"]use server['"])""", self.text) and scope.parent is not None and \
                (scope.parent.type == "export_statement" or (scope.parent.parent is not None and scope.parent.parent.type in {"lexical_declaration"} and
                                                             scope.parent.parent.parent is not None and scope.parent.parent.parent.type == "export_statement")):
            directive = True
        if directive:
            for prm in params:
                self._bind_pattern(prm, f"Server Action argument ('use server' function {label})", {}, out)
            return
        if self._is_ipc_listener(scope):  # Electron: ipcMain.handle('ch', (event, payload) => ...): the renderer chooses payload
            for prm in params[1:]:
                self._bind_pattern(prm, f"IPC message from the renderer ({label})", {}, out)
            return
        call = scope.parent.parent if scope.parent is not None and scope.parent.type == "arguments" else None
        me = scope.id  # id of the argument node that stands for this function at the registration call
        if call is None:  # registered by name: new Worker('q', runJob) / emitter.on('x', handler) / queue.process(handler)
            reg = self._registration_call(scope)
            if reg is not None:
                call, me = reg
        if call is not None and call.type == "call_expression":
            recv, cname = callee(call, self.src)
            chain = self._call_chain_text(call)
            cargs = call_args(call)
            # tRPC: t.procedure.input(schema).query(({ input, ctx }) => ...)
            if cname in {"query", "mutation", "subscription"} and ".input(" in node_text(call.child_by_field_name("function"), self.src):
                label = "tRPC procedure input"
                inp = next((c for c in iter_nodes(call.child_by_field_name("function")) if c.type == "call_expression" and callee(c, self.src)[1] == "input"), None)
                if inp is not None and call_args(inp):
                    decl = self._schema_decl(call_args(inp)[0])
                    if decl is not None and self._closed_object_schema(decl):
                        label += " (allow-listed keys)"  # a closed schema drops every key it does not declare
                if params[0].type == "object_pattern":
                    for n in self._pattern_names(params[0]):
                        if n == "input":
                            out[n] = label
                elif params[0].type == "identifier":
                    out[node_text(params[0], self.src) + ".input"] = label
                return
            # socket messages: socket.on('event', (data, ack) => ...)
            if cname in {"on", "once", "addEventListener", "addListener", "onmessage"} and len(cargs) >= 2 and cargs[1].id == me:
                ev = node_text(cargs[0], self.src).strip("'\"`")
                root = recv.split(".")[0].split("(")[0]
                if ev not in SOCKET_SKIP_EVENTS and ev not in {"connection", "connect", "listening", "request", "upgrade"} and \
                        root and self._is_socket_var(root, self.scope_of(call)):
                    for prm in params[: 1 if ev in {"message", "data"} else len(params)]:
                        self._bind_pattern(prm, f"socket message ('{ev}' event)", {}, out)
                    return
                if ev == "connection" and params and params[0].type == "identifier" and SOCKETIO_RE.search(self.text):
                    sk = node_text(params[0], self.src)  # socket.io: the handshake (auth payload, query, headers) is sent by the client
                    out[sk + ".handshake"] = "HTTP request data 'socket.handshake'"
                if ev == "connection" and len(params) >= 2 and params[1].type == "identifier" and recv.split(".")[-1] != "":
                    out_names = node_text(params[1], self.src)  # wss.on('connection', (ws, req)): req is the upgrade request
                    out[out_names + ".url"] = "HTTP request data 'req.url'"
                    out[out_names + ".headers"] = "HTTP request data 'req.headers'"
                return
            if cname == "use" and cargs and any(a.id == me for a in cargs) and len(params) >= 2 and params[0].type == "identifier" and                     SOCKETIO_RE.search(self.text) and re.match(r"^(?:\w*io\w*|\w*socket\w*|\w*namespace\w*|\w*nsp\w*)(?:\.of\(.*\))?$", recv or "", re.I):
                sk = node_text(params[0], self.src)  # io.use((socket, next) => ...): runs for every incoming connection
                out[sk + ".handshake"] = "HTTP request data 'socket.handshake'"
                return
            # queue consumers: new Worker('q', async job => job.data) / queue.process(job => ...) / channel.consume(q, msg => ...)
            if (call.type == "call_expression" and cname in {"process", "consume", "subscribe", "handle", "listen"} and cargs and
                    any(a.id == me for a in cargs[-2:]) and re.search(r"(?i)queue|bull|worker|consumer|channel|amqp|rabbit|sqs|kafka|pubsub|nats|redis|bee", recv + self.text)):
                self._bind_pattern(params[0], f"queue message ({cname}())", {}, out)
                return
        if call is not None and call.type == "new_expression":
            cargs = call_args(call)
            if callee(call, self.src)[1] in {"Worker", "QueueScheduler", "Consumer", "Subscriber"} and cargs and any(a.id == me for a in cargs[1:]) and \
                    (cargs[0].type in {"string", "template_string", "identifier", "member_expression"}):
                self._bind_pattern(params[0], "queue message (job)", {}, out)
                return
        par = scope.parent
        if par is not None and par.type == "pair":
            key = node_text(par.child_by_field_name("key"), self.src).strip("'\"")
            if key in QUEUE_CALLBACK_KEYS and par.parent is not None:
                self._bind_pattern(params[0], f"message consumed from a queue / stream ({key})", {}, out)
                return
            # GraphQL: Query: { name: (parent, args, ctx) => ... }
            anc = par.parent.parent if par.parent is not None else None
            if anc is not None and anc.type == "pair" and node_text(anc.child_by_field_name("key"), self.src).strip("'\"") in {
                    "Query", "Mutation", "Subscription"} and len(params) >= 2:
                self._bind_pattern(params[1], f"GraphQL resolver argument ({key})", {}, out)
                return
        if scope.type == "method_definition" and par is not None and par.type == "class_body":
            return  # NestJS decorators are handled below

    ERR_PLAIN = ("status", "statusCode", "code", "name", "type", "expose", "headers")

    def _err_bind(self, taint: dict, name: str):
        """`err` caught / handed to an error handler: its text fields are what must not reach a response."""
        taint[name] = f"error object '{name}'"
        for f in self.ERR_PLAIN:
            taint[f"{name}.{f}"] = ""
        taint[f"{name}.stack"] = f"error stack '{name}.stack'"
        taint[f"{name}.message"] = f"error message '{name}.message'"

    def _err_seed(self, scope, out: dict):
        """Error parameters: Express error middleware (err, req, res, next), a Nest exception filter's catch(),
        `.catch(err => ...)`, `.then(ok, err => ...)`, `.on('error', err => ...)`."""
        params = self._params(scope)
        if not params or params[0].type != "identifier":
            return
        name = node_text(params[0], self.src)
        if scope.type == "method_definition":
            nm = scope.child_by_field_name("name")
            cls = enclosing(scope, {"class_declaration", "class"})
            if len(params) == 2 and nm is not None and node_text(nm, self.src) == "catch" and cls is not None and \
                    re.search(r"@Catch\b|ExceptionFilter", node_text(cls, self.src)[:400]):
                self._err_bind(out, name)
            return
        if len(params) == 4 and scope.type in {"arrow_function", "function_expression", "function", "function_declaration"}:
            self._err_bind(out, name)
            return
        arg_list = scope.parent
        if scope.type in {"arrow_function", "function_expression", "function"} and arg_list is not None and \
                arg_list.type == "arguments" and arg_list.parent is not None and arg_list.parent.type == "call_expression":
            recv, cname = callee(arg_list.parent, self.src)
            cargs = call_args(arg_list.parent)
            idx = next((i for i, a in enumerate(cargs) if a.id == scope.id), -1)
            if (cname == "catch" and idx == 0) or (cname == "then" and idx == 1) or \
                    (cname == "on" and idx == 1 and cargs and node_text(cargs[0], self.src).strip("'\"`") == "error"):
                self._err_bind(out, name)

    def _callback_receiver(self, fn):
        """Receiver expression `r` when `fn` is the callback in `r.then(fn)` / `r.forEach(fn)` / `r.map(fn)` ..."""
        arg_list = fn.parent
        if arg_list is None or arg_list.type != "arguments" or arg_list.parent is None or \
                arg_list.parent.type != "call_expression":
            return None
        call = arg_list.parent
        f = call.child_by_field_name("function")
        if f is None or f.type != "member_expression":
            return None
        if node_text(f.child_by_field_name("property"), self.src) not in CALLBACK_METHODS:
            return None
        if call_args(call) and call_args(call)[0].id != fn.id:
            return None  # only the first argument is the value callback
        return f.child_by_field_name("object")

    def _is_route_callback(self, fn) -> bool:
        """Callback of subscribe / map / switchMap / tap on an ActivatedRoute observable."""
        arg_list = fn.parent
        for _ in range(2):  # callback -> map(...) -> pipe(...)
            if arg_list is None or arg_list.type != "arguments" or arg_list.parent is None                     or arg_list.parent.type != "call_expression":
                return False
            call = arg_list.parent
            recv, name = callee(call, self.src)
            if recv:
                if name not in {"subscribe", "pipe"}:
                    return False
                return bool(ANGULAR_ROUTE_RE.match(re.sub(r"\s+", "", recv.replace("?.", "."))))
            if name not in {"map", "switchMap", "mergeMap", "tap", "filter"}:
                return False
            arg_list = call.parent
        return False

    def _pattern_names(self, pat) -> list[str]:
        names = []
        for n in iter_nodes(pat):
            if n.type in {"shorthand_property_identifier_pattern", "identifier"} and \
                    (n.parent is None or n.parent.type != "pair_pattern" or n.parent.child_by_field_name("value") is not None):
                if n.parent is not None and n.parent.type == "pair_pattern" and n.parent.child_by_field_name("key") is not None \
                        and n.parent.child_by_field_name("key").id == n.id:
                    continue
                names.append(node_text(n, self.src))
        return names

    PROPAGATE_TYPES = {"variable_declarator", "assignment_expression", "augmented_assignment_expression", "call_expression",
                       "catch_clause", "for_in_statement"}

    def _propagate(self, body, taint: dict, mode: str, aliases: set[str]):
        key = (body.id, "prop")
        nodes = self._summaries.get(key)
        if nodes is None:  # the statements that can change a variable's state, in source order (the walk is the same every pass)
            nodes = [n for n in iter_nodes(body, FUNCTION_LIKE)
                     if n.type in self.PROPAGATE_TYPES and not (n is not body and n.type in FUNCTION_LIKE)]
            self._summaries[key] = nodes
        scope = self.scope_of(body) if body.type not in FUNCTION_LIKE else body
        checks = scope is not None and mode not in {"const", "rand", "err"} and bool(self._allow_checks(scope))
        for n in nodes:
            if checks and n.type in {"variable_declarator", "assignment_expression", "call_expression"}:
                held, held_path = self.allowlist_guard_paths(scope, n, True)  # values validated by now are clean when they are copied or stored
                if held or held_path:
                    saved = self._blocked_paths
                    self._blocked_paths = set(saved) | held
                    marked = {}
                    for hp in held_path:  # a containment check validates the value for path sinks only: the origin keeps travelling, marked
                        if taint.get(hp):
                            marked[hp] = taint[hp]
                            taint[hp] = add_safe_kinds(taint[hp], {"path"})
                    try:
                        self._propagate_node(n, taint, mode, aliases)
                    finally:
                        self._blocked_paths = saved
                        taint.update(marked)
                    continue
            self._propagate_node(n, taint, mode, aliases)

    def _propagate_node(self, n, taint: dict, mode: str, aliases: set[str]):
        self._flowing += 1
        try:
            self._propagate_node_inner(n, taint, mode, aliases)
        finally:
            self._flowing -= 1

    def _propagate_node_inner(self, n, taint: dict, mode: str, aliases: set[str]):
        if True:
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if name is None or value is None:
                    return
                if name.type == "identifier":
                    self._assign(taint, node_text(name, self.src), value, mode, aliases)
                elif name.type in {"object_pattern", "array_pattern"}:
                    self._destructure(name, value, taint, aliases, mode)
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None or right is None:
                    return
                if left.type in {"object_pattern", "array_pattern"}:
                    self._destructure(left, right, taint, aliases, mode)
                else:
                    p = self._path(left)
                    if p:
                        self._assign(taint, p, right, mode, aliases, self._conditional(n))
                    else:
                        ul = unwrap(left)
                        if ul is not None and ul.type == "subscript_expression" and mode not in {"leading", "const"}:
                            base = self._path(ul.child_by_field_name("object"))
                            if base:  # form[key] = value: some unknown member of the container now holds `value`
                                self._add_taint(taint, base, right, mode, aliases, bounded=self._bounded_key(ul))
            elif n.type == "augmented_assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                op = node_text(n.child_by_field_name("operator"), self.src) if n.child_by_field_name("operator") is not None else ""
                p = self._path(left) if left is not None else None
                if p and right is not None and op in {"+=", "||=", "??="} and mode not in {"leading", "const"}:
                    self._add_taint(taint, p, right, mode, aliases)
            elif n.type == "call_expression":
                self._mutation(n, taint, mode, aliases)
            elif n.type == "catch_clause" and mode == "err":
                param = n.child_by_field_name("parameter")
                if param is not None and param.type == "identifier":
                    self._err_bind(taint, node_text(param, self.src))
            elif n.type == "catch_clause" and mode not in {"const", "rand"}:
                param = n.child_by_field_name("parameter")
                if param is not None and param.type == "identifier":
                    origin = self._exception_origin(n, taint, aliases)
                    if origin:
                        taint[node_text(param, self.src)] = origin
                    else:
                        taint.pop(node_text(param, self.src), None)
            elif n.type in {"for_in_statement"} and mode not in {"const"}:
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None:
                    origin = self.expr_taint(right, taint, aliases)
                    for pn in ([node_text(left, self.src)] if left.type == "identifier" else self._pattern_names(left)):
                        if origin:
                            taint[pn] = origin
                            for k in [k for k in taint if k.startswith(pn + ".")]:
                                del taint[k]

    def _exception_origin(self, catch, taint, aliases) -> str | None:
        """Origin of the caught error when the `try` body passes tainted data to a call (the error text usually
        quotes the input: JSON.parse(x), a parser, a validator). Output / logging calls are ignored."""
        try_stmt = catch.parent
        body = try_stmt.child_by_field_name("body") if try_stmt is not None else None
        if body is None:
            return None
        for c in iter_nodes(body, FUNCTION_LIKE):
            if c.type != "call_expression":
                continue
            recv, name = callee(c, self.src)
            if recv.split(".")[0] in {"console", "logger", "log", "res", "response", "reply", "localStorage",
                                      "sessionStorage"} or name in NO_THROW_ON_INPUT or \
                    name in SANITIZERS or SANITIZER_NAME_RE.match(name or ""):
                continue
            for a in call_args(c):
                hit = self.expr_taint(a, taint, aliases)
                if hit:
                    return f"exception raised by {name or 'a call'}() on {hit}"
        return None

    # ---------------------------------------------------------------- access paths (object / field model)
    # taint keys are variable names or dotted access paths: `x` (the value itself), `x.f` (a field), `this.f`.
    # A path key holds the origin text; "" marks a field explicitly overwritten with a clean value.
    def _path(self, expr) -> str | None:
        expr = unwrap(expr)
        if expr is None:
            return None
        t = expr.type
        if t in {"identifier", "shorthand_property_identifier"}:
            return node_text(expr, self.src)
        if t == "this":
            return "this"
        if t in {"member_expression", "subscript_expression"}:
            base = self._path(expr.child_by_field_name("object"))
            if base is None or base.count(".") >= 4:
                return None
            if t == "member_expression":
                prop = expr.child_by_field_name("property")
                if prop is None or prop.type not in {"property_identifier", "private_property_identifier"}:
                    return None
                return base + "." + node_text(prop, self.src)
            idx = unwrap(expr.child_by_field_name("index"))
            if idx is not None and idx.type == "string":
                key = node_text(idx, self.src).strip("'\"`")
                if re.fullmatch(r"[\w$-]+", key):
                    return base + "." + key
            if idx is not None and idx.type == "number" and re.fullmatch(r"\d{1,3}", node_text(idx, self.src)):
                return base + "." + node_text(idx, self.src)
            return None
        return None

    @staticmethod
    def _lookup(taint: dict, p: str):
        """(found, origin): the most specific key of `p` or of one of its parents (`a.b.c` -> `a.b.c`, `a.b`, `a`)."""
        segs = p.split(".")
        for i in range(len(segs), 0, -1):
            k = ".".join(segs[:i])
            if k in taint:
                return True, (taint[k] or None)
        return False, None

    def kind_filter(self, origin):
        """An origin marked as sanitized for the kind of sink being reported is clean for that sink."""
        if origin and self.sink_kind and not self._flowing and "[safe:" in origin:
            m = SAFE_MARK_RE.search(origin)
            if m and self.sink_kind in m.group(1).split(","):
                return None
        return origin

    def _whole(self, expr, taint, aliases, mode):
        if mode == "const":
            return self.const_value(expr, taint)
        if mode == "leading":
            return self.kind_filter(self.leading_taint(expr, taint, aliases))
        saved, self._cur_mode = self._cur_mode, mode
        try:
            return self.kind_filter(self.expr_taint(expr, taint, aliases))
        finally:
            self._cur_mode = saved

    # ---------------------------------------------------------------- value flow ("const" mode)
    # Same propagation as taint, but the values that travel are literals: origin "lit:<text>@<line>[|<text>@<line>]".
    # Answers "which literal can this option / flag / key hold at this point" (last assignment in source order wins;
    # both arms of a conditional expression count).
    @staticmethod
    def lit_values(origin) -> list[tuple[str, int]]:
        out = []
        for part in (origin or "")[4:].split("|") if origin and origin.startswith("lit:") else []:
            txt, _, ln = part.rpartition("@")
            out.append((txt, int(ln) if ln.isdigit() else 0))
        return out

    @staticmethod
    def _lit_union(*origins):
        seen, parts = set(), []
        for o in origins:
            for part in (o[4:].split("|") if o else []):
                if part not in seen:
                    seen.add(part)
                    parts.append(part)
        return "lit:" + "|".join(parts) if parts else None

    def _fold_text(self, parts: list, node) -> str | None:
        """Concatenation of single known literals into one literal (`'pass' + 'word'`, template with literal parts, ['a','b'].join(''))."""
        out = []
        for part in parts:
            vals = self.lit_values(part)
            if len(vals) != 1:
                return None
            txt = vals[0][0]
            if txt[:1] in "'\"`" and txt[-1:] == txt[:1]:
                out.append(txt[1:-1])
            elif re.fullmatch(r"-?\d+(?:\.\d+)?|true|false", txt):
                out.append(txt)
            else:
                return None
        return f"lit:'{''.join(out).replace('|', '/').replace('@', '#')}'@{line_of(node)}"

    def _const_array(self, obj, depth: int = 0):
        """The array literal an identifier stands for: a const declared once in this file, or the default of the parameter it names."""
        o = unwrap(obj)
        if o is None or o.type != "identifier" or depth > 3:
            return None
        nm = node_text(o, self.src)
        fn = self.scope_of(o)
        for prm in (self._params(fn) if fn is not None else []):
            if prm.type == "assignment_pattern":
                left, dflt = prm.child_by_field_name("left"), prm.child_by_field_name("right")
            elif prm.parent is not None and prm.parent.type in {"required_parameter", "optional_parameter"}:
                left, dflt = prm, prm.parent.child_by_field_name("value")
            else:
                continue
            if left is not None and node_text(left, self.src) == nm:
                d = unwrap(dflt) if dflt is not None else None
                if d is None:
                    return None
                return d if d.type == "array" else self._const_array(d, depth + 1)
        table = self._summaries.get("declcount")
        if table is None:  # name -> every declarator that binds it (built once per file)
            table = {}
            for d in iter_nodes(self.root):
                if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                    table.setdefault(node_text(d.child_by_field_name("name"), self.src), []).append(d)
            self._summaries["declcount"] = table
        decls = table.get(nm, [])
        if len(decls) != 1:
            return None  # not declared, or declared more than once: not a single known value
        decl = decls[0]
        v = unwrap(decl.child_by_field_name("value")) if decl is not None else None
        if v is None:
            return None
        return v if v.type == "array" else self._const_array(v, depth + 1)

    def const_value(self, expr, taint: dict) -> str | None:
        e = unwrap(expr)
        if e is None:
            return None
        t = e.type
        if t in {"string", "number", "true", "false", "null", "undefined"} or (
                t == "template_string" and not any(c.type == "template_substitution" for c in e.children)):
            return f"lit:{node_text(e, self.src).replace('|', '/').replace('@', '#')}@{line_of(e)}"
        if t == "unary_expression" and node_text(e.child_by_field_name("operator"), self.src) == "!":
            inner = self.const_value(e.child_by_field_name("argument"), taint)
            vals = {v for v, _ in self.lit_values(inner)}
            if inner and vals and vals <= {"true", "false"}:
                return self._lit_union(*[f"lit:{'false' if v == 'true' else 'true'}@{ln}" for v, ln in self.lit_values(inner)])
            return None
        if t == "identifier" and node_text(e, self.src) == "undefined":
            return f"lit:undefined@{line_of(e)}"
        if t in {"identifier", "this", "member_expression", "subscript_expression"}:
            fp = self._path(e)
            if fp:
                return self._lookup(taint, fp)[1]
            return None
        if t == "ternary_expression":
            return self._lit_union(self.const_value(e.child_by_field_name("consequence"), taint),
                                   self.const_value(e.child_by_field_name("alternative"), taint))
        if t == "binary_expression":
            op = node_text(e.child_by_field_name("operator"), self.src)
            if op in {"||", "??"}:
                return self._lit_union(self.const_value(e.child_by_field_name("left"), taint),
                                       self.const_value(e.child_by_field_name("right"), taint))
            if op == "&&":
                return self.const_value(e.child_by_field_name("right"), taint)
            if op == "+":
                return self._fold_text([self.const_value(e.child_by_field_name("left"), taint),
                                        self.const_value(e.child_by_field_name("right"), taint)], e)
            return None
        if t == "template_string":
            parts = []
            for c in e.children:
                if c.type == "template_substitution":
                    parts.append(self.const_value(_subst_expr(c), taint))
                elif c.type == "string_fragment":
                    parts.append(f"lit:'{node_text(c, self.src)}'@{line_of(c)}")
            return self._fold_text(parts, e)
        if t == "call_expression":
            fn0 = e.child_by_field_name("function")
            if fn0 is not None and fn0.type == "member_expression":
                nm0 = node_text(fn0.child_by_field_name("property"), self.src)
                obj0 = unwrap(fn0.child_by_field_name("object"))
                a0 = call_args(e)
                obj0 = self._const_array(obj0) or obj0
                if nm0 == "join" and obj0 is not None and obj0.type == "array" and all(c.type != "spread_element" for c in obj0.named_children):
                    sep = self.const_value(a0[0], taint) if a0 else "lit:','@0"
                    items = [self.const_value(c, taint) for c in obj0.named_children]
                    sepv = self.lit_values(sep)
                    if len(sepv) == 1 and sepv[0][0][:1] in "'\"`":
                        joined = []
                        for i, it in enumerate(items):
                            if i:
                                joined.append(sep)
                            joined.append(it)
                        return self._fold_text(joined, e)
                if nm0 == "concat" and obj0 is not None:
                    return self._fold_text([self.const_value(obj0, taint)] + [self.const_value(a, taint) for a in a0], e)
            found = [self._call_result(m, e, taint, set(), "const")[0] for m in self._local_callees(e)]
            return self._lit_union(*found) if any(found) else None
        return None

    def const_at(self, node, expr) -> str | None:
        """Literal origin of `expr` at `node` (None when the value is not a known literal)."""
        scope = self.scope_of(node)
        if scope is None:
            return self.const_value(expr, {})
        return self.const_value(expr, self.tainted(scope, "const"))

    def const_fields(self, node, expr, allow_unknown: bool = False) -> dict | None:
        """Every field `expr` is known to hold (name -> literal origin) when it resolves to an object this file builds;
        None when it does not, or when part of it comes from something the file does not define (unknown spread)."""
        scope = self.scope_of(node)
        taint = self.tainted(scope, "const") if scope is not None else {}
        e = unwrap(expr)
        if e is None:
            return None
        if e.type in {"object", "call_expression"}:
            _, f = self._value(e, taint, set(), "const")
        else:
            p = self._path(e)
            if not p:
                return None
            pre = p + "."
            f = {k[len(pre):]: v for k, v in taint.items() if k.startswith(pre)}
        if "#obj" not in f or ("#unknown" in f and not allow_unknown):
            return None
        return {k: v for k, v in f.items() if not k.startswith("#")}

    def const_field(self, node, expr, names) -> str | None:
        """Literal origin of the first field `expr.<name>` (names) of an options object: an object literal, a variable
        or member holding one, or a call that builds it."""
        e = unwrap(expr)
        if e is None:
            return None
        scope = self.scope_of(node)
        taint = self.tainted(scope, "const") if scope is not None else {}
        if e.type == "object":
            w, f = self._value(e, taint, set(), "const")
        elif e.type == "call_expression":
            w, f = self._value(e, taint, set(), "const")
        else:
            w, f = None, {}
            p = self._path(e)
            if p:
                for nm in names:
                    hit = self._lookup(taint, p + "." + nm)[1]
                    if hit:
                        return hit
                return None
        for nm in names:
            if f.get(nm):
                return f[nm]
        return None

    def _store(self, taint: dict, p: str, whole, fields: dict):
        """Bind path `p` to a value: drop everything known about it, then record the value's taint."""
        if p.split(".")[0] in self._blocked:
            return
        for k in [k for k in taint if k == p or k.startswith(p + ".")]:
            del taint[k]
        if whole:
            taint[p] = whole
        elif "." in p and self._lookup(taint, p)[1]:
            taint[p] = ""  # a clean value written into a tainted object
        for rel, o in fields.items():
            if o or whole:
                taint[p + "." + rel] = o

    def _is_reset(self, value) -> bool:
        """null / undefined / '' / [] / {}: bookkeeping that empties a field after use, not a sanitizing assignment."""
        v = unwrap(value)
        if v is None:
            return False
        if v.type in {"null", "undefined"} or (v.type == "string" and node_text(v, self.src).strip("'\"`") == ""):
            return True
        return v.type in {"array", "object"} and not v.named_children

    CONDITIONAL_PARENTS = {"if_statement", "else_clause", "catch_clause", "switch_case", "switch_default", "for_statement",
                           "for_in_statement", "while_statement", "do_statement", "ternary_expression"}

    def _conditional(self, node) -> bool:
        """The statement may or may not run (branch, catch, loop body, case): a write there cannot undo an earlier one."""
        n = node.parent
        while n is not None and n.type not in FUNCTION_LIKE and n is not self.root:
            if n.type in self.CONDITIONAL_PARENTS:
                return True
            if n.type == "binary_expression" and node_text(n.child_by_field_name("operator"), self.src) in {"&&", "||", "??"}:
                return True
            n = n.parent
        return False

    def _assign(self, taint, p, value, mode, aliases, cond: bool = False):
        root = p.split(".")[0]
        if "." in p and (root == "this" or root in self.module_names) and self._is_reset(value):
            return  # `this.pending = null` after use: the state was still tainted when other methods read it
        whole, fields = self._value(value, taint, aliases, mode)
        if cond:
            old = self._lookup(taint, p)[1]
            if mode == "const":
                whole = self._lit_union(old, whole) or whole or old  # either branch may have run
            elif old and not whole and not any(fields.values()):
                return  # a clean value in one branch leaves the other path tainted
        self._store(taint, p, whole, fields)

    def _bounded_key(self, sub) -> bool:
        """`obj[key] = v` where `key` is the variable of a `for (const key of FIXED_LIST)` loop around it."""
        idx = unwrap(sub.child_by_field_name("index"))
        if idx is None or idx.type != "identifier":
            return False
        nm = node_text(idx, self.src)
        n = sub.parent
        while n is not None and n.type not in FUNCTION_LIKE:
            if n.type == "for_in_statement":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and nm in {node_text(i, self.src) for i in iter_nodes(left) if i.type == "identifier"}:
                    return right is not None and self._fixed_collection(right)
            n = n.parent
        return False

    def _add_taint(self, taint, p, value, mode, aliases, bounded: bool = False):
        """`x += v`, `arr.push(v)`: taint `p` when v is tainted; never clears."""
        if mode == "const":
            return
        whole, fields = self._value(value, taint, aliases, mode)
        o = whole or self._best_origin([v for v in fields.values() if v])
        if o and not self._lookup(taint, p)[1]:
            if p.split(".")[0] not in self._blocked:
                taint[p] = o.replace(COERCED, "") + (" (allow-listed keys)" if bounded else "")  # an object even when what was put in is text

    @staticmethod
    def _best_origin(origins: list):
        """When several tainted fields collapse into one container, keep the origin that is a whole request object
        (`req.body`, `req.query`) over a scalar one: it is the one that says what the container can hold."""
        for o in origins:
            if re.search(r"'(?:\w+\.)*(?:body|query|params|cookies|headers|payload|stack)'", o):
                return o
        return origins[0] if origins else None

    MUTATORS = {"push", "unshift", "add", "append", "concat"}

    def _mutation(self, call, taint, mode, aliases):
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            return
        recv, name = callee(call, self.src)
        args = call_args(call)
        target = self._path(fn.child_by_field_name("object"))
        if not target:
            return
        if name in {"push", "unshift", "add", "append"}:
            for a in args:
                a = a.named_children[0] if a.type == "spread_element" and a.named_children else a
                self._add_taint(taint, target, a, mode, aliases)
        elif name == "set" and len(args) >= 2 and not self._is_map_clean(target):
            self._add_taint(taint, target, args[1], mode, aliases)
        elif name == "assign" and recv == "Object" and len(args) >= 2:
            tp = self._path(args[0])
            if tp:
                for a in args[1:]:
                    w, f = self._value(a, taint, aliases, mode)
                    if w:
                        self._add_taint(taint, tp, a, mode, aliases)
                    for rel, o in f.items():
                        if o:
                            taint[tp + "." + rel] = o

    def _is_map_clean(self, target) -> bool:
        return False

    def _value(self, expr, taint, aliases, mode, depth: int = 0):
        """(whole, fields): the origin of the value itself, or {relative field path: origin} for a value built
        field by field (object literal, spread, a copy of an object whose fields are tainted)."""
        e = unwrap(expr)
        if e is None:
            return None, {}
        if depth <= 4 and e.type == "array" and not any(c.type == "spread_element" for c in e.children):
            w, fields = None, {}
            for i, c in enumerate([c for c in e.children if c.is_named and c.type != "comment"]):
                pw, pf = self._value(c, taint, aliases, mode, depth + 1)
                if pw:
                    fields[str(i)] = pw
                    w = w or pw
                elif pf:
                    for rel, o in pf.items():
                        fields[f"{i}.{rel}"] = o
                else:
                    fields[str(i)] = ""
            return w, fields
        if depth <= 4 and e.type == "call_expression":
            callees0 = self._local_callees(e)
            found = [self._call_result(m, e, taint, aliases, mode) for m in callees0]
            if found:
                w, f = self._merge_values(found)
                if w or any(f.values()):
                    return w, f
            if not callees0 and self.xf is not None and mode in {"any", "leading"}:
                fv = self.xf.call_value(self, e, taint, aliases, mode)  # a function imported from another project file
                if fv is not None:  # resolved: what its summary says, even "nothing tainted"
                    return fv
        if depth <= 4 and e.type == "call_expression":
            precv, pname = callee(e, self.src)
            pargs = call_args(e)
            if precv == "Promise" and pname in {"all", "race", "any", "resolve", "allSettled"} and pargs:
                return self._value(pargs[0], taint, aliases, mode, depth + 1)  # the resolved value keeps the shape of the input
        whole = self._whole(e, taint, aliases, mode)
        if whole or depth > 4:
            if whole and mode != "const" and self._coerces(e):
                whole = whole + COERCED if not whole.endswith(COERCED) else whole
            if whole and e.type in {"identifier", "shorthand_property_identifier", "member_expression", "this"}:
                fp = self._path(e)  # a tainted object keeps what is known about its fields (cleaned ones included)
                if fp and fp.split(".")[0] not in self._blocked:
                    pre = fp + "."
                    return whole, {k[len(pre):]: v for k, v in taint.items() if k.startswith(pre)}
            return whole, {}
        t = e.type
        if t == "object":
            w, fields = None, {}
            for c in e.children:
                key, v = None, None
                if c.type == "pair":
                    k = c.child_by_field_name("key")
                    v = c.child_by_field_name("value")
                    if k is not None and k.type != "computed_property_name":
                        key = node_text(k, self.src).strip("'\"`")
                elif c.type == "shorthand_property_identifier":
                    key, v = node_text(c, self.src), c
                elif c.type == "spread_element":
                    inner = c.named_children[0] if c.named_children else None
                    sw, sf = self._value(inner, taint, aliases, mode, depth + 1) if inner is not None else (None, {})
                    if mode == "const" and not sw and not sf:
                        fields["#unknown"] = f"lit:?@{line_of(c)}"  # a spread of something this file does not define
                    if sw:
                        w, fields = sw, {}
                    else:
                        fields.update(sf)
                    continue
                if key is None or v is None:
                    continue
                pw, pf = self._value(v, taint, aliases, mode, depth + 1)
                for k2 in [k2 for k2 in fields if k2 == key or k2.startswith(key + ".")]:
                    del fields[k2]
                if pw:
                    fields[key] = pw
                elif pf:
                    for rel, o in pf.items():
                        fields[key + "." + rel] = o
                elif w:
                    fields[key] = ""
                elif mode == "const":
                    fields[key] = f"lit:?@{line_of(c)}"  # present, value not a literal this file knows
            if mode == "const":
                fields["#obj"] = f"lit:{{}}@{line_of(e)}"
            return w, fields
        if t == "ternary_expression":
            cons = e.child_by_field_name("consequence")
            if cons is not None and self._allowlist_pick(e.child_by_field_name("condition"), cons):
                cons = None
            # the whole value of a branch was already ruled out above: only field-wise values remain
            return self._merge_values([(None, self._value(b, taint, aliases, mode, depth + 1)[1])
                                       for b in (cons, e.child_by_field_name("alternative")) if b is not None])
        if t == "binary_expression":
            op = node_text(e.child_by_field_name("operator"), self.src)
            if op in {"||", "??", "&&"}:
                sides = [e.child_by_field_name("right")] if op == "&&" else [e.child_by_field_name("left"), e.child_by_field_name("right")]
                return self._merge_values([(None, self._value(b, taint, aliases, mode, depth + 1)[1]) for b in sides])
            return None, {}
        if t in {"identifier", "shorthand_property_identifier", "member_expression", "subscript_expression", "this"}:
            p = self._path(e)
            if p is None or p.split(".")[0] in self._blocked:
                return None, {}
            pre = p + "."
            return None, {k[len(pre):]: v for k, v in taint.items() if k.startswith(pre) and v}
        if t in {"call_expression", "new_expression"}:
            recv, name = callee(e, self.src)
            args = call_args(e)
            if t == "call_expression" and not (recv == "Object" and name == "assign"):
                found = [self._call_result(m, e, taint, aliases, mode) for m in self._local_callees(e)]
                if found:
                    return self._merge_values(found)
            if (name in {"structuredClone", "clone", "cloneDeep", "freeze", "seal", "fromEntries", "entries", "values"} or
                    (recv == "JSON" and name in {"parse", "stringify"})) and args:
                return self._value(args[0], taint, aliases, mode, depth + 1)
            if name == "assign" and recv == "Object" and args:
                w, f = self._value(args[0], taint, aliases, mode, depth + 1)
                return self._merge_values([(w, f)] + [self._value(a, taint, aliases, mode, depth + 1) for a in args[1:]])
        return None, {}

    def _coerces(self, e) -> bool:
        """The expression turns its operands into text (String(), a template, `+`, trim...): the result is not an object."""
        if e.type == "template_string":
            return True
        if e.type == "binary_expression":
            return node_text(e.child_by_field_name("operator"), self.src) == "+"
        if e.type == "call_expression":
            return callee(e, self.src)[1] in COERCE_CALLS
        return False

    @staticmethod
    def _merge_values(values):
        whole, fields = None, {}
        for w, f in values:
            whole = whole or w
            for k, v in f.items():
                if v and v.startswith("lit:") and fields.get(k, "").startswith("lit:"):
                    fields[k] = TaintAnalyzer._lit_union(fields[k], v)  # both arms of a conditional can supply the value
                elif v:
                    fields[k] = v
                else:
                    fields.setdefault(k, v)
        return whole, fields

    def _destructure(self, pat, expr, taint, aliases, mode):
        whole, fields = self._value(expr, taint, aliases, "any")  # destructuring never narrows to leading taint
        ue = unwrap(expr)
        if mode not in {"const", "err", "rand"} and ue is not None and ue.type == "identifier" and node_text(ue, self.src) in aliases:
            al = node_text(ue, self.src)  # const { query: { id } } = req
            fields = {**{fld: f"HTTP request data '{al}.{fld}'" for fld in self.req_fields}, **fields}
        self._bind_pattern(pat, whole, fields, taint)

    def _bind_pattern(self, p, w, f, taint):
        """Bind a parameter / declaration pattern to a value given as (whole origin, {field: origin})."""
        if p is None:
            return
        if p.type == "identifier":
            self._store(taint, node_text(p, self.src), w, f)
        elif p.type == "assignment_pattern":
            self._bind_pattern(p.child_by_field_name("left"), w, f, taint)
        elif p.type in {"rest_pattern", "rest_element"}:
            self._bind_pattern(p.named_children[0] if p.named_children else None, w, f, taint)
        elif p.type == "array_pattern":
            for i, c in enumerate(p.named_children):
                if c.type in {"rest_pattern", "rest_element"}:
                    self._bind_pattern(c, w, {}, taint)
                    continue
                sw, sf = self._sub_value(str(i), w, f)
                self._bind_pattern(c, sw, sf, taint)
        elif p.type == "object_pattern":
            used = set()
            for c in p.children:
                if c.type in {"shorthand_property_identifier_pattern", "object_assignment_pattern"}:
                    nm = c if c.type == "shorthand_property_identifier_pattern" else c.child_by_field_name("left")
                    if nm is None:
                        continue
                    key = node_text(nm, self.src)
                    used.add(key)
                    sw, sf = self._sub_value(key, w, f)
                    self._store(taint, key, sw, sf)
                elif c.type == "pair_pattern":
                    k = c.child_by_field_name("key")
                    if k is None or k.type == "computed_property_name":
                        self._bind_pattern(c.child_by_field_name("value"), w, {}, taint)
                        continue
                    key = node_text(k, self.src).strip("'\"`")
                    used.add(key)
                    sw, sf = self._sub_value(key, w, f)
                    self._bind_pattern(c.child_by_field_name("value"), sw, sf, taint)
                elif c.type in {"rest_pattern", "rest_element"}:
                    rest = {k2: v for k2, v in f.items() if k2.split(".")[0] not in used}
                    rw = w + f" (without {', '.join(sorted(used))})" if w and used else w
                    self._bind_pattern(c.named_children[0] if c.named_children else None, rw, rest, taint)

    @staticmethod
    def _sub_value(key, w, f):
        if f.get(key) == "":
            return None, {}
        if f.get(key):
            return f[key], {}
        pre = key + "."
        sf = {k[len(pre):]: v for k, v in f.items() if k.startswith(pre)}
        return (w if not sf else None), sf

    def tainted_excluding(self, scope, mode: str, blocked: set[str]) -> dict[str, str]:
        """Taint for scope where `blocked` names (validated by a guard) never propagate. Not cached."""
        if not blocked:
            return self.tainted(scope, mode)
        parent = self.scope_of(scope)
        taint = dict(self.tainted(parent, mode)) if parent is not None else {}
        taint.update(self._seed(scope, mode))
        for b in blocked:
            taint.pop(b, None)
            for k in [k for k in taint if k.startswith(b + ".")]:  # fields of a validated name (req.url, a seeded parameter's fields)
                del taint[k]
        self._blocked = blocked
        try:
            self._propagate(scope.child_by_field_name("body") or scope, taint, mode, self.aliases_for(scope, mode))
        finally:
            self._blocked = set()
        return taint

    def field_taint(self, taint: dict, expr, names) -> str | None:
        """Origin of the first of `obj.<name>` (obj = `expr` as a path) that is tainted in `taint`."""
        p = self._path(expr)
        if p is None or p.split(".")[0] in self._blocked:
            return None
        for nm in names:
            hit = self._lookup(taint, p + "." + nm)[1]
            if hit:
                return hit
        return None

    def tainted_fields(self, taint: dict, expr) -> dict:
        """{field: origin} of the tainted fields recorded under the path of `expr` (one level)."""
        p = self._path(expr)
        if p is None or p.split(".")[0] in self._blocked:
            return {}
        pre, out = p + ".", {}
        for k, v in taint.items():
            if k.startswith(pre) and v and "." not in k[len(pre):]:
                out[k[len(pre):]] = v
        return out

    def aliases_at(self, node) -> set[str]:
        return self.request_aliases(self.scope_of(node))

    def taint_at(self, node, expr, mode: str = "any") -> str | None:
        scope = self.scope_of(node)
        aliases = self.aliases_for(scope, mode)
        taint = self.tainted(scope, mode) if scope is not None else {}
        if mode == "const" or scope is None:
            return self._whole(expr, taint, aliases, mode)
        with self.checked_paths_blocked(scope, node):
            return self._whole(expr, taint, aliases, mode)

    @contextlib.contextmanager
    def checked_paths_blocked(self, scope, at):
        """While open, value paths an allow-list check protects at `at` read as clean, also when the sink reads the request
        value directly (`if (!ok(req.params.f)) return; send(req.params.f)`); `guarded_names` only removes whole variables."""
        saved = self._blocked_paths
        self._blocked_paths = frozenset(saved) | frozenset(self.allowlist_guard_paths(scope, at)) if scope is not None else saved
        try:
            yield
        finally:
            self._blocked_paths = saved

    # ---------------------------------------------------------------- schema validators (zod / joi / yup / valibot / ajv)
    SCHEMA_LIBS = {"zod", "joi", "@hapi/joi", "yup", "valibot", "superstruct", "ajv", "@sinclair/typebox", "typebox"}
    SCHEMA_PARSE = {"parse", "safeParse", "parseAsync", "safeParseAsync", "validate", "validateSync", "validateAsync",
                    "cast", "assert", "attempt", "check", "is"}
    CONSTRAINED_RE = re.compile(r"(?:enum|valid|oneOf|uuid|regex|pattern|matches|email|cuid2?|ulid|datetime|ip|alphanum|token|hex|"
                                r"guid|literal|const|length|isoDate|date|integer|int|nonnegative|positive|min|max)\(")
    STRING_TYPE_RE = re.compile(r"(?:\.|\b)(?:string|any|unknown|record|custom|lazy)\(\s*\)|type\s*:\s*['\"]string['\"]|"
                                r"\.(?:string|any|unknown)\b(?!\()")

    def _schema_names(self) -> set[str]:
        if self._schema_ns is None:
            ns, fns = module_bindings(self.root, self.src, self.SCHEMA_LIBS)
            self._schema_ns = ns | fns | {"z"}
        return self._schema_ns

    def _schema_decl(self, expr, depth: int = 0):
        """Declaration text of the schema object `expr` names, when it is built from a schema library in this file."""
        e = unwrap(expr)
        if e is None or depth > 3:
            return None
        if e.type == "identifier":
            nm = node_text(e, self.src)
            dm = self._summaries.get("declmap")
            if dm is None:
                dm = {}
                for d in iter_nodes(self.root):
                    if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                        dm.setdefault(node_text(d.child_by_field_name("name"), self.src), d)
                self._summaries["declmap"] = dm
            d = dm.get(nm)
            if d is not None:
                v = d.child_by_field_name("value")
                return self._schema_decl(v, depth + 1) if v is not None else None
            return None
        if e.type in {"call_expression", "member_expression"}:
            root = e
            while root is not None and root.type in {"call_expression", "member_expression"}:
                root = unwrap(root.child_by_field_name("function") if root.type == "call_expression" else root.child_by_field_name("object"))
            if root is not None and root.type == "identifier":
                rn = node_text(root, self.src)
                if rn in self._schema_names():
                    return node_text(e, self.src)
                return self._schema_decl(root, depth + 1) if rn != node_text(e, self.src) else None
        return None

    OPEN_SCHEMA_CALLS = re.compile(r"\.(?:passthrough|catchall|loose|nonstrict|unknown)\(|\b(?:any|unknown|record|custom|looseObject|lazy)\(")
    PRIVILEGED_KEY_RE = re.compile(r"(?i)\b(?:role|is_?admin|admin|permissions?|owner_?id|tenant_?id|balance|verified|password_?hash)\b")

    def _closed_object_schema(self, decl: str) -> bool:
        """A schema-library object whose result holds only the declared keys (no passthrough / catchall / any / record at any level)
        and which does not declare privileged fields itself."""
        return bool(re.match(r"\s*\w+\.(?:object|strictObject)\(", decl)) and not self.OPEN_SCHEMA_CALLS.search(decl) and \
            not self.PRIVILEGED_KEY_RE.search(decl)

    def schema_is_constrained(self, decl: str) -> bool:
        """Every string-like field of the schema carries an enum / pattern / format / length bound that excludes metacharacters."""
        if re.search(r"\.(?:passthrough|catchall|strip)\(|z\.(?:any|unknown|record|custom)\(|Joi\.(?:any|object\(\)\.unknown)", decl) and \
                not self.CONSTRAINED_RE.search(decl):
            return False
        for m in re.finditer(r"(?:string|any|unknown)\(\s*\)((?:\s*\.\s*\w+\([^()]*(?:\([^()]*\)[^()]*)*\))*)", decl):
            chain = m.group(1)
            if not re.search(r"\.(?:enum|valid|oneOf|uuid|regex|pattern|matches|email|cuid2?|ulid|datetime|ip|alphanum|token|hex|guid|"
                             r"isoDate|length)\(", chain):
                return False
        return True

    def _schema_call_clean(self, expr) -> bool:
        """`schema.parse(x)` / `Joi.attempt(x, schema)` / `schema.validate(x)` whose schema is fully constrained."""
        fn = expr.child_by_field_name("function")
        args = call_args(expr)
        if fn is None or fn.type != "member_expression":
            return False
        name = node_text(fn.child_by_field_name("property"), self.src)
        if name not in self.SCHEMA_PARSE:
            return False
        obj = fn.child_by_field_name("object")
        candidates = [obj] + ([args[1]] if len(args) >= 2 else [])
        for sc in candidates:
            decl = self._schema_decl(sc)
            if decl is not None:
                return self.schema_is_constrained(decl)
        return False

    # ---------------------------------------------------------------- structural validation (allow-list / anchored pattern)
    def _fixed_collection(self, obj, depth: int = 0) -> bool:
        """`['a','b']`, `new Set([...])`, `Object.keys(TABLE)`, or a const bound once to one of those (same file)."""
        o = unwrap(obj)
        if o is None or depth > 3:
            return False
        if o.type == "array":
            return bool(o.named_children) and all(c.type in {"string", "number", "true", "false", "null"} or (
                c.type == "template_string" and not any(x.type == "template_substitution" for x in c.children))
                for c in o.named_children)
        if o.type == "new_expression" and callee(o, self.src)[1] in {"Set", "Map"} and call_args(o):
            return self._fixed_collection(call_args(o)[0], depth + 1)
        if o.type == "call_expression" and callee(o, self.src) in {("Object", "keys"), ("Object", "values")} and call_args(o):
            inner = unwrap(call_args(o)[0])
            return inner is not None and (self._const_literal_object(inner) or self._fixed_collection(inner, depth + 1))
        if o.type == "identifier":
            nm = node_text(o, self.src)
            for d in iter_nodes(self.root):
                if d.type == "variable_declarator" and node_text(d.child_by_field_name("name"), self.src) == nm and \
                        d.parent is not None and d.parent.type == "lexical_declaration" and \
                        d.parent.children and node_text(d.parent.children[0], self.src) == "const":
                    return self._fixed_collection(d.child_by_field_name("value"), depth + 1) or \
                        self._const_literal_object(unwrap(d.child_by_field_name("value")))
        return False

    def _const_literal_object(self, o) -> bool:
        return o is not None and o.type == "object" and bool(o.named_children) and all(
            c.type == "pair" and c.child_by_field_name("value") is not None and
            c.child_by_field_name("value").type in {"string", "number", "true", "false"} for c in o.named_children)

    DTO_CLEAN_DECORATORS = {"IsIn", "IsEnum", "IsInt", "IsNumber", "IsPositive", "IsNegative", "IsBoolean", "IsUUID", "IsDate", "IsDateString",
                            "IsISO8601", "IsMongoId", "IsHexadecimal", "IsHexColor", "IsAlpha", "IsAlphanumeric", "IsNumberString", "IsPort",
                            "IsIP", "IsLatLong", "IsSemVer", "IsBooleanString", "IsDecimal", "IsCreditCard", "IsMACAddress", "IsISBN",
                            "IsCurrency", "IsPhoneNumber", "IsPostalCode", "IsLocale", "IsLowercase", "IsBIC", "IsIBAN"}

    def _dto_clean_fields(self, type_name: str) -> list[str]:
        """Fields of a same-file DTO class that a class-validator decorator restricts to a safe alphabet / type (enum, number, uuid,
        anchored @Matches). IsString / IsNotEmpty / MaxLength alone do not restrict content."""
        cls = self.classes.get(type_name)
        if cls is None:
            return []
        out = []
        body = cls.child_by_field_name("body")
        for m in (body.children if body is not None else []):
            if m.type not in {"public_field_definition", "field_definition"}:
                continue
            nm = m.child_by_field_name("name") or m.child_by_field_name("property")
            if nm is None:
                continue
            for d in (c for c in m.children if c.type == "decorator"):
                dname = re.match(r"@(\w+)", node_text(d, self.src))
                if not dname:
                    continue
                if dname.group(1) in self.DTO_CLEAN_DECORATORS:
                    out.append(node_text(nm, self.src))
                    break
                if dname.group(1) == "Matches":
                    arg = next((x for x in iter_nodes(d) if x.type == "regex"), None)
                    if arg is not None and self._anchored_safe_regex(node_text(arg, self.src)):
                        out.append(node_text(nm, self.src))
                        break
        return out

    @staticmethod
    def _anchored_safe_regex(txt: str) -> bool:
        t = re.sub(r"\s+", "", txt)
        m = re.match(r"^/\^(.*)\$/[a-z]*$", t)
        if not m:
            return False
        body = m.group(1)
        return not re.search(r"(?<!\\)\.[*+{]|\\S|\\W|\[\^|\(\?[!=<]|\|(?=[^)]*$)", body) and "|" not in body.split(")")[-1]

    def _allow_check_paths(self, cond, depth: int = 0) -> set[str]:
        """Value paths whose membership in a fixed collection, or a full-match against an anchored pattern, `cond` tests
        (directly, or through a same-file helper that returns such a test)."""
        paths: set[str] = set()
        for c in iter_nodes(cond):
            if c.type != "call_expression":
                continue
            fn = c.child_by_field_name("function")
            args = call_args(c)
            if fn is not None and fn.type == "member_expression" and len(args) >= 1:
                prop = node_text(fn.child_by_field_name("property"), self.src)
                obj = fn.child_by_field_name("object")
                if prop in {"includes", "has", "hasOwnProperty"} and self._fixed_collection(obj):
                    pa = self._path(unwrap(args[0]))
                    if pa:
                        paths.add(pa)
                elif prop == "test" and unwrap(obj) is not None and unwrap(obj).type == "regex" and \
                        self._anchored_safe_regex(node_text(unwrap(obj), self.src)):
                    pa = self._path(unwrap(args[0]))
                    if pa:
                        paths.add(pa)
                elif prop in {"includes", "has"} and unwrap(args[0]) is not None and \
                        self._fixed_collection(unwrap(args[0])) is False and False:
                    pass
            elif fn is not None and fn.type == "identifier" and args and self._compiled_validator(fn):
                pa = self._path(unwrap(args[0]))
                if pa:
                    paths.add(pa)
            elif depth < 2:
                if self.xf is not None:  # validator in another module whose own return value is such a test
                    for i in self.xf.strict_guard_params(c):
                        if i < len(args):
                            pa = self._path(unwrap(args[i]))
                            if pa:
                                paths.add(pa)
                for m in self._local_callees(c):  # same-file validator: the helper's own return value is such a test
                    params = self._params(m)
                    body = m.child_by_field_name("body")
                    if body is None:
                        continue
                    exprs = [body] if body.type != "statement_block" else [
                        r for r in iter_nodes(body, FUNCTION_LIKE) if r.type in {"return_statement", "if_statement"}]
                    for e in exprs:
                        inner = self._allow_check_paths(e, depth + 1)
                        for i, prm in enumerate(params):
                            if prm.type == "identifier" and node_text(prm, self.src) in inner and i < len(args):
                                pa = self._path(unwrap(args[i]))
                                if pa:
                                    paths.add(pa)
        return paths

    def _host_check_paths(self, cond, depth: int = 0) -> set[str]:
        """Values whose URL host `cond` tests against a fixed collection: `HOSTS.includes(new URL(x).hostname)` (directly or through a
        same-file helper that returns such a test). Restricts where a request / redirect goes, not what the value contains."""
        paths: set[str] = set()
        for c in iter_nodes(cond):
            if c.type != "call_expression":
                continue
            fn = c.child_by_field_name("function")
            args = call_args(c)
            if fn is not None and fn.type == "member_expression" and len(args) == 1 and                     node_text(fn.child_by_field_name("property"), self.src) in {"includes", "has"} and                     self._fixed_collection(fn.child_by_field_name("object")):
                a = unwrap(args[0])
                if a is not None and a.type == "member_expression" and                         node_text(a.child_by_field_name("property"), self.src) in {"hostname", "host", "origin"}:
                    u = unwrap(a.child_by_field_name("object"))
                    if u is not None and u.type == "new_expression" and callee(u, self.src)[1] == "URL" and call_args(u):
                        pa = self._path(unwrap(call_args(u)[0]))
                        if pa:
                            paths.add(pa)
            elif depth < 2 and fn is not None and fn.type == "identifier":
                for m in self._local_callees(c):
                    params = self._params(m)
                    body = m.child_by_field_name("body")
                    if body is None:
                        continue
                    exprs = [body] if body.type != "statement_block" else [
                        r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                    if any(e.named_children and unwrap(e.named_children[0]) is not None and
                           unwrap(e.named_children[0]).type == "unary_expression" for e in exprs if e.type == "return_statement"):
                        continue  # `return !HOSTS.includes(...)`: a deny test
                    for e in exprs:
                        inner = self._host_check_paths(e, depth + 1)
                        for i, prm in enumerate(params):
                            if prm.type == "identifier" and node_text(prm, self.src) in inner and i < len(args):
                                pa = self._path(unwrap(args[i]))
                                if pa:
                                    paths.add(pa)
        return paths

    def _assert_helper_paths(self, call) -> set[str]:
        """`assertOk(x)`: a same-file helper that throws / exits unless an allow-list check on its parameter holds."""
        out: set[str] = set()
        args = call_args(call)
        if self.xf is not None:  # helper in another module that throws unless an allow-list check on its parameter holds
            for i in self.xf.strict_guard_params(call):
                if i < len(args):
                    pa = self._path(unwrap(args[i]))
                    if pa:
                        out.add(pa)
        for m in self._local_callees(call):
            params = self._params(m)
            body = m.child_by_field_name("body")
            if body is None or body.type != "statement_block":
                continue
            for n in iter_nodes(body, FUNCTION_LIKE):
                if n.type == "if_statement" and n.child_by_field_name("consequence") is not None and \
                        self._exits(n.child_by_field_name("consequence")):
                    cond = n.child_by_field_name("condition")
                    inner = self._allow_check_paths(cond) if cond is not None else set()
                    ctext = re.sub(r"\s+", "", node_text(cond, self.src)) if cond is not None else ""
                    if inner and ctext.startswith("(!"):
                        for i, prm in enumerate(params):
                            if prm.type == "identifier" and node_text(prm, self.src) in inner and i < len(args):
                                pa = self._path(unwrap(args[i]))
                                if pa:
                                    out.add(pa)
        return out

    def _compiled_validator(self, ident) -> bool:
        """`check` in `const check = ajv.compile(schema)`: a validator function whose schema bounds every string."""
        e = unwrap(ident)
        if e is None or e.type != "identifier":
            return False
        nm = node_text(e, self.src)
        for d in iter_nodes(self.root):
            if d.type == "variable_declarator" and node_text(d.child_by_field_name("name"), self.src) == nm:
                v = unwrap(d.child_by_field_name("value"))
                if v is not None and v.type == "call_expression" and callee(v, self.src)[1] in {"compile", "compileAsync"} and call_args(v):
                    sch = unwrap(call_args(v)[0])
                    if sch is not None and sch.type == "identifier":
                        for d2 in iter_nodes(self.root):
                            if d2.type == "variable_declarator" and node_text(d2.child_by_field_name("name"), self.src) == node_text(sch, self.src):
                                sch = unwrap(d2.child_by_field_name("value"))
                                break
                    txt = node_text(sch, self.src) if sch is not None else ""
                    return bool(re.search(r"\b(?:enum|pattern|const|format)\b", txt)) and \
                        not re.search(r"type['\"]?\s*:\s*['\"]string['\"](?![^{}]*\b(?:enum|pattern|const|format)\b)", txt)
        return False

    RESOLVERS = {"resolve", "join", "normalize", "realpath", "realpathSync"}

    def _resolved_before(self, scope, name: str, before: int) -> bool:
        """`name` holds a resolved path: its latest assignment before `before` in this function is path.resolve / join / normalize / realpath."""
        key = (scope.id, "resolved-vars")
        table = self._summaries.get(key)
        if table is None:
            table = {}
            for d in iter_nodes(scope.child_by_field_name("body") or scope, FUNCTION_LIKE):
                nm, val = None, None
                if d.type == "variable_declarator":
                    nm, val = d.child_by_field_name("name"), d.child_by_field_name("value")
                elif d.type == "assignment_expression":
                    nm, val = d.child_by_field_name("left"), d.child_by_field_name("right")
                if nm is None or val is None or nm.type != "identifier":
                    continue
                v = unwrap(val)
                if v is not None and v.type == "await_expression" and v.named_children:
                    v = unwrap(v.named_children[0])
                ok = False
                if v is not None and v.type == "call_expression":
                    rcv, fname = callee(v, self.src)
                    ok = fname in self.RESOLVERS and bool(re.search(r"(?i)path|posix|win32|fs|promises|fsp", rcv or "")) and (rcv != "" or fname in {"resolve", "join", "normalize"})
                table.setdefault(node_text(nm, self.src), []).append((d.start_byte, ok))
            self._summaries[key] = table
        last = None
        for pos, ok in table.get(name, []):
            if pos < before:
                last = ok
        return bool(last)

    def _sep_suffixed(self, arg) -> bool:
        """The argument of startsWith is a base followed by a path separator (`root + path.sep`, `${root}/`, a const ending in a slash)."""
        a = unwrap(arg)
        if a is None:
            return False
        txt = re.sub(r"\s+", "", node_text(a, self.src))
        if a.type == "string":
            return node_text(a, self.src).rstrip("'\"`").endswith(("/", "\\"))
        if a.type in {"binary_expression", "template_string"}:
            tail = txt.rstrip("'\"`}")  # `${root}${path.sep}`, root + '/', root + path.sep
            return tail.endswith(("path.sep", "sep", "/", "\\\\"))
        if a.type == "identifier":
            fn = a.parent
            while fn is not None and fn.type not in FUNCTION_LIKE:
                fn = fn.parent
            want = node_text(a, self.src)
            # the declaration in this function first, else a module-level one (never another function's local of the same name)
            for scope, skip in ((fn, frozenset()), (self.root, FUNCTION_LIKE)):
                if scope is None:
                    continue
                for d in iter_nodes(scope, skip):
                    if d.type == "variable_declarator" and d.child_by_field_name("name") is not None and \
                            node_text(d.child_by_field_name("name"), self.src) == want:
                        v = unwrap(d.child_by_field_name("value"))
                        if v is None or v.type == "identifier":
                            return False
                        return self._sep_suffixed(v)
        return False

    def _contain_paths(self, scope, cond, depth: int = 0) -> set[str]:
        """Paths (variables holding a resolved path) that `cond` tests for containment in a base directory: `p.startsWith(base + path.sep)`,
        or `rel.startsWith('..')` for `rel = path.relative(base, p)`, directly or through a same-file helper (bool / throws)."""
        out: set[str] = set()
        if "startsWith" not in self.text:
            return out  # every containment form tests a prefix, directly or inside a helper of this file
        helpers = self._summaries.get("startswith-helpers")
        if helpers is None:
            helpers = {self._fn_label(f) for f in iter_nodes(self.root) if f.type in FUNCTION_LIKE and "startsWith" in node_text(f, self.src)}
            self._summaries["startswith-helpers"] = helpers
        for c in iter_nodes(cond):
            if c.type != "call_expression":
                continue
            fn = c.child_by_field_name("function")
            args = call_args(c)
            if fn is not None and fn.type == "member_expression" and args:
                prop = node_text(fn.child_by_field_name("property"), self.src)
                obj = unwrap(fn.child_by_field_name("object"))
                if prop == "startsWith" and obj is not None and obj.type == "identifier":
                    nm = node_text(obj, self.src)
                    a0 = unwrap(args[0])
                    if a0 is not None and a0.type == "string" and node_text(a0, self.src).strip("'\"`") in {"..", "."}:
                        for p2, x, inline in self._relative_vars(scope, nm, c.start_byte):
                            if inline or self._resolved_before(scope, x, cond.start_byte):
                                out.add(x)
                        if self._resolved_before(scope, nm, cond.start_byte):
                            out.add(nm)  # a normalised / resolved path that must not start with `..`
                    elif self._sep_suffixed(args[0]) and (self._resolved_before(scope, nm, cond.start_byte) or
                                                          self._is_param(scope, nm)):
                        out.add(nm)
            elif depth < 2 and fn is not None and fn.type == "identifier" and node_text(fn, self.src) in helpers:
                for m in self._local_callees(c):
                    params = self._params(m)
                    body = m.child_by_field_name("body")
                    if body is None:
                        continue
                    exprs = [body] if body.type != "statement_block" else [
                        r for r in iter_nodes(body, FUNCTION_LIKE) if r.type in {"return_statement", "if_statement"}]
                    for e in exprs:
                        inner = self._contain_paths(m, e, depth + 1)
                        for i, prm in enumerate(params):
                            if prm.type == "identifier" and node_text(prm, self.src) in inner and i < len(args):
                                pa = self._path(unwrap(args[i]))
                                if pa and self._resolved_before(scope, pa, cond.start_byte):
                                    out.add(pa)
        return out

    def _is_param(self, scope, name: str) -> bool:
        return any(prm.type == "identifier" and node_text(prm, self.src) == name for prm in self._params(scope))

    def _relative_vars(self, scope, rel: str, before: int):
        """[(rel, X, inline)] when `rel = path.relative(base, X)` is declared in this function; `inline` when the call resolves X
        itself (`path.relative(resolve(base), resolve(X))`), so X needs no earlier resolve."""
        out = []
        for d in iter_nodes(scope.child_by_field_name("body") or scope, FUNCTION_LIKE):
            if d.type == "variable_declarator" and d.start_byte < before and d.child_by_field_name("name") is not None and \
                    node_text(d.child_by_field_name("name"), self.src) == rel:
                v = unwrap(d.child_by_field_name("value"))
                if v is not None and v.type == "call_expression" and callee(v, self.src)[1] == "relative" and len(call_args(v)) >= 2:
                    x = unwrap(call_args(v)[1])
                    if x is not None and x.type == "identifier":
                        out.append((rel, node_text(x, self.src), False))
                    elif x is not None and x.type == "call_expression" and len(call_args(x)) == 1:
                        rcv, fname = callee(x, self.src)
                        inner = unwrap(call_args(x)[0])
                        if fname in {"resolve", "normalize"} and inner is not None and inner.type == "identifier" and                                 re.search(r"(?i)^(?:|path|posix|win32|nodePath)$", rcv or ""):
                            out.append((rel, node_text(inner, self.src), True))
        return out

    CHECK_TOKEN = rb"\.(?:includes|has|hasOwnProperty|test|startsWith)\(|\b(?:validate|assert|ensure|check|guard)"

    def _check_gate(self):
        """Bytes pattern that every function with a structural check matches: the check tokens, a call of a same-file function that holds
        one (transitively), or a call of a compiled validator. Built once per file."""
        gate = self._summaries.get("check-gate")
        if gate is None and os.environ.get("VETGATE_NO_PREFILTER"):
            gate = self._summaries["check-gate"] = re.compile(b"")  # test hook: no function is skipped
        if gate is None:
            base = re.compile(self.CHECK_TOKEN, re.I)
            helpers: set[str] = set()
            fns = [(self._fn_label(f), self.src[f.start_byte:f.end_byte]) for f in iter_nodes(self.root)
                   if f.type in FUNCTION_LIKE and self._fn_label(f)]
            for _ in range(3):
                call_re = re.compile(rb"\b(?:" + b"|".join(re.escape(h.encode()) for h in helpers) + rb")\s*\(") if helpers else None
                grew = False
                for nm, txt in fns:
                    if nm not in helpers and (base.search(txt) or (call_re is not None and call_re.search(txt))):
                        helpers.add(nm)
                        grew = True
                if not grew:
                    break
            compiled = {node_text(d.child_by_field_name("name"), self.src) for d in iter_nodes(self.root)
                        if d.type == "variable_declarator" and d.child_by_field_name("name") is not None and d.child_by_field_name("value") is not None
                        and ".compile(" in node_text(d.child_by_field_name("value"), self.src)}
            names = sorted({h for h in helpers | compiled if h})
            pat = self.CHECK_TOKEN + (rb"|\b(?:" + b"|".join(re.escape(h.encode()) for h in names) + rb")\s*\(" if names else b"")
            if self.xf is not None:  # calls into other project files may reach a validator there
                rel = [k for k, (spec, imported) in self.xf.imports.items() if spec[:1] in {".", "/", "~"} or spec.startswith("@/")]
                whole = [k for k in rel if self.xf.imports[k][1] in {"module", "*"}]
                single = [k for k in rel if k not in whole]
                if single:
                    pat += rb"|\b(?:" + b"|".join(re.escape(h.encode()) for h in single) + rb")\s*\("
                if whole:
                    pat += rb"|\b(?:" + b"|".join(re.escape(h.encode()) for h in whole) + rb")\.\w+\s*\("
            gate = self._summaries["check-gate"] = re.compile(pat, re.I)
        return gate

    def _allow_checks(self, scope) -> list:
        """The structural checks of a function, built once: (statement, condition or None, paths it validates, kinds or None for every kind)."""
        key = (scope.id, "allowchecks")
        cached = self._summaries.get(key)
        if cached is not None:
            return cached
        out = []
        self._summaries[key] = out
        if not self._check_gate().search(self.src[scope.start_byte:scope.end_byte]):
            return out  # nothing in this function can be a structural check (superset of every form _allow_checks recognises)
        body = scope.child_by_field_name("body") or scope
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n.type == "expression_statement" and n.named_children:
                call = unwrap(n.named_children[0])
                if call is not None and call.type == "await_expression" and call.named_children:
                    call = unwrap(call.named_children[0])
                if call is not None and call.type == "call_expression":
                    paths = self._assert_helper_paths(call)
                    if paths:
                        out.append((n, None, paths, None))
                    cp = self._contain_assert_paths(scope, call)
                    if cp:
                        out.append((n, None, cp, frozenset({"path"})))
                continue
            if n.type not in {"if_statement", "while_statement"}:
                continue
            cond = n.child_by_field_name("condition")
            if cond is None:
                continue
            paths = self._allow_check_paths(cond)
            if paths:
                out.append((n, cond, paths, None))
            hp = self._host_check_paths(cond)
            if hp:
                out.append((n, cond, hp, HOST_CHECK_KINDS))
            cp = self._contain_paths(scope, cond)
            if cp:
                out.append((n, cond, cp, frozenset({"path"})))
        return out

    def _contain_assert_paths(self, scope, call) -> set[str]:
        """`assertInside(abs)`: a same-file helper that throws / exits unless a containment check on its parameter holds."""
        out: set[str] = set()
        if "startsWith" not in self.text:
            return out
        args = call_args(call)
        for m in self._local_callees(call):
            params = self._params(m)
            body = m.child_by_field_name("body")
            if body is None or body.type != "statement_block":
                continue
            for n in iter_nodes(body, FUNCTION_LIKE):
                if n.type == "if_statement" and n.child_by_field_name("consequence") is not None and self._exits(n.child_by_field_name("consequence")):
                    cond = n.child_by_field_name("condition")
                    inner = self._contain_paths(m, cond) if cond is not None else set()
                    if inner and re.sub(r"\s+", "", node_text(cond, self.src)).startswith("(!"):
                        for i, prm in enumerate(params):
                            if prm.type == "identifier" and node_text(prm, self.src) in inner and i < len(args):
                                pa = self._path(unwrap(args[i]))
                                if pa and self._resolved_before(scope, pa, call.start_byte):
                                    out.add(pa)
        return out

    def allowlist_guard_paths(self, scope, at, by_kind: bool = False):
        """Paths protected at `at` by an enclosing / early-exit allow-list check (`if (!ALLOWED.includes(x)) return;`).
        Containment checks protect path sinks only: with `by_kind` the result is (every-kind paths, path-only paths)."""
        sink = ACTIVE_SINK["kind"]
        key = (scope.id, at.id, by_kind, None if by_kind else sink)
        if key in self._guard_cache:
            return self._guard_cache[key]
        every: set[str] = set()
        only_path: set[str] = set()
        self._guard_cache[key] = (every, only_path) if by_kind else every
        for n, cond, paths, kinds in self._allow_checks(scope):
            if cond is None:
                if n.end_byte > at.start_byte:
                    continue
            else:
                if n.start_byte > at.start_byte or (cond.start_byte <= at.start_byte and at.end_byte <= cond.end_byte):
                    continue  # a check does not protect the very expression that performs it (ReDoS in the validating regex)
                if not self.guard_applies(n, cond, at):
                    continue
            if kinds is None:
                every |= paths
            elif "path" in kinds:
                only_path |= paths
            elif not by_kind and sink in kinds:
                # a host allow-list protects outbound requests / redirects read at this sink only; the by-kind form feeds
                # sink-independent taint maps and summaries, so it never carries this
                every |= paths
        parent = self.scope_of(scope)
        if parent is not None and scope.type in {"arrow_function", "function_expression", "function", "function_declaration"}:
            pe, pp = self.allowlist_guard_paths(parent, scope, True)  # a closure sees the checks that came before it was created
            every |= pe
            only_path |= pp
        res = (every, only_path) if by_kind else (every | (only_path if sink == "path" else set()))
        self._guard_cache[key] = res
        return res

    def expr_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        return self.kind_filter(self._expr_taint(expr, taint, aliases))

    def _expr_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        expr = unwrap(expr)
        if expr is None:
            return None
        t = expr.type
        if t in LITERAL_NODES:
            return None
        if t in {"identifier", "shorthand_property_identifier"}:
            nm = node_text(expr, self.src)
            return None if nm in self._blocked or nm in self._blocked_paths else (taint.get(nm) or None)
        if t == "this":
            return taint.get("this") or None
        if t in {"member_expression", "subscript_expression"}:
            if self._blocked_paths:
                bp = self._path(expr)
                if bp and any(bp == b or bp.startswith(b + ".") for b in self._blocked_paths):
                    return None
            prop = expr.child_by_field_name("property")
            if t == "member_expression" and prop is not None and node_text(prop, self.src) in UPLOAD_SERVER_PROPS:
                # multer / express-fileupload store uploads at a server-generated path; only the client names
                # (originalname, name, filename of the form field) are attacker-controlled
                up = self.expr_taint(expr.child_by_field_name("object"), taint, aliases)
                if up and UPLOAD_ORIGIN_RE.search(up):
                    return None
                if up and "@@P" in up and node_text(prop, self.src) in {"path", "destination"}:
                    # a parameter being probed for cross-file flows: if the caller turns out to pass an uploaded file,
                    # this server-made path is not attacker data (the caller's origin decides, see xfile.sink_findings)
                    if self.upload_path_clean:
                        return None
                    fp0 = self._path(expr)
                    own = taint.get(fp0) if fp0 else None  # the field has a marker of its own: keep that one (it names the field)
                    return add_safe_kinds(own or up, {UPLOAD_PATH_MARK})
            if t == "member_expression" and prop is not None and node_text(prop, self.src) in {"filepath", "tempFilePath", "newFilename"}:
                return None  # formidable / express-fileupload name the temporary file themselves
            if t == "member_expression" and prop is not None and prop.type == "property_identifier":
                g = self._getter_for(expr)
                if g is not None:  # `locator.location` where `get location()` is a same-file getter: its return value
                    w, _ = self._call_result(g, expr, taint, aliases, self._cur_mode)
                    if w:
                        return w
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            if "#rand" in aliases and t == "subscript_expression":
                idx_hit = self.expr_taint(expr.child_by_field_name("index"), taint, aliases)
                if idx_hit:
                    return idx_hit  # ALPHABET[index]: the picked character depends on the random index
            fp = self._path(expr)
            if fp:
                if fp.split(".")[0] in self._blocked:
                    return None
                found, hit = self._lookup(taint, fp)
                if found and (hit is None or fp in taint):
                    return hit
            if prop is not None and node_text(prop, self.src) in NON_PROPAGATING:
                return None
            obj = expr.child_by_field_name("object")
            if t == "member_expression" and prop is not None and obj is not None and self.class_state:
                uo = unwrap(obj)
                if uo is not None and uo.type in {"identifier", "member_expression", "call_expression", "new_expression"}:
                    cls = self._class_of(uo, self.scope_of(expr))  # `attempt.payload` where `attempt` is a PaymentAttempt: its shared state
                    if cls is not None:
                        st = self.class_state.get((cls.id, self._cur_mode), {})
                        pn = "this." + node_text(prop, self.src)
                        if st.get(pn):
                            return st[pn]
            return self.expr_taint(obj, taint, aliases) if obj is not None else None
        if t in {"call_expression", "new_expression"}:
            fn0 = expr.child_by_field_name("function")
            a0 = call_args(expr)
            if fn0 is not None and fn0.type == "member_expression" and                     node_text(fn0.child_by_field_name("property"), self.src) in {"replace", "replaceAll"} and len(a0) == 2 and                     a0[0].type == "regex" and WHITELIST_STRIP_RE.match(re.sub(r"\s+", "", node_text(a0[0], self.src))) and                     unwrap(a0[1]) is not None and unwrap(a0[1]).type == "string" and                     node_text(unwrap(a0[1]), self.src).strip("'\"`") == "":
                return None  # .replace(/[^a-z0-9_-]/g, ''): only characters of a safe alphabet survive
            if t == "call_expression" and fn0 is not None and fn0.type == "member_expression" and a0 and \
                    node_text(fn0.child_by_field_name("property"), self.src) in {"map", "flatMap"}:
                cbr = self._callback_result(a0[0], fn0.child_by_field_name("object"), taint, aliases)
                if cbr is not False:
                    return cbr
            if t == "call_expression" and self._schema_call_clean(expr):
                return None
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            recv, name = callee(expr, self.src)
            if t == "call_expression" and (name == "format" or recv.endswith("format")) and b"pg-format" in self.src:
                pf = self._pg_format(expr, recv, name, taint, aliases)
                if pf is not _NO_PGF:
                    return pf
            if name in {"decodeURIComponent", "decodeURI", "unescape"} and len(call_args(expr)) == 1:
                inner = unwrap(call_args(expr)[0])
                if inner is not None and inner.type == "call_expression" and callee(inner, self.src)[1] in {
                        "encodeURIComponent", "encodeURI", "escape"} and call_args(inner):
                    return self.expr_taint(call_args(inner)[0], taint, aliases)  # decode(encode(x)) is x again
            if not (self.xf is not None and self.xf.resolves(expr)) and (
                    name in SANITIZERS or recv.split(".")[-1] in {"validator", "DOMPurify", "xss", "sanitizeHtml"} or (
                    SANITIZER_NAME_RE.match(name or "") and not self._local_callees(expr))):
                # a same-file `sanitizeX` / `validateX` is judged by its body (helper summary), not by its name
                kinds = sanitizer_kinds(name or "", recv)
                if kinds is None:
                    return None  # cleans for every kind of sink (type coercion, validation, a generic sanitizer)
                a_in = call_args(expr)
                fn_in = expr.child_by_field_name("function")
                inner_src = a_in[0] if a_in else (fn_in.child_by_field_name("object") if fn_in is not None and fn_in.type == "member_expression" else None)
                base = self.expr_taint(inner_src, taint, aliases) if inner_src is not None else None
                return add_safe_kinds(base, kinds)
            if name == "join" and call_args(expr) and node_text(call_args(expr)[0], self.src).strip("'\"`") in {"/", "\\"} \
                    and expr.parent is not None and expr.parent.type == "arguments" and expr.parent.parent is not None:
                outer = expr.parent.parent
                oargs = call_args(outer)
                if outer.type == "call_expression" and callee(outer, self.src)[1] == "join" and len(oargs) >= 2 \
                        and oargs[0].id != expr.id:
                    return None  # path.join(base, path.join('/', p)): the inner join roots p, so ../ cannot climb out of base
            fn = expr.child_by_field_name("function")
            args = call_args(expr)
            if fn is not None and fn.type == "member_expression" and name in {"map", "flatMap"} and args:
                cbr = self._callback_result(args[0], fn.child_by_field_name("object"), taint, aliases)
                if cbr is not False:
                    return cbr
            if fn is not None and fn.type == "member_expression":
                hit = self.expr_taint(fn.child_by_field_name("object"), taint, aliases)
                if hit and name not in {"test", "includes", "startsWith", "endsWith", "has", "indexOf", "match"}:
                    return hit
            if "#rand" in aliases and (name in {"floor", "ceil", "round", "trunc", "abs", "min", "max", "pow", "sqrt"} or
                                       (fn is not None and fn.type == "member_expression")):
                for a in args:  # Math.floor(r * n), alphabet.charAt(i), digits.at(i): the result is derived from r
                    hit = self.expr_taint(a, taint, aliases)
                    if hit:
                        return hit
            if name in self.SCHEMA_PARSE and fn is not None and fn.type == "member_expression" and args and \
                    self._schema_decl(fn.child_by_field_name("object")) is not None:
                hit = self.expr_taint(args[0], taint, aliases)  # an unconstrained schema only checks shape, not content
                if hit:
                    decl = self._schema_decl(fn.child_by_field_name("object"))
                    if self._closed_object_schema(decl) and "(allow-listed keys)" not in hit:
                        hit += " (allow-listed keys)"  # z.object({...}) drops unknown keys: only the declared fields survive the parse
                    return hit
            if recv == "Array" and name == "from" and len(args) >= 2:
                cbr = self._callback_result(args[1], args[0], taint, aliases)  # Array.from({ length: n }, pickChar)
                if cbr:
                    return cbr
            if (t == "new_expression" and name in {"Set", "Map", "URLSearchParams", "Array", "Uint8Array", "Buffer"}) or \
                    (recv in {"Object", "Array", "Buffer", "JSON"} and name in {
                        "from", "of", "entries", "values", "keys", "fromEntries", "assign", "concat", "stringify", "parse"}):
                for a in args:
                    hit = self.expr_taint(a, taint, aliases)
                    if hit:
                        return hit
            if name in STRING_BUILDERS or (t == "new_expression" and name in {"URL", "String"}) or \
                    (name == "parse" and PARSE_RECV_RE.search(recv)) or \
                    (name == "exec" and _is_regex_receiver(fn)):  # url.parse(req.url, true), /#(.*)/.exec(location.href)
                for a in args:
                    hit = self.expr_taint(a, taint, aliases)
                    if hit:
                        return hit
            callees = self._local_callees(expr)
            if callees and all(self._is_escape_helper(m) for m in callees):
                kinds = None
                for m in callees:
                    k = self._escape_helper_kinds(m)
                    if k is None:
                        kinds = None
                        break
                    kinds = k if kinds is None else (kinds & k)
                if kinds is None or not args:
                    return None
                return add_safe_kinds(self.expr_taint(args[0], taint, aliases), kinds)
            cur = self._cur_mode
            if not callees and self.xf is not None and t == "call_expression" and cur in {"any", "leading"}:
                fv = self.xf.call_value(self, expr, taint, aliases, cur)
                if fv is not None:
                    return fv[0]
            for m in callees if cur == "any" else []:
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.expr_taint(args[i], taint, aliases)
                        if hit:
                            return f"{hit} -> returned by {name}()"
                src_hit = self.returns_source(m)
                if src_hit:
                    return f"{src_hit} -> returned by {name}()"
            for m in callees:
                w, _ = self._call_result(m, expr, taint, aliases, cur)
                if w:
                    return w
            return None
        if t == "template_string":
            for c in expr.children:
                if c.type == "template_substitution":
                    hit = self.expr_taint(_subst_expr(c), taint, aliases)
                    if hit:
                        return hit
            return None
        if t == "binary_expression":
            op = node_text(expr.child_by_field_name("operator"), self.src)
            # JS logical operators return an operand, not a boolean: `req.body.email || ''` is the request value.
            if op in {"||", "??"}:
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.expr_taint(side, taint, aliases) if side is not None else None
                    if hit:
                        return hit
                return None
            if op == "&&":
                right = expr.child_by_field_name("right")
                return self.expr_taint(right, taint, aliases) if right is not None else None
            if op in COMPARISON_OPS:
                return None
        if t == "unary_expression":
            return None
        if t == "ternary_expression":
            cons = expr.child_by_field_name("consequence")
            if cons is not None and self._allowlist_pick(expr.child_by_field_name("condition"), cons):
                cons = None  # ['jpg', 'png'].includes(x) ? x : 'jpg' only yields a listed literal
            elif cons is not None and self._validator_pick(expr.child_by_field_name("condition"), cons):
                cons = None  # isValid(x) ? x : fallback: the value is only picked when the check accepts it
            for b in (cons, expr.child_by_field_name("alternative")):
                hit = self.expr_taint(b, taint, aliases) if b is not None else None
                if hit:
                    return hit
            return None
        if t in FUNCTION_LIKE or t == "object":
            return None
        for c in expr.children:
            if c.is_named:
                hit = self.expr_taint(c, taint, aliases)
                if hit:
                    return hit
        return None

    def _pg_format(self, expr, recv: str, name: str, taint: dict, aliases: set[str]):
        """pg-format `format('... %I ... %L ... %s', a, b, c)`: %I (identifier) and %L (literal) escape their argument for
        SQL, %s splices it raw. Only a call bound to the pg-format module whose format string is a plain literal is
        judged here; anything else (a computed format string, withArray, an unknown directive) keeps the generic reading."""
        ns, funcs = module_bindings(self.root, self.src, {"pg-format"})
        bound = ns | funcs
        if not ((not recv and name in bound) or (recv in bound and name in {"format", "default"})):
            return _NO_PGF
        args = call_args(expr)
        fmt = unwrap(args[0]) if args else None
        if fmt is None or fmt.type not in {"string", "template_string"} or any(
                c.type == "template_substitution" for c in fmt.children):
            return _NO_PGF
        text = node_text(fmt, self.src)[1:-1]
        kinds: dict[int, str] = {}
        nxt = 0
        for m in re.finditer(r"%(?:(\d+)\$)?([%A-Za-z])", text):
            if m.group(2) == "%":
                continue
            if m.group(2) not in {"I", "L", "s"}:
                return _NO_PGF
            i = int(m.group(1)) - 1 if m.group(1) else nxt
            if not m.group(1):
                nxt += 1
            if kinds.get(i) != "s":
                kinds[i] = m.group(2)
        raw, escaped = None, None
        for i, a in enumerate(args[1:]):
            hit = self.expr_taint(a, taint, aliases)
            if not hit:
                continue
            if kinds.get(i) in {"I", "L"}:
                escaped = escaped or add_safe_kinds(hit, {"sql"})
            else:
                raw = raw or hit
        return raw or escaped

    def _callback_result(self, cb, recv_node, taint: dict, aliases: set[str]):
        """Taint of what `recv.map(cb)` returns when `cb` is an inline function or a local function name: the
        elements go through the callback, so a callback that returns a clean value (Number(x), a literal) cleans them.
        False when the callback is not resolvable (the caller falls back to the receiver's taint)."""
        fnode = unwrap(cb)
        if fnode is None:
            return False
        if fnode.type == "identifier":
            cands = self.functions.get(node_text(fnode, self.src), [])
            fnode = cands[0] if len(cands) == 1 else None
        if fnode is None or fnode.type not in {"arrow_function", "function_expression", "function", "function_declaration"}:
            return False
        busy = self.__dict__.setdefault("_cb_busy", set())
        if fnode.id in busy:
            return False  # a recursive callback (tree walk: `node.children.map(walk)` inside walk)
        busy.add(fnode.id)
        try:
            return self._callback_result_inner(fnode, recv_node, taint, aliases)
        finally:
            busy.discard(fnode.id)

    def _callback_result_inner(self, fnode, recv_node, taint: dict, aliases: set[str]):
        origin = self.expr_taint(recv_node, taint, aliases) if recv_node is not None else None
        params = self._params(fnode)
        inner = dict(self.tainted(fnode, self._cur_mode))
        if origin and params:
            self._bind_pattern(params[0], origin, {}, inner)
        body = fnode.child_by_field_name("body")
        rets = [body] if body is not None and body.type != "statement_block" else \
            [r.named_children[0] for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement" and r.named_children]
        for r in rets:
            with self._guarded(fnode, r):  # a callback that throws unless the value is on a list returns only listed values
                hit = self.expr_taint(r, inner, aliases)
            if hit:
                return hit
        return None

    VALIDATOR_CALL_RE = re.compile(r"^is(?:Valid|Safe|Allowed|Trusted|Permitted|Inside|Within|Contained)\w*$")

    def _validator_pick(self, cond, value) -> bool:
        """cond is a plain call of a validator-style predicate (`isValid*`, `isSafe*`, `is*Within`, `is*Contained*`, ...) taking
        `value` (the picked variable or member path) as an argument: `isContainedWithin(root, p) ? p : undefined`."""
        c = unwrap(cond)
        v = unwrap(value)
        if c is None or v is None or c.type != "call_expression" or v.type not in {"identifier", "member_expression"}:
            return False
        _, name = callee(c, self.src)
        if not name or not self.VALIDATOR_CALL_RE.match(name):
            return False
        want = re.sub(r"\s+", "", node_text(v, self.src))
        return any(re.sub(r"\s+", "", node_text(unwrap(a), self.src)) == want for a in call_args(c) if unwrap(a) is not None)

    def _fixed_key_map(self, node, depth: int = 0) -> bool:
        """A const object literal (optionally `Object.freeze(...)`d, or a const bound once to one) whose keys are written out:
        no spread, no computed key. Only its KEYS matter to a membership test."""
        o = unwrap(node)
        if o is None or depth > 3:
            return False
        if o.type == "call_expression" and callee(o, self.src) == ("Object", "freeze") and call_args(o):
            return self._fixed_key_map(call_args(o)[0], depth + 1)
        if o.type == "object":
            return bool(o.named_children) and all(
                c.type in {"pair", "shorthand_property_identifier", "method_definition"} and (
                    c.type != "pair" or c.child_by_field_name("key").type in {"property_identifier", "string", "number"})
                for c in o.named_children)
        if o.type == "identifier":
            nm = node_text(o, self.src)
            for d in iter_nodes(self.root):
                if d.type == "variable_declarator" and node_text(d.child_by_field_name("name"), self.src) == nm and                         d.parent is not None and d.parent.type == "lexical_declaration" and                         d.parent.children and node_text(d.parent.children[0], self.src) == "const":
                    return self._fixed_key_map(d.child_by_field_name("value"), depth + 1)
        return False

    def _map_membership_pick(self, cond, value) -> bool:
        """cond tests that `value` is a key of a fixed const object: `Object.prototype.hasOwnProperty.call(M, v)`,
        `M.hasOwnProperty(v)`, `Object.hasOwn(M, v)`, `v in M` (or an `&&` chain holding one of them)."""
        c, v = unwrap(cond), unwrap(value)
        if c is None or v is None:
            return False
        want = re.sub(r"\s+", "", node_text(v, self.src))
        if c.type == "binary_expression":
            op = node_text(c.child_by_field_name("operator"), self.src)
            if op == "&&":
                return any(self._map_membership_pick(c.child_by_field_name(k), value) for k in ("left", "right"))
            if op == "in":
                return re.sub(r"\s+", "", node_text(c.child_by_field_name("left"), self.src)) == want and                     self._fixed_key_map(c.child_by_field_name("right"))
            return False
        if c.type != "call_expression":
            return False
        recv, name = callee(c, self.src)
        args = call_args(c)
        norm = lambda n: re.sub(r"\s+", "", node_text(unwrap(n), self.src))  # noqa: E731
        if name == "call" and recv.endswith("hasOwnProperty") and len(args) == 2:
            return self._fixed_key_map(args[0]) and norm(args[1]) == want
        if (recv, name) == ("Object", "hasOwn") and len(args) == 2:
            return self._fixed_key_map(args[0]) and norm(args[1]) == want
        if name == "hasOwnProperty" and len(args) == 1:
            fn = c.child_by_field_name("function")
            obj = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
            return obj is not None and self._fixed_key_map(obj) and norm(args[0]) == want
        return False

    def _allowlist_pick(self, cond, value) -> bool:
        """cond is `[<string literals>].includes(E)` (or a Set literal .has(E)) and value is the same E."""
        if self._map_membership_pick(cond, value):
            return True
        cond = unwrap(cond)
        if cond is None or cond.type != "call_expression":
            return False
        fn = cond.child_by_field_name("function")
        args = call_args(cond)
        if fn is not None and fn.type == "identifier":
            # isListed(x) ? x : '/': a same-file helper (or compiled validator) whose own result is a fixed-list / anchored test of x.
            # Only the positive form: `!isListed(x) ? x : '/'` is not a call and never gets here.
            vp = self._path(unwrap(value))
            if not vp or vp not in self._allow_check_paths(cond):
                return False
            for m in self._local_callees(cond):  # `return !LIST.includes(x)` (isBlocked) is a deny test: not a pick
                body = m.child_by_field_name("body")
                if body is None:
                    continue
                rets = [body] if body.type != "statement_block" else [
                    r.named_children[0] for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement" and r.named_children]
                if any(unwrap(r) is not None and unwrap(r).type == "unary_expression" for r in rets):
                    return False
            return True
        if fn is None or fn.type != "member_expression" or len(args) != 1:
            return False
        if node_text(fn.child_by_field_name("property"), self.src) not in {"includes", "has"}:
            return False
        obj = unwrap(fn.child_by_field_name("object"))
        if obj is not None and obj.type == "identifier" and re.match(r"^[A-Z][A-Z0-9_]*$", node_text(obj, self.src)):
            # CONSTANT = new Set([...]) / [...] / new Set(rows.map(...)): a fixed collection owned by the code
            nm = node_text(obj, self.src)
            for d in iter_nodes(self.root):
                if d.type == "variable_declarator" and d.parent is not None and d.parent.parent is not None and \
                        d.parent.parent.type == "program" and node_text(d.child_by_field_name("name"), self.src) == nm:
                    v = unwrap(d.child_by_field_name("value"))
                    if v is not None and (v.type == "array" or (v.type == "new_expression" and node_text(
                            v.child_by_field_name("constructor"), self.src) in {"Set", "Map"})):
                        return re.sub(r"\s+", "", node_text(args[0], self.src)) == \
                            re.sub(r"\s+", "", node_text(unwrap(value), self.src))
            return False
        if obj is not None and obj.type == "new_expression":
            obj = next((a for a in call_args(obj)), None)
        if obj is None or obj.type != "array" or not obj.named_children or \
                not all(c.type == "string" for c in obj.named_children):
            return False
        norm =lambda n: re.sub(r"\s+", "", node_text(n, self.src))  # noqa: E731
        return norm(args[0]) == norm(unwrap(value))

    def _relative_path_check(self, cond, value) -> bool:
        """`cond` requires `value` to start with a single '/' (a path on this site): X.startsWith('/') together with !X.startsWith('//')
        (or a check that the second character is not '/' or '\')."""
        vp = self._path(value)
        if not vp:
            return False
        starts, blocks_double = False, False
        for c in iter_nodes(cond):
            if c.type != "call_expression":
                continue
            recv, name = callee(c, self.src)
            args = call_args(c)
            if recv != vp or not args or args[0].type != "string":
                continue
            lit = node_text(args[0], self.src).strip("'\"`")
            if name == "startsWith" and lit == "/":
                starts = True
            elif name == "startsWith" and lit in {"//", "/\\"}:
                blocks_double = True
        return starts and blocks_double

    def leading_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        return self.kind_filter(self._leading_taint(expr, taint, aliases))

    def _leading_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        """Origin if request data controls the start of the value (URL scheme/host)."""
        expr = unwrap(expr)
        if expr is None:
            return None
        t = expr.type
        if t in {"identifier", "member_expression", "subscript_expression", "call_expression"} and \
                re.match(r"^(?:(?:req|request|ctx)\.(?:originalUrl|url|path|baseUrl)|(?:window\.|document\.)?location\.(?:href|pathname|origin)|document\.URL)\b", node_text(expr, self.src)):
            return None  # path of this server's own request: same origin
        if t == "member_expression":  # new URL(a, b).href follows the URL's origin; .pathname/.search never do
            obj, prop = unwrap(expr.child_by_field_name("object")), expr.child_by_field_name("property")
            if obj is not None and obj.type == "new_expression" and callee(obj, self.src)[1] == "URL" and prop is not None:
                p = node_text(prop, self.src)
                return self.leading_taint(obj, taint, aliases) if p in {"href", "origin", "host", "hostname"} else None
        if t in {"identifier", "member_expression", "subscript_expression"}:
            return self.expr_taint(expr, taint, aliases)
        if t == "template_string":
            for c in expr.children:
                if c.type == "template_substitution":
                    return self.expr_taint(_subst_expr(c), taint, aliases)
                if c.type == "string_fragment" and node_text(c, self.src).strip():
                    return None
            return None
        if t == "binary_expression":
            op = node_text(expr.child_by_field_name("operator"), self.src)
            if op == "+":
                return self.leading_taint(expr.child_by_field_name("left"), taint, aliases)
            if op in {"||", "??"}:
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.leading_taint(side, taint, aliases)
                    if hit:
                        return hit
            return None
        if t == "ternary_expression":
            cond = expr.child_by_field_name("condition")
            for b in (expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")):
                if b is not None and b == expr.child_by_field_name("consequence") and cond is not None and (
                        self._relative_path_check(cond, b) or self._allowlist_pick(cond, b)):
                    continue  # `p.startsWith('/') && !p.startsWith('//') ? p : '/'`
                hit = self.leading_taint(b, taint, aliases) if b is not None else None
                if hit:
                    return hit
            return None
        if t in {"new_expression", "call_expression"}:
            recv, name = callee(expr, self.src)
            args = call_args(expr)
            if name == "URL" and args:
                # new URL(path, base): an absolute path decides the origin; a relative literal path leaves it to base
                hit = self.leading_taint(args[0], taint, aliases)
                a0 = unwrap(args[0])
                if not hit and len(args) > 1 and a0 is not None and a0.type == "string" and \
                        not re.match(r"^['\"]\s*(?:[a-zA-Z][\w+.-]*:|//)", node_text(a0, self.src)):
                    hit = self.leading_taint(args[1], taint, aliases)
                return hit
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            fn = expr.child_by_field_name("function")
            if name in {"toString", "trim", "toLowerCase", "replace", "String", "decodeURIComponent", "decodeURI", "unescape", "normalize",
                        "trimStart", "toUpperCase", "toWellFormed", "valueOf"} and fn is not None:
                target = fn.child_by_field_name("object") if fn.type == "member_expression" else (args[0] if args else None)
                return self.leading_taint(target, taint, aliases) if target is not None else None
            for m in self.functions.get(name, []) if not recv else []:
                for i in self.returns_param(m, "leading"):
                    if i < len(args):
                        hit = self.leading_taint(args[i], taint, aliases)
                        if hit:
                            return f"{hit} -> returned by {name}()"
        return None

    def _guarded(self, m, ret):
        """Context manager: names validated by an early-exit check before `ret` are not tainted while it is evaluated."""
        analyzer = self

        class _Ctx:
            def __enter__(self_):
                self_.saved = analyzer._blocked
                if True:  # a return statement or the expression body of an arrow function
                    names = analyzer.guarded_names(m, RETURN_GUARDS[1:] if ACTIVE_SINK["kind"] == "path" else RETURN_GUARDS, at=ret)  # path: prefix tests are judged structurally
                    if names:
                        analyzer._blocked = set(analyzer._blocked) | names
                return self_

            def __exit__(self_, *a):
                analyzer._blocked = self_.saved
        return _Ctx()

    def _call_result(self, m, call, taint, aliases, mode):
        """(whole, fields) a same-file function returns for THIS call: its body is run with the parameters bound to
        the actual arguments (request data, tainted fields, the request object itself) and, for a method, the
        shared `this.x` state of its class."""
        if self._is_escape_helper(m):
            kinds = self._escape_helper_kinds(m)
            if kinds is None:
                return None, {}
            eargs = call_args(call)  # an escaper of one kind only cleans the sinks of that kind
            ew = self._value(eargs[0], taint, aliases, mode)[0] if eargs and mode not in {"const"} else None
            return (add_safe_kinds(ew, kinds) if ew else None), {}
        self._flowing += 1
        try:
            return self._call_result_inner(m, call, taint, aliases, mode)
        finally:
            self._flowing -= 1

    def _call_result_inner(self, m, call, taint, aliases, mode):
        args, params = call_args(call), self._params(m)
        bound = []
        for i, prm in enumerate(params):
            if i >= len(args) or args[i].type == "spread_element":
                break
            a = unwrap(args[i])
            w, f = self._value(args[i], taint, aliases, mode)
            alias = a is not None and a.type == "identifier" and node_text(a, self.src) in aliases
            if alias:
                f = {**{fld: f"HTTP request data '{node_text(a, self.src)}.{fld}'" for fld in REQ_FIELDS}, **f}
            if w or any(f.values()) or alias:
                bound.append((i, w, tuple(sorted(f.items())), alias))
        key = (m.id, mode, tuple(bound), ACTIVE_SINK["kind"] in {"ssrf", "redirect"}, ACTIVE_SINK["kind"] == "path")
        if key in self._call_cache:
            return self._call_cache[key]
        busy = ("call", m.id, mode)
        if busy in self._busy:
            return None, {}
        self._busy.add(busy)
        self._call_cache[key] = (None, {})
        try:
            body = m.child_by_field_name("body")
            if body is None:
                return None, {}
            parent = self.scope_of(m)
            inner = dict(self.tainted(parent, mode)) if parent is not None else {}
            inner.update(self._class_seed(m, mode))
            extra_alias = set()
            for i, w, f, alias in bound:
                self._bind_pattern(params[i], w, dict(f), inner)
                if alias and params[i].type == "identifier":
                    extra_alias.add(node_text(params[i], self.src))
            self._ctor_properties(m, inner)
            al = set(self.aliases_for(m, mode)) | extra_alias
            self._propagate(body, inner, mode, al)
            rets = self._summaries.get((m.id, "rets"))
            if rets is None:
                rets = self._summaries[(m.id, "rets")] = [body] if body.type != "statement_block" else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            vals = []
            for r in rets:
                val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                if val is not None:
                    held, held_path = self.allowlist_guard_paths(m, r, True) if mode in {"any", "leading"} else (set(), set())
                    rin = inner
                    if held_path:
                        rin = dict(inner)  # a path that passed a containment check before this return is clean for path sinks
                        for hp in held_path:
                            if rin.get(hp):
                                rin[hp] = add_safe_kinds(rin[hp], {"path"})
                    saved_bp = self._blocked_paths
                    self._blocked_paths = set(saved_bp) | held
                    try:
                        with self._guarded(m, r):
                            vals.append(self._value(val, rin, al, mode))
                    finally:
                        self._blocked_paths = saved_bp
            whole, fields = self._merge_values(vals)
            suffix = "" if mode == "const" else f" -> returned by {callee(call, self.src)[1] or 'constructor'}()"
            res = (whole + suffix if whole else None, {k: (v + suffix if v else v) for k, v in fields.items()})
            self._call_cache[key] = res
            return res
        finally:
            self._busy.discard(busy)

    def probe_function(self, m, bound, mode: str = "any"):
        """(whole, fields) the body of `m` returns when its parameters are bound as `bound` = [(index, whole, fields)].
        Same run as `_call_result_inner` without a call site and without caching: cross-file summaries (xfile.py) bind a
        parameter to a marker origin and read the markers back from the result."""
        body = m.child_by_field_name("body")
        if body is None:
            return None, {}
        busy = ("probe", m.id, mode)
        if busy in self._busy:
            return None, {}
        self._busy.add(busy)
        self._flowing += 1
        try:
            params = self._params(m)
            parent = self.scope_of(m)
            inner = dict(self.tainted(parent, mode)) if parent is not None else {}
            inner.update(self._class_seed(m, mode))
            for i, w, f in bound:
                if i < len(params):
                    self._bind_pattern(params[i], w, dict(f), inner)
            self._ctor_properties(m, inner)
            al = set(self.aliases_for(m, mode))
            self._propagate(body, inner, mode, al)
            rets = [body] if body.type != "statement_block" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            vals = []
            for r in rets:
                val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                if val is None:
                    continue
                held, held_path = self.allowlist_guard_paths(m, r, True) if mode in {"any", "leading"} else (set(), set())
                rin = inner
                if held_path:
                    rin = dict(inner)
                    for hp in held_path:
                        if rin.get(hp):
                            rin[hp] = add_safe_kinds(rin[hp], {"path"})
                saved_bp = self._blocked_paths
                self._blocked_paths = set(saved_bp) | held
                try:
                    with self._guarded(m, r):
                        vals.append(self._value(val, rin, al, mode))
                finally:
                    self._blocked_paths = saved_bp
            return self._merge_values(vals)
        finally:
            self._flowing -= 1
            self._busy.discard(busy)

    def returns_source(self, fn) -> str | None:
        """Origin when a same-file helper returns request / URL data on its own (no parameter involved)."""
        key = (fn.id, "source")
        if key in self._summaries:
            return self._summaries[key]
        if key in self._busy:
            return None
        self._busy.add(key)
        out = None
        body = fn.child_by_field_name("body")
        if body is not None:
            aliases = self.request_aliases(fn)
            taint: dict[str, str] = {}
            self._propagate(body, taint, "any", aliases)
            rets = [body] if body.type != "statement_block" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            for r in rets:
                val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                if val is not None:
                    with self._guarded(fn, r):
                        out = self.expr_taint(val, taint, aliases)
                if out:
                    break
        self._busy.discard(key)
        self._summaries[key] = out
        return out

    def returns_param(self, fn, mode: str = "any") -> set[int]:
        # the guards a callee's checks count as depend on the kind of sink being judged (a prefix test guards a log line, not a path):
        # the answer is kept per kind, so what was asked first does not decide it for every later sink
        key = (fn.id, mode, ACTIVE_SINK["kind"])
        if key in self._summaries:
            return self._summaries[key]
        if key in self._busy:
            return set()
        self._busy.add(key)
        out: set[int] = set()
        body = fn.child_by_field_name("body")
        params = self._params(fn)
        if body is not None:
            for i, prm in enumerate(params):
                if prm.type != "identifier":
                    continue
                taint = {node_text(prm, self.src): "#param"}
                self._propagate(body, taint, "any", set())
                rets = [body] if body.type not in {"statement_block"} else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                for r in rets:
                    val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                    check = self.leading_taint if mode == "leading" else self.expr_taint
                    if val is None:
                        continue
                    with self._guarded(fn, r):
                        hit = check(val, taint, set())
                    if hit:
                        out.add(i)
                        break
        self._busy.discard(key)
        self._summaries[key] = out
        return out

    def _exits(self, node) -> bool:
        """The branch leaves the function / loop (return, throw, break, continue, process.exit, a response call)."""
        for n in iter_nodes(node, FUNCTION_LIKE):
            if n.type in {"return_statement", "throw_statement", "break_statement", "continue_statement"}:
                return True
            if n.type == "call_expression":
                recv, name = callee(n, self.src)
                if name in {"next", "exit", "abort", "sendStatus", "redirect", "end", "send", "json", "status"} and                         (not recv or recv.split(".")[0] in {"res", "response", "reply", "ctx", "process"}):
                    return True
                if name == "throw" and recv.split(".")[0] in {"ctx", "context"}:
                    return True  # koa ctx.throw(400, ...) raises an HttpError
        return False

    def _neutral_scheme_tests(self, cond, ctext: str) -> str:
        """A regex literal that only detects a URL scheme (an anchored http(s) test, an anchored letters-and-colon test) classifies the value, it does not
        restrict it: such a test is not a validation, so its text is removed before the guard patterns are matched."""
        for c in iter_nodes(cond):
            if c.type != "call_expression":
                continue
            fn = c.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                continue
            prop, obj = fn.child_by_field_name("property"), unwrap(fn.child_by_field_name("object"))
            if prop is None or node_text(prop, self.src) != "test" or obj is None or obj.type != "regex":
                continue
            pat = re.match(r"^/(.*)/[a-z]*$", node_text(obj, self.src), re.S)
            body = pat.group(1) if pat else ""
            if body.startswith("^") and not body.endswith("$") and re.search(r"https?|:", body):  # names a scheme: a bare `^/` path check is not one
                rest = re.sub(r"\\.|https\?|http|\[[^\]]*\]\+?|\/|:|\^|\?|\+|\*|\(|\)|\|", "", body)
                if not re.search(r"[A-Za-z0-9]", rest):
                    ctext = ctext.replace(re.sub(r"\s+", "", node_text(c, self.src)), "SCHEMETEST")
        return ctext

    def guard_applies(self, node, cond, at) -> bool:
        """Does the check `node` (an if/while with condition `cond`) protect the position `at`?
        Inside its branches (not the branch the check rejects), or after it when a branch leaves the function."""
        if node.start_byte <= at.start_byte and at.end_byte <= node.end_byte:
            ctext = re.sub(r"\s+", "", node_text(cond, self.src))
            simple = not re.search(r"\|\||&&", ctext) and not re.search(r"indexOf\(.*\)(?:[=!]=|[<>])", ctext)
            neg = re.match(r"^\(+!(?!=)", ctext) is not None
            # a deny-list check (`p.includes('..')`, `p.startsWith('.')`) rejects when TRUE, an allow-list check when FALSE
            deny = re.search(r"\.(?:startsWith|includes|indexOf)\(['\"]\.{1,2}", ctext) is not None
            if simple and neg != deny and node.type == "if_statement":
                cons = node.child_by_field_name("consequence")
                if cons is not None and cons.start_byte <= at.start_byte and at.end_byte <= cons.end_byte:
                    return False  # `if (!isSafe(p)) { use(p) }`: wrong polarity
            return True
        if node.end_byte > at.start_byte:
            return False
        if node.type == "while_statement":
            return True
        cons, alt = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if alt is not None:
            return True
        if cons is None or not self._exits(cons):
            return False
        # `if (next.startsWith('/')) { ...; return }`: the code after it is the path that failed the check
        ctext = re.sub(r"\s+", "", node_text(cond, self.src))
        positive_safe = not re.match(r"^\(+!(?!=)", ctext) and re.search(r"\.startsWith\(|\bis[A-Z]\w*\(", ctext)
        if not positive_safe:
            return True
        # allowed branch (uses the checked value, then leaves) vs rejecting branch (never touches the value)
        names = {node_text(i, self.src) for i in iter_nodes(cond) if i.type == "identifier"}
        used = {node_text(i, self.src) for i in iter_nodes(cons) if i.type == "identifier"}
        return not (names & used)

    def _return_text(self, m) -> str:
        """Source text of what a same-file function returns (its validators are recognised by it)."""
        key = (m.id, "rettext")
        if key in self._summaries:
            return self._summaries[key]
        body = m.child_by_field_name("body")
        if body is None:
            out = ""
        elif body.type != "statement_block":
            out = node_text(body, self.src)[:300]
        else:
            out = " ".join(node_text(r, self.src)[:300] for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement")
        self._summaries[key] = out
        return out

    def _cond_text(self, cond) -> str:
        """Text of a check, plus what the same-file helpers it calls return: `if (!isPermitted(u))` where the
        helper does `HOSTS.has(u.hostname)` is a host check."""
        txt = node_text(cond, self.src)
        extra = []
        for c in iter_nodes(cond, FUNCTION_LIKE):
            if c.type == "call_expression":
                for m in self._local_callees(c)[:2]:
                    extra.append(self._return_text(m))
        return txt + " " + " ".join(extra) if extra else txt

    def _getter_for(self, expr):
        obj = unwrap(expr.child_by_field_name("object"))
        prop = node_text(expr.child_by_field_name("property"), self.src)
        if obj is None or obj.type not in {"identifier", "this", "member_expression", "call_expression", "new_expression"}:
            return None
        cls = self._class_of(obj, self.scope_of(expr))
        if cls is None:
            return None
        for m in self.class_methods.get(cls.id, {}).get(prop, []):
            if any(c.type == "get" for c in m.children):
                return m
        return None

    def _const_regex(self, ident):
        """The regex literal a module-level / local constant is bound to (declared once in this file)."""
        e = unwrap(ident)
        if e is None or e.type != "identifier":
            return None
        table = self._summaries.get("declcount")
        if table is None:
            table = {}
            for d in iter_nodes(self.root):
                if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                    table.setdefault(node_text(d.child_by_field_name("name"), self.src), []).append(d)
            self._summaries["declcount"] = table
        decls = table.get(node_text(e, self.src), [])
        if len(decls) != 1:
            return None
        v = unwrap(decls[0].child_by_field_name("value"))
        return v if v is not None and v.type == "regex" else None

    def _escape_helper_kinds(self, m):
        """Sink kinds an escaping helper handles, judged by the character class it replaces: regex metacharacters -> regex;
        angle brackets and ampersand -> html. None when the class says nothing specific (cleans every kind)."""
        key = (m.id, "escape-kinds")
        if key in self._summaries:
            return self._summaries[key]
        kinds = None
        cands = [r for r in iter_nodes(m.child_by_field_name("body") or m, FUNCTION_LIKE) if r.type in {"regex", "identifier"}]
        for r in cands:
            if r.type == "identifier":
                r = self._const_regex(r)
            if r is None or r.type != "regex":
                continue
            rx = node_text(r, self.src)
            if all(c in rx for c in "*+?(") and "|" in rx:
                kinds = frozenset({"regex"})
            elif "<" in rx and ">" in rx and "&" in rx:
                kinds = frozenset({"xss"})
            elif "<" in rx and ">" in rx:
                kinds = frozenset({"xss"})
            if kinds is not None:
                break
        self._summaries[key] = kinds
        return kinds

    def _is_escape_helper(self, m) -> bool:
        """A same-file function that returns its input through a regex `.replace(/[special chars]/g, '\\$&')` or an
        entity table: an escaper whatever its name."""
        key = (m.id, "escape")
        if key in self._summaries:
            return self._summaries[key]
        out = False
        body = m.child_by_field_name("body")
        if body is not None:
            rets = [body] if body.type != "statement_block" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            for r in rets:
                val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                val = unwrap(val)
                if val is not None and val.type == "call_expression":
                    _, nm = callee(val, self.src)
                    a = call_args(val)
                    pat0 = self._const_regex(unwrap(a[0])) if len(a) == 2 and unwrap(a[0]) is not None and unwrap(a[0]).type == "identifier" else                         (unwrap(a[0]) if len(a) == 2 else None)
                    if nm in {"replace", "replaceAll"} and len(a) == 2 and pat0 is not None and pat0.type == "regex":
                        rx = node_text(pat0, self.src)
                        repl = unwrap(a[1])
                        if "[" in rx and repl is not None and (repl.type in FUNCTION_LIKE or ESCAPE_REPLACEMENT_RE.search(node_text(repl, self.src))):
                            out = True
        self._summaries[key] = out
        return out

    def guarded_names(self, scope, patterns, at=None) -> set[str]:
        """Names mentioned by a check that matches `patterns`. With `at`, only checks that protect that position."""
        if scope is None:
            return set()
        ckey = (scope.id, "guards")
        cands = self._summaries.get(ckey)
        if cands is None:  # (statement, condition, condition text, identifiers in it): built once per scope
            body = scope.child_by_field_name("body") or scope
            cands = []
            for n in iter_nodes(body, FUNCTION_LIKE):
                cond = None
                xg: list = []  # calls to project functions that validate an argument (judged per sink kind below)
                if n.type in {"if_statement", "while_statement"}:
                    cond = n.child_by_field_name("condition")
                    if cond is not None and self.xf is not None:
                        xg = [c for c in iter_nodes(cond) if c.type == "call_expression" and self.xf.guard_call(c)]
                elif n.type == "call_expression":
                    _, name = callee(n, self.src)
                    if re.match(r"(?i)^(?:validate|assert|ensure|check|guard)", name or ""):
                        cond = n
                    elif self.xf is not None and self.xf.guard_call(n):
                        cond, xg = n, [n]  # a project function that throws on a failed content check of its argument
                if cond is None:
                    continue
                cands.append((n, cond, self._neutral_scheme_tests(cond, self._cond_text(cond)),
                              {node_text(i, self.src) for i in iter_nodes(cond) if i.type == "identifier"}, xg))
            self._summaries[ckey] = cands
        guarded = set()
        blind = ACTIVE_SINK["kind"] in {"ssrf", "redirect"}  # a scheme check (https only) does not restrict the host a request / redirect goes to
        for n, cond, ctext, ids, xg in cands:
            if at is not None:
                if n.type in {"if_statement", "while_statement"}:
                    if not self.guard_applies(n, cond, at):
                        continue
                elif n.end_byte > at.start_byte and not (n.start_byte <= at.start_byte and at.end_byte <= n.end_byte):
                    continue
            if blind:
                ctext = SCHEME_CHECK_RE.sub("SCHEMECHECK", ctext)
            if ACTIVE_SINK["kind"] == "path":
                ctext = ctext.replace(".startsWith(", ".STARTSWITH_(")  # prefix tests are judged structurally (containment form, resolved value)
            if any(p.search(ctext) for p in patterns) or any(self.xf.guard_call(c, patterns) for c in xg):
                guarded |= ids
        if at is not None:  # structural checks (allow-list membership, same-file validators, assert helpers) protect every kind of sink
            guarded |= {p.split(".")[0] for p in self.allowlist_guard_paths(scope, at)}
        return guarded


_MB_CACHE: dict = {"key": None, "refs": None, "entries": None}


def _binding_entries(root, src: bytes) -> list:
    """(module text, 'ns' | 'fn', bound name) for every import / require in the file; built once per parsed file."""
    key = (root.id, id(src))
    if _MB_CACHE["key"] == key and _MB_CACHE["refs"][0] is src:
        return _MB_CACHE["entries"]
    entries = []
    for n in iter_nodes(root):
        if n.type == "import_statement":
            source = n.child_by_field_name("source")
            if source is None:
                continue
            mod = node_text(source, src).strip("'\"")
            for c in iter_nodes(n):
                if c.type == "namespace_import" or (c.type == "identifier" and c.parent is not None and c.parent.type == "import_clause"):
                    ident = c if c.type == "identifier" else next((x for x in c.children if x.type == "identifier"), None)
                    if ident is not None:
                        entries.append((mod, "ns", node_text(ident, src)))
                elif c.type == "import_specifier":
                    alias = c.child_by_field_name("alias") or c.child_by_field_name("name")
                    if alias is not None:
                        entries.append((mod, "fn", node_text(alias, src)))
        elif n.type == "variable_declarator":
            value = unwrap(n.child_by_field_name("value"))
            name = n.child_by_field_name("name")
            if value is None or name is None:
                continue
            req = value
            if req.type == "member_expression":  # require('child_process').exec
                req = req.child_by_field_name("object")
            if req is None or req.type != "call_expression" or callee(req, src)[1] != "require":
                continue
            args = call_args(req)
            if not args:
                continue
            mod = node_text(args[0], src).strip("'\"")
            if name.type == "identifier":
                entries.append((mod, "fn" if value.type == "member_expression" else "ns", node_text(name, src)))
            elif name.type == "object_pattern":
                for c in iter_nodes(name):
                    if c.type == "shorthand_property_identifier_pattern":
                        entries.append((mod, "fn", node_text(c, src)))
                    elif c.type == "pair_pattern":
                        v = c.child_by_field_name("value")
                        if v is not None:
                            entries.append((mod, "fn", node_text(v, src)))
    _MB_CACHE.update(key=key, refs=(src, root), entries=entries)
    return entries


_TA_CACHE: dict = {"key": None, "obj": None}


def analyzer_for(root, src: bytes) -> "TaintAnalyzer":
    """One TaintAnalyzer per parsed file, shared by the rule packs that run over it."""
    key = (root.id, id(src))
    if _TA_CACHE["key"] == key and _TA_CACHE["obj"].src is src:
        return _TA_CACHE["obj"]
    obj = TaintAnalyzer(root, src)
    _TA_CACHE.update(key=key, obj=obj)
    return obj


def module_bindings(root, src: bytes, modules: set[str]) -> tuple[set[str], set[str]]:
    """(namespace_names, imported_function_names) bound to any of `modules` via import/require."""
    ns, funcs = set(), set()
    for mod, kind, name in _binding_entries(root, src):
        m = mod[5:] if mod.startswith("node:") else mod
        parts = m.split("/")
        root_mod = "/".join(parts[:2]) if m.startswith("@") else parts[0]  # mysql2/promise -> mysql2, @scope/pkg/sub -> @scope/pkg
        if m in modules or root_mod in modules:
            (ns if kind == "ns" else funcs).add(name)
    return ns, funcs


TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "playwright", "__mocks__",
             "fixtures", "mocks", "stories", "storybook", "evaluations", "evals"}
TEST_DIR_RE = re.compile(r"^(?:[\w.@-]+[-_])?test[-_]?(?:utils|helpers|support)$|"
                         r"^(?:api|app|e2e|unit|integration|acceptance|functional|smoke|nodes|playwright|cypress)"
                         r"[-_](?:tests?|testing)$")


def is_test_file(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    if parts & TEST_DIRS:
        return True
    # test packages and helpers: app-tests/, integration-tests/, frontend-test-utils/, test-helpers/
    if any(TEST_DIR_RE.fullmatch(p.lower()) for p in path.parts[-5:-1]):  # nearest folders only, in order
        return True
    name = path.name.lower()
    if re.match(r"^(?:playwright|vitest|jest|cypress|karma)(?:\.\w+)?\.config\.[cm]?[jt]s$", name):
        return True
    return bool(re.search(r"[.-](?:test|spec|e2e|e2e-spec|stories|story)s?\.[cm]?[jt]sx?$", name)) or \
        bool(re.search(r"test[-_.]?utils|testutils|\.mock\.|\.fixture\.|seed(?:er|s)?\.[cm]?[jt]s$", name)) or \
        bool(re.search(r"^(?:vitest|jest|karma|playwright)[.\-_]?\w*[.\-_]?setup|^setup[-_.]?(?:tests?|files?|vitest|jest)\b|"
                       r"(?:test|mock|fixture|stub)[-_]?servers?\.[cm]?[jt]sx?$", name))
