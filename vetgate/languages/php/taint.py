"""PHP taint engine (single file): flow-ordered, path-sensitive, with same-file calls, class state and callbacks.

Used through `common.TaintAnalyzer`. Model:
- A value is a *composite*: `{relative path: fact}` where a fact is `(description, leading)`; the empty path means
  "the whole value is tainted", `.k` is key / property `k`, `.*` any key. Variables, properties (`$this->x`,
  `$o->x`), array keys and nested combinations are addressed by path strings (`$a.k.*`).
- Each function, method, closure, arrow function and the top-level script is a scope walked in source order; a later
  clean assignment to a path kills what was there (assignment replaces the subtree), branch alternatives are joined.
- Same-file calls: a call to a function / method / constructor defined in the same file is evaluated by running the
  callee with the actual argument facts (memoised, depth limited): the result is the callee's return composite, and
  property writes on `$this` are copied back to the receiver. The callee's own scope is also analysed with the
  parameters seeded from every call site that passes request data, so a sink inside a helper is reported.
- Class state: a property written with request data in any method of a class seeds `$this->x` at the start of every
  method of that class (and of subclasses in the file).
- Callbacks: `array_map`, `array_filter`, `usort`, `array_walk`, `array_reduce`, `preg_replace_callback` and
  collection `->map()/->each()` pass element facts to closure / arrow function parameters; `use ($x)` captures.
"""
import re
from functools import lru_cache

from .common import (BLOCK_TYPES, BUILDERS, CALL_TYPES, CAST_KILL_RE, FUNCTION_LIKE, GENERAL_SANITIZERS,
                     KIND_SANITIZERS, NAME_KINDS, SANITIZER_NAME_RE, SANITIZERS, SERVER_KEY_RE, SUPERGLOBALS, VALIDATOR_NAME_RE, VALIDATORS, call_args, call_name, concat_parts,
                     enclosing, iter_nodes, node_text, string_value, var_name)

CLASS_TYPES = {"class_declaration", "trait_declaration", "interface_declaration", "enum_declaration"}
SCOPE_STOP = FUNCTION_LIKE | CLASS_TYPES
MAX_DEPTH = 5
MAX_INLINE = 1500
SCHEME_ONLY_RE = re.compile(r"^(.)\^\(?https?\??\)?:(?:\\?/){2}\1[a-zA-Z]*$")  # `#^https?://#i`: protocol only
NEEDLE_FIRST = {"in_array", "array_key_exists", "key_exists"}
FS_PROBES = {"file_exists", "is_file", "is_dir", "is_readable", "is_writable", "is_writeable", "is_link", "is_executable"}

# A fact's description can carry "cleared kinds": \x1d xss,sql \x1d. The value is still request data, but it is safe
# for those sink kinds only (an escaper for one sink class does not protect another one).
MARK_RE = re.compile(r"\x1d([a-z_,]*)\x1d")
REDIRECT_KINDS = frozenset({"redirect", "ssrf"})
FILTER_NARROW_RE = re.compile(r"VALIDATE_(?:INT|FLOAT|BOOL|BOOLEAN|IP|MAC)\b|SANITIZE_NUMBER_(?:INT|FLOAT)")
FILTER_HTML_RE = re.compile(r"SANITIZE_(?:SPECIAL_CHARS|FULL_SPECIAL_CHARS|STRING|ENCODED)")


def _cleared(desc: str) -> frozenset:
    m = MARK_RE.search(desc)
    return frozenset(m.group(1).split(",")) - {""} if m else frozenset()


def _set_cleared(desc: str, kinds) -> str:
    base = MARK_RE.sub("", desc)
    return base + "\x1d" + ",".join(sorted(kinds)) + "\x1d" if kinds else base


class _Val(set):
    """Paths a scope validates for every sink kind; `.lim` holds paths validated for some kinds only."""
    lim: dict = {}


def _lim_kinds(path: str, lim: dict) -> frozenset:
    out = frozenset()
    parts = path.split(".")
    for i in range(1, len(parts) + 1):
        out |= lim.get(".".join(parts[:i]), frozenset())
    return out

# Branching constructs: node type -> child types that start an alternative branch.
BRANCH_ALTS = {
    "if_statement": {"else_if_clause", "else_clause"},
    "switch_block": {"case_statement", "default_statement"},
    "try_statement": {"catch_clause", "finally_clause"},
}

# ------------------------------------------------------------------ request sources
REQ_TYPE_RE = re.compile(r"(?i)(?:^|\\)(?:\w*Request|\w*RequestInterface)$")
MSG_TYPE_RE = re.compile(r"(?i)(?:^|\\)AMQPMessage$")
MSG_HANDLER_RE = re.compile(r"(?i)AsMessageHandler|MessageHandlerInterface|MessageSubscriberInterface|"
                            r"BatchHandlerInterface|ConsumerInterface")
MSG_BODY_METHODS = {"getbody", "getpayload", "getcontent", "getdata", "get", "getmessage", "getrawbody", "body"}
SCALAR_TYPES = {"int", "integer", "float", "double", "bool", "boolean", "string", "array", "mixed", "callable", "iterable",
                "object", "self", "static", "null", "void", "never", "false", "true"}
NUMERIC_TYPES = {"int", "integer", "float", "double", "bool", "boolean"}
REQ_NAME_RE = re.compile(r"(?i)^\$(?:this->)?(?:request|req|httpRequest|serverRequest|psrRequest|apiRequest|"
                         r"formRequest|currentRequest)$")
REQ_EXPR_RE = re.compile(r"(?i)^(?:\$this->(?:get)?request\(\)|request\(\)|\\?Yii::\$app->(?:get)?request|"
                         r"\$this->requestStack->getCurrentRequest\(\)|\$requestStack->getCurrentRequest\(\)|"
                         r"\\?(?:Server)?Request::(?:createFromGlobals|fromGlobals)\(\)|"
                         r"\\?ServerRequestFactory::fromGlobals\(\)|\$this->getRequest\(\)|\$this->params\(\)|"
                         r"\$this->container->get\(['\"]request['\"]\))$")
REQ_METHODS = {"input", "query", "get", "all", "post", "cookie", "header", "headers", "json", "string", "str", "only",
               "except", "getcontent", "route", "file", "allfiles", "toarray", "getpayload", "getquerystring",
               "getrequesturi", "getpathinfo", "geturi", "getbody", "getqueryparams", "getparsedbody", "getattribute",
               "getattributes", "getcookieparams", "getheaderline", "getheader", "getheaders", "getuploadedfiles",
               "getquery", "getpost", "getvar", "getget", "getgetpost", "getpostget", "getjson", "getrawinput",
               "getcookie", "bearertoken", "getbearertoken", "getparam", "getparams", "validated", "getfile", "getfiles", "getbodyparam", "getbodyparams",
               "getqueryparam", "frompost", "fromquery", "fromroute", "fromheader", "fromfiles", "get_param",
               "get_params", "get_json_params", "get_body", "get_query_params", "get_body_params", "get_url_params",
               "get_header", "get_headers", "get_file_params", "getrawbody", "getrawcontent", "getserverparams"}
REQ_PROP_SKIP = {"session", "user", "method", "route", "app", "container"}
ATTR_INTERNAL_RE = re.compile(r"(?i)^(?:_.*|user|user_?id|auth\w*|route|routeInfo|session|csrf\w*|tenant\w*|"
                              r"request_?id|locale|client_ip|ip_address|__\w+)$")
SYMFONY_BAGS = {"query", "request", "cookies", "headers", "attributes", "files", "server"}
# methods that carry the taint of a tainted receiver through (object-like request data)
CARRY_METHODS = {"get", "all", "first", "last", "pluck", "only", "except", "toarray", "getcontents", "__tostring",
                 "tostring", "string", "str", "value", "input", "getpath", "getquery", "getfragment", "getsegment",
                 "getsegments", "getclientoriginalname", "getclientoriginalextension", "getclientfilename",
                 "getclientmediatype", "getclientmimetype", "json", "values", "getiterator", "toarray", "getvalue",
                 "getstring", "trim", "lower", "upper", "collect", "getarraycopy", "get_error_message"}
CI_INPUT_METHODS = {"get", "post", "get_post", "cookie", "server", "request_headers", "get_request_header", "input_stream"}
ROUTE_VERBS = {"get", "post", "put", "patch", "delete", "any", "match", "map", "options", "head", "group", "add",
               "route"}
ROUTER_RECV_RE = re.compile(r"^(?:\\?(?:Illuminate\\Support\\Facades\\)?Route|\$(?:this->)?(?:app|router|route|routes|"
                            r"group|r|api|web|slim|collector))$")
CONTROLLER_RE = re.compile(r"(?i)(?:controller|resource)$")
ARGS_NAME_RE = re.compile(r"(?i)^\$(?:args|params|routeargs|route_args|routeparams|arguments)$")
SCALAR_TYPES = {"string", "mixed", "array", "iterable"}

SAFE_RULE_RE = re.compile(r"(?i)['\"|]\s*(?:integer|numeric|boolean|bool|digits|digits_between|decimal|uuid|ulid|"
                          r"alpha_num|alpha|date|date_format|ip|ipv4|ipv6|mac_address|hex_color|in:|enum|exists:|"
                          r"min_digits|max_digits|between)\b|Rule::(?:in|enum|exists)|new\s+Enum")

# numeric printf conversions do not carry injection payloads
DECODERS = {"html_entity_decode", "htmlspecialchars_decode", "stripslashes", "stripcslashes", "urldecode",
            "rawurldecode", "base64_decode", "hex2bin", "json_decode", "wp_specialchars_decode", "unserialize",
            "quoted_printable_decode"}
LINKED_ESCAPERS = {"mysqli_real_escape_string", "mysqli_escape_string", "pg_escape_string", "pg_escape_literal",
                   "pg_escape_identifier"}
NUMERIC_FMT = set("dDuUfFeEgGxXobcn")
FMT_RE = re.compile(r"%(?:(\d+)\$)?[-+ 0]*(?:'.)?\d*(?:\.\d+)?([a-zA-Z%])")

EXTRA_BUILDERS = {"wp_unslash", "stripslashes_deep", "urldecode_deep", "htmlspecialchars_decode", "html_entity_decode",
                  "strtr", "iconv", "mb_convert_encoding", "mb_convert_case", "ucwords", "addslashes",
                  "mb_strimwidth", "strstr", "stristr", "strrchr", "mb_strstr", "substr_replace",
                  "rawurldecode", "utf8_decode", "utf8_encode", "quoted_printable_decode", "gzdecode", "yaml_parse",
                  "preg_replace_callback", "array_values",
                  # Laravel path helpers: storage_path('app/'.$name) keeps the caller's part of the path
                  "storage_path", "base_path", "public_path", "resource_path", "app_path", "database_path"}
NO_FALLBACK_METHODS = {"get", "set", "all", "first", "find", "__construct", "create", "make", "handle", "run", "execute",
                       "query", "load", "save", "add", "remove", "has", "put", "count", "map", "filter", "send",
                       "request", "render", "call", "value", "values", "keys", "read", "write", "close", "open"}
INERT = {"", "\\"}








def _prefixed(c: dict, pre: str) -> dict:
    return {pre + k: f for k, f in c.items()}


def _whole(c: dict) -> dict:
    """The composite as one value (same as TaintAnalyzer._whole)."""
    if not c:
        return {}
    vals = list(c.values())
    f = c[""] if "" in c else vals[0]
    for x in vals:
        f = TaintAnalyzer._join(None, f, x)
    return {"": (f[0], any(x[1] for x in vals))}


def _select(c: dict, key: str) -> dict:
    """Part of a composite under array key / property `key` ('*' = any key)."""
    if not c:
        return {}
    if key == "*":
        return _whole(c)
    out = {}
    for k, f in c.items():
        if k == "":
            out[""] = f
        elif k.startswith("." + key) and (len(k) == len(key) + 1 or k[len(key) + 1] == "."):
            out[k[len(key) + 1:]] = f
        elif k.startswith(".*") and (len(k) == 2 or k[2] == "."):
            out[k[2:]] = f
    return out



BSL = chr(92)
_STRIP_CLASS_RE = re.compile(r"([/#~])\[\^((?:a-z|A-Z|0-9|\\[dw]|_|\\-|-)+)\]\+?\1[imsuxU]*")
_STRIP_SAFE_KINDS = frozenset({"path", "sqlq", "xss", "regex", "ldap", "ldapdn"})


def _strip_class_kinds(pattern, replacement):
    """`preg_replace('/[^0-9-]/', '', $x)`: every character outside a word-character class is deleted, so the result
    holds no quote, dot, slash, space or other metacharacter. -> sink kinds that output is safe for, or None.
    Unquoted SQL only for digits (a kept letter is a column name, `--` a comment); cmd only without '-' (option)."""
    if pattern is None or replacement != "":
        return None
    m = _STRIP_CLASS_RE.fullmatch(pattern)
    if not m:
        return None
    rest = re.sub(r"0-9|\\d", "", m.group(2))
    kinds = set(_STRIP_SAFE_KINDS)
    if not rest:
        kinds |= {"sql", "cmd"}
    elif "-" not in rest.replace("a-z", "").replace("A-Z", ""):
        kinds.add("cmd")
    return frozenset(kinds)


SERVER_FILE_KEYS = {"tmp_name", "size", "error"}
DERIVE_FUNCS = {"parse_url", "strtolower", "mb_strtolower", "strtoupper", "trim", "rtrim", "ltrim", "urldecode",
                "rawurldecode", "pathinfo", "idn_to_ascii", "html_entity_decode", "htmlspecialchars_decode"}
OWN_HOST_RE = re.compile(r"(?i)host|app\.url|app_url|home_url|site_url|siteurl|base_url|baseurl")


class Env:
    __slots__ = ("d", "_snap")

    def __init__(self, d=None):
        self.d = d if d is not None else {}
        self._snap = None

    def snap(self) -> dict:
        if self._snap is None:
            self._snap = dict(self.d)
        return self._snap

    def set(self, k, f):
        self.d[k] = f
        self._snap = None

    def kill(self, path):
        pre = path + "."
        dead = [k for k in self.d if k == path or k.startswith(pre)]
        for k in dead:
            del self.d[k]
        if dead:
            self._snap = None

    def merge_in(self, other: dict, join=None):
        for k, f in other.items():
            if f is None:
                continue
            cur = self.d.get(k)
            if cur is None:
                self.d[k] = f
                self._snap = None
            elif join is not None:
                nj = join(cur, f)
                if nj != cur:
                    self.d[k] = nj
                    self._snap = None


def _lookup(d: dict, path: str) -> dict:
    """Composite stored at `path` (ancestor facts, wildcard siblings and descendants)."""
    out: dict = {}
    parts = path.split(".")
    for i in range(len(parts), 0, -1):
        p = ".".join(parts[:i])
        if p in d:
            f = d[p]
            if f is not None:
                out[""] = f
            break
        if i > 1 and parts[i - 1] != "*":
            w = ".".join(parts[:i - 1]) + ".*"
            if w in d:
                f = d[w]
                if f is not None:
                    out[""] = f
                break
    pre = path + "."
    n = len(path)
    for k, f in d.items():
        if f is not None and k.startswith(pre):
            out[k[n:]] = f
    return out


def _covered(d: dict, path: str) -> bool:
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        p = ".".join(parts[:i])
        if d.get(p) is not None or d.get(p + ".*") is not None:
            return True
    return False


class TaintAnalyzer:
    """Flow-ordered taint per scope. `env_at(node)` is the tainted-path map when node is reached."""

    def __init__(self, root, src: bytes, ignore_validators: frozenset = frozenset(), receiver_state: bool = False):
        self.root, self.src = root, src
        self._receiver_state = receiver_state  # cross-file run: an object's request-fed properties seed the method called on it
        self._ignore_validators = ignore_validators  # validators not to count (a rule that is about the validator itself)
        self._snap: dict[int, dict] = {}
        self._scope_of: dict[int, object] = {}
        self._validated_reads = self._validated_subscripts(root)
        self._val_cache: dict[int, set] = {}
        self._val_busy: set = set()
        self._guard_cache: dict[int, bool] = {}
        self._handler_cache: dict[int, bool] = {}
        self._msg_cache: dict[int, dict] = {}
        self._scal: set = set()
        self._scal_busy: set = set()
        self._req_cache: dict[int, set] = {}
        self._vt_cache: dict[int, dict] = {}
        self._inl_cache: dict = {}
        self._inl_count = 0
        self._depth = 0
        self._seeds: dict[int, dict] = {}      # function id -> {param: composite}
        self._props: dict[int, dict] = {}      # class id -> {path: fact}
        self._cb_seeds: dict[int, dict] = {}   # closure id -> {param index: composite}
        self._sc_cache: dict = {}
        self._index()
        # Pure on the AST once the file is indexed: remembered per node (C-level cache: no extra Python frame,
        # these two recurse once per link of a fluent call chain).
        self._resolve = lru_cache(maxsize=None)(self._resolve)
        self._class_of_expr = lru_cache(maxsize=None)(self._class_of_expr)
        self._fixpoint()


    # ------------------------------------------------------------------ value algebra (overridable by modes)
    SEP = "\x1f"
    MAX_INLINE = MAX_INLINE
    MAX_DEPTH = MAX_DEPTH
    CAST_KILLS = True
    OVERRIDE = False
    SAN = GENERAL_SANITIZERS      # clear the value for every sink kind (type narrowing, one-way hashes)
    KIND_SAN = KIND_SANITIZERS    # escapers: clear the value for their own sink kind only

    def _join(self, a, b):
        """Combine two facts about the same path; the first wins, a leading fact wins over a non-leading one.
        What both facts have cleared stays cleared; the rest does not."""
        if a is None:
            return b
        if b is None:
            return a
        ca, cb = _cleared(a[0]), _cleared(b[0])
        lead = a[1] or b[1]
        if ca == cb:
            pick = a
        else:
            inter = ca & cb
            pick = a if ca == inter else b if cb == inter else (_set_cleared(a[0], inter), a[1])
        return pick if pick[1] == lead else (pick[0], lead)

    def _unset(self, env, path):
        env.kill(path)

    def _mark(self, comp: dict, kinds) -> dict:
        return {k: (_set_cleared(f[0], _cleared(f[0]) | kinds), f[1]) for k, f in comp.items()}

    def _for_kind(self, comp: dict, kind) -> dict:
        """What stays dangerous for a sink of `kind`: facts cleared for it are dropped, marks are removed."""
        out = {}
        for k, f in comp.items():
            cl = _cleared(f[0])
            if kind and kind in cl:
                continue
            out[k] = (MARK_RE.sub("", f[0]), f[1]) if "\x1d" in f[0] else f
        return out

    def _tag(self, desc: str, suffix: str) -> str:
        return desc if suffix in desc else f"{desc} -> {suffix}"

    def _sanitizes(self, low: str, name: str) -> bool:
        return low in self.SAN or bool(SANITIZER_NAME_RE.match(name))

    def _merge(self, a: dict, b: dict) -> dict:
        """Union of two composites (in place on `a`)."""
        for k, f in b.items():
            a[k] = self._join(a.get(k), f)
        return a

    def _acc(self, acc: dict, d: dict) -> dict:
        for k, f in d.items():
            if f is not None:
                acc[k] = self._join(acc.get(k), f)
        return acc

    def _collapse(self, c: dict):
        """Whole-value fact of a composite: the fact of the whole value, else the first part."""
        if not c:
            return None
        if "" in c:
            f = c[""]
            return (f[0], f[1] or any(x[1] for x in c.values()))
        vals = list(c.values())
        f = vals[0]
        for x in vals[1:]:
            f = self._join(f, x)
        return (f[0], any(x[1] for x in vals))

    def _whole(self, c: dict) -> dict:
        f = self._collapse(c)
        return {"": f} if f else {}

    def _element(self, c: dict) -> dict:
        """What `foreach` yields for one element of the composite."""
        out = {}
        for k, f in c.items():
            if k == "":
                out[""] = f
            elif k.startswith(".*"):
                out[k[2:]] = self._join(out.get(k[2:]), f)
            else:
                out[""] = self._join(out.get(""), f)
        return out

    def _override(self, comps) -> dict:
        """array_merge / array_replace / `+`: a later array replaces the keys it sets (last writer wins)."""
        out: dict = {}
        for c in comps:
            keys = {rel.split(".")[1] for rel in c if rel.count(".") >= 1 and rel != ""}
            if keys:
                for rel in [r for r in out if r and r.split(".")[1] in keys]:
                    del out[rel]
            for rel, f in c.items():
                out[rel] = self._join(out.get(rel), f)
        return out

    # ------------------------------------------------------------------ index
    def _name(self, n) -> str:
        nm = n.child_by_field_name("name")
        return node_text(nm, self.src) if nm is not None else ""

    def _index(self):
        src = self.src
        self._fns: dict[str, list] = {}
        self._classes: dict[str, object] = {}
        self._cmethods: dict[int, dict] = {}
        self._parents: dict[int, list] = {}
        self._ptype: dict[tuple, str] = {}
        self._cls_of: dict[int, object] = {}
        self._aliases: dict[str, str] = {}      # `use A\B as C`: c -> b (lower-case short names)
        self._impl_cache: dict[tuple, object] = {}
        self._probe_cache: dict[int, bool] = {}
        for n in iter_nodes(self.root):
            if n.type == "namespace_use_clause" and any(c.type == "as" for c in n.children):
                kids = n.named_children
                if len(kids) >= 2 and kids[-1].type == "name":
                    self._aliases[node_text(kids[-1], src).lower()] = \
                        node_text(kids[0], src).lstrip("\\").rsplit("\\", 1)[-1].lower()
        for n in iter_nodes(self.root):
            t = n.type
            if t == "function_definition":
                self._fns.setdefault(self._name(n).lower(), []).append(n)
            elif t in CLASS_TYPES:
                self._classes[self._name(n).lower()] = n
                ms, parents = {}, []
                body = n.child_by_field_name("body")
                for c in (body.named_children if body is not None else []):
                    if c.type == "method_declaration":
                        ms[self._name(c).lower()] = c
                        if self._name(c).lower() == "__construct":
                            for p in self._params(c):
                                if p.type == "property_promotion_parameter":
                                    ty = self._type_name(p.child_by_field_name("type"))
                                    if ty:
                                        self._ptype[(n.id, node_text(p.child_by_field_name("name"), src)[1:])] = ty
                    elif c.type == "property_declaration":
                        ty = self._type_name(c.child_by_field_name("type"))
                        for pe in c.named_children:
                            if pe.type == "property_element" and ty:
                                nm = pe.child_by_field_name("name") or (pe.named_children[0] if pe.named_children else None)
                                if nm is not None:
                                    self._ptype[(n.id, node_text(nm, src).lstrip("$"))] = ty
                    elif c.type == "use_declaration":
                        parents += [node_text(x, src).lstrip("\\").rsplit("\\", 1)[-1].lower()
                                    for x in c.named_children if x.type in {"name", "qualified_name"}]
                for c in n.named_children:
                    if c.type in {"base_clause", "class_interface_clause"}:
                        parents += [node_text(x, src).lstrip("\\").rsplit("\\", 1)[-1].lower()
                                    for x in c.named_children if x.type in {"name", "qualified_name"}]
                self._cmethods[n.id] = ms
                self._parents[n.id] = parents
    def _params(self, fn):
        pl = fn.child_by_field_name("parameters")
        return [p for p in (pl.named_children if pl is not None else [])
                if p.type in {"simple_parameter", "property_promotion_parameter", "variadic_parameter"}]

    def _type_name(self, ty) -> str:
        if ty is None:
            return ""
        if ty.type == "optional_type" and ty.named_children:
            return self._type_name(ty.named_children[0])
        if ty.type == "named_type" and ty.named_children:
            return node_text(ty.named_children[0], self.src).lstrip("\\")
        if ty.type in {"name", "qualified_name"}:
            return node_text(ty, self.src).lstrip("\\")
        if ty.type == "primitive_type":
            return node_text(ty, self.src).lower()
        return ""

    def _class_of_fn(self, fn):
        if fn is None:
            return None
        c = self._cls_of.get(fn.id, 0)
        if c == 0:
            c = enclosing(fn, CLASS_TYPES)
            self._cls_of[fn.id] = c
        return c

    def _chain(self, cls, seen=None):
        """cls followed by its in-file ancestors / traits."""
        seen = seen if seen is not None else set()
        if cls is None or cls.id in seen:
            return []
        seen.add(cls.id)
        out = [cls]
        for pn in self._parents.get(cls.id, []):
            out += self._chain(self._classes.get(pn), seen)
        return out

    def _find_method(self, cls, name):
        for c in self._chain(cls):
            m = self._cmethods.get(c.id, {}).get(name.lower())
            if m is not None:
                if m.child_by_field_name("body") is None:  # interface / abstract method: its single implementation
                    return self._implementation(c, name) or m
                return m
        return None

    def _implementation(self, base, name):
        """The one class (other files included once merged) that implements / extends `base` and defines `name` with a body."""
        key = (base.id, name.lower())
        if key in self._impl_cache:
            return self._impl_cache[key]
        hits = []
        for c in self._classes.values():
            if c.id != base.id and any(x.id == base.id for x in self._chain(c)):
                m = self._cmethods.get(c.id, {}).get(name.lower())
                if m is not None and m.child_by_field_name("body") is not None:
                    hits.append(m)
        got = hits[0] if len(hits) == 1 else None
        self._impl_cache[key] = got
        return got

    def _class_by_name(self, nm: str):
        nm = nm.lstrip("\\").rsplit("\\", 1)[-1].lower()
        return self._classes.get(self._aliases.get(nm, nm))

    # ------------------------------------------------------------------ request objects / sources
    def _req_vars(self, fn) -> set:
        """Variable / property paths of function `fn` that hold the request object."""
        got = self._req_cache.get(fn.id)
        if got is not None:
            return got
        out: set = set()
        for p in (self._params(fn) if fn.type != "program" else []):
            ty = self._type_name(p.child_by_field_name("type"))
            nm = p.child_by_field_name("name")
            if nm is not None and ty and REQ_TYPE_RE.search(ty):
                out.add(node_text(nm, self.src))
        if fn.type != "program":
            for n in self._nodes(fn):
                if n.type == "assignment_expression":
                    l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                    if l is not None and l.type == "variable_name" and r is not None and \
                            REQ_EXPR_RE.match(re.sub(r"\s+", "", node_text(r, self.src))):
                        out.add(node_text(l, self.src))
        self._req_cache[fn.id] = out
        return out

    def _handler_class(self, cls) -> bool:
        """The class consumes queue messages (Symfony Messenger handler, AMQP consumer)."""
        if cls is None:
            return False
        got = self._handler_cache.get(cls.id)
        if got is None:
            heads = [node_text(c, self.src) for c in cls.named_children
                     if c.type in {"attribute_list", "base_clause", "class_interface_clause"}]
            got = any(MSG_HANDLER_RE.search(h) for h in heads)
            if not got:
                for m in self._nodes_of(cls, {"method_declaration"}):
                    if any(MSG_HANDLER_RE.search(node_text(c, self.src)) for c in m.named_children
                           if c.type == "attribute_list"):
                        got = True
                        break
            self._handler_cache[cls.id] = got
        return got

    def _nodes_of(self, root, types):
        return [x for x in iter_nodes(root) if x.type in types]

    def _msg_vars(self, fn) -> dict:
        """Parameters of `fn` that hold a queue message: {name: class node or None}."""
        got = self._msg_cache.get(fn.id)
        if got is not None:
            return got
        out: dict = {}
        if fn.type in {"method_declaration", "function_definition", "anonymous_function"}:
            cls = self._class_of_fn(fn) if fn.type == "method_declaration" else None
            for p in self._params(fn):
                ty = self._type_name(p.child_by_field_name("type"))
                nm = p.child_by_field_name("name")
                if nm is None or not ty:
                    continue
                short = ty.lstrip("\\").rsplit("\\", 1)[-1]
                if MSG_TYPE_RE.search(ty):
                    out[node_text(nm, self.src)] = None
                elif cls is not None and self._handler_class(cls) and short.lower() not in SCALAR_TYPES and \
                        not REQ_TYPE_RE.search(ty):
                    out[node_text(nm, self.src)] = self._class_by_name(short)
        self._msg_cache[fn.id] = out
        return out

    def _msg_member(self, n):
        """(is a queue-message variable, its class node) for an expression."""
        if n is None or n.type != "variable_name":
            return False, None
        a = n.parent
        while a is not None:
            if a.type in FUNCTION_LIKE:
                mv = self._msg_vars(a)
                nm = node_text(n, self.src)
                if nm in mv:
                    return True, mv[nm]
                return False, None
            a = a.parent
        return False, None

    def _class_req_props(self, cls) -> set:
        out = set()
        for c in self._chain(cls):
            for (cid, nm), ty in self._ptype.items():
                if cid == c.id and REQ_TYPE_RE.search(ty):
                    out.add("$this." + nm)
        return out

    def _is_reqobj(self, n) -> bool:
        if n is None:
            return False
        txt = re.sub(r"\s+", "", node_text(n, self.src))
        if REQ_NAME_RE.match(txt) or REQ_EXPR_RE.match(txt):
            return True
        p = self.path_of(n)
        a = n.parent
        while a is not None:
            if a.type in FUNCTION_LIKE or a.type == "program":
                if p and p in self._req_vars(a):
                    return True
                if p and p.startswith("$this.") and a.type != "program":
                    if p in self._class_req_props(self._class_of_fn(a)):
                        return True
            a = a.parent
        return False

    def is_source(self, n) -> str | None:
        src = self.src
        t = n.type
        if t == "variable_name":
            nm = node_text(n, src)[1:]
            if nm in SUPERGLOBALS:
                return f"${nm}"
        if t == "subscript_expression" and n.named_children:
            base = n.named_children[0]
            bn = node_text(base, src)
            if bn[1:] in SUPERGLOBALS:
                txt = node_text(n, src)
                return None if self._read_validated(n, txt) else txt
            if bn == "$_SERVER" and len(n.named_children) > 1:
                key = string_value(n.named_children[1], src)
                if key and SERVER_KEY_RE.match(key):
                    return node_text(n, src)
            if base.type in {"variable_name", "member_access_expression"} and self._is_reqobj(base) and \
                    re.search(r"(?i)wp_rest_request|\$request$", bn) is not None and len(n.named_children) > 1:
                return node_text(n, src)  # WP_REST_Request / Laravel Request implement ArrayAccess
        if t in {"member_access_expression", "nullsafe_member_access_expression"}:
            obj = n.child_by_field_name("object")
            nm = n.child_by_field_name("name")
            if obj is not None and nm is not None and self._is_reqobj(obj):
                name = node_text(nm, src)
                if name.lower() not in REQ_PROP_SKIP and name not in {"attributes"}:
                    return node_text(n, src)
            if obj is not None and nm is not None:
                is_msg, mcls = self._msg_member(obj)
                if is_msg:
                    ty = self._ptype.get((mcls.id, node_text(nm, src)), "") if mcls is not None else ""
                    if ty.lstrip("?").lower() not in NUMERIC_TYPES:
                        return "queue message " + node_text(n, src)
        if t in CALL_TYPES:
            recv, name = call_name(n, src)
            args = call_args(n)
            low = name.lower()
            if t == "function_call_expression":
                if name == "file_get_contents" and args and (string_value(args[0], src) or "").startswith("php://input"):
                    return "php://input"
                if name == "request" and args:
                    return node_text(n, src)
                if name in {"getallheaders", "apache_request_headers"}:
                    return f"{name}()"
                if name in {"get_query_var"} and args:
                    return node_text(n, src)
                if name in {"filter_input", "filter_input_array"} and args and \
                        re.match(r"INPUT_(?:GET|POST|COOKIE|REQUEST)", node_text(args[0], src)):
                    if len(args) < 3 or re.search(r"FILTER_(?:UNSAFE_RAW|DEFAULT)", node_text(args[2], src)):
                        return node_text(n, src)
                return None
            obj = n.child_by_field_name("object") if t != "scoped_call_expression" else None
            if t == "scoped_call_expression" and recv.rsplit("\\", 1)[-1] in {"Request", "Input"} and low in REQ_METHODS:
                return node_text(n, src)
            if obj is None:
                return None
            if low in MSG_BODY_METHODS and self._msg_member(obj)[0] and self._msg_member(obj)[1] is None:
                return "queue message " + node_text(n, src)
            if low in REQ_METHODS and self._is_reqobj(obj):
                if low in {"validated", "getcontent", "getbody", "geturi", "getheaders", "getheader", "getpathinfo", "bearertoken", "getbearertoken"} or args or \
                        low in {"all", "json", "post", "query", "input", "getqueryparams", "getparsedbody",
                                "getattributes", "getcookieparams", "getuploadedfiles", "getbodyparams", "get_params",
                                "get_json_params", "get_query_params", "get_body_params", "get_url_params",
                                "get_body", "toarray", "getpayload", "allfiles", "getrawinput", "getjson",
                                "getserverparams", "getquerystring", "getrequesturi", "getrawbody", "getfiles"}:
                    if low in {"getattribute", "get_attribute"} and args:
                        key = string_value(args[0], src) or ""
                        if ATTR_INTERNAL_RE.match(key):
                            return None
                    return node_text(n, src)
            if low in CI_INPUT_METHODS and re.sub(r"\s+", "", node_text(obj, src)) in {"$this->input", "$CI->input"}:
                return node_text(n, src)
            if low in {"get", "all", "has", "getint", "getalnum", "getdigits"} and low in {"get", "all"} and \
                    obj.type in {"member_access_expression", "nullsafe_member_access_expression"}:
                bag = node_text(obj.child_by_field_name("name"), src)
                if bag in SYMFONY_BAGS and self._is_reqobj(obj.child_by_field_name("object")):
                    key = (string_value(args[0], src) or "") if args else ""
                    if bag == "attributes" and key.startswith("_") and key not in {"_locale", "_format"}:
                        return None  # `_route`, `_controller`, `_sylius`...: routing config, not the URL
                    return node_text(n, src)
        return None

    # ------------------------------------------------------------------ paths
    def _key_of(self, idx) -> str:
        if idx is None:
            return "*"
        if idx.type == "name":
            return node_text(idx, self.src).replace(".", "\u00b7")
        if idx.type == "integer":
            return node_text(idx, self.src)
        sv = string_value(idx, self.src)
        if sv is not None:
            return sv.replace(".", "\u00b7")
        if idx.type == "parenthesized_expression" and idx.named_children:
            return self._key_of(idx.named_children[0])
        return "*"

    def path_of(self, n) -> str | None:
        t = n.type
        if t == "variable_name":
            return node_text(n, self.src)
        if t == "parenthesized_expression" and n.named_children:
            return self.path_of(n.named_children[0])
        if t in {"member_access_expression", "nullsafe_member_access_expression"}:
            obj, nm = n.child_by_field_name("object"), n.child_by_field_name("name")
            base = self.path_of(obj) if obj is not None else None
            if base is None or nm is None:
                return None
            return base + "." + (node_text(nm, self.src) if nm.type == "name" else "*")
        if t == "subscript_expression":
            kids = n.named_children
            if not kids:
                return None
            base = self.path_of(kids[0])
            if base is None:
                return None
            return base + "." + self._key_of(kids[1] if len(kids) > 1 else None)
        if t == "scoped_property_access_expression":
            scope, nm = n.child_by_field_name("scope"), n.child_by_field_name("name")
            if scope is not None and nm is not None and node_text(scope, self.src).lower() in {"self", "static"}:
                return "$this." + node_text(nm, self.src).lstrip("$")
        return None

    # ------------------------------------------------------------------ evaluation
    def tainted(self, n, env) -> str | None:
        f = self._collapse(self.comp(n, env))
        return f[0] if f else None

    def fact(self, n, env):
        return self._collapse(self.comp(n, env))

    def comp(self, n, env) -> dict:
        """Composite value of expression `n` under env dict `env`."""
        if n is None:
            return {}
        src = self.src
        t = n.type
        if t in CALL_TYPES and t != "function_call_expression":
            v = self._validate_comp(n)
            if v is not None:
                return v
        s = self.is_source(n)
        if s:
            return {"": (s, True)}
        if t == "variable_name":
            nm = node_text(n, src)
            c = _lookup(env, nm)
            if not c and "$*" in env and env["$*"] is not None and nm[1:] not in SUPERGLOBALS and nm != "$this":
                return {"": env["$*"]}
            return c
        if t in {"parenthesized_expression", "argument"} and n.named_children:
            return self.comp(n.named_children[-1], env)
        if t == "unary_op_expression":
            return self.comp(n.named_children[-1], env) if node_text(n, src).startswith("@") and n.named_children else {}
        if t == "cast_expression":
            if self.CAST_KILLS and CAST_KILL_RE.match(node_text(n, src)):
                return {}
            inner = self.comp(n.named_children[-1], env)
            if re.match(r"(?i)^\(\s*string\s*\)", node_text(n, src)):
                return self._tagged(self._whole(inner))  # still request data, but no longer an array (NoSQL operators)
            if re.match(r"(?i)^\(\s*binary\s*\)", node_text(n, src)):
                return self._whole(inner)
            return inner
        if t == "binary_expression":
            op = n.child_by_field_name("operator")
            ot = op.type if op is not None else ""
            l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
            if ot == ".":
                return self._concat(concat_parts(n), env)
            if ot == "??":
                return self._merge(dict(self.comp(l, env)), self.comp(r, env))
            if ot == "+" and (l is not None and l.type == "array_creation_expression" or
                              r is not None and r.type == "array_creation_expression" or self.OVERRIDE):
                if self.OVERRIDE:
                    return self._override([self.comp(r, env), self.comp(l, env)])  # the left operand wins
                return self._merge(dict(self.comp(l, env)), self.comp(r, env))
            return {}
        if t == "conditional_expression":
            body, alt = n.child_by_field_name("body"), n.child_by_field_name("alternative")
            cond = n.child_by_field_name("condition")
            out: dict = {}
            if body is None and cond is not None:
                self._merge(out, self.comp(cond, env))
            elif body is not None:
                self._merge(out, self.comp(body, env))
            if alt is not None:
                self._merge(out, self.comp(alt, env))
            return out
        if t == "match_expression":
            out = {}
            body = n.child_by_field_name("body")
            for arm in (body.named_children if body is not None else []):
                ret = arm.child_by_field_name("return_expression")
                if ret is not None:
                    self._merge(out, self.comp(ret, env))
            return out
        if t in {"encapsed_string", "heredoc", "heredoc_body", "shell_command_expression"}:
            parts = concat_parts(n) if t != "heredoc_body" else list(n.named_children)
            return self._concat(parts, env)
        if t in {"subscript_expression", "member_access_expression", "nullsafe_member_access_expression",
                 "scoped_property_access_expression"}:
            if t == "subscript_expression" and n.named_children and \
                    node_text(n.named_children[0], src)[1:] in SUPERGLOBALS:
                return {}  # validated read (is_source returned None): do not fall back to the whole $_GET
            p = self.path_of(n)
            if p is not None:
                got = _lookup(env, p)
                if t == "subscript_expression" and len(n.named_children) > 1 and                         self._key_of(n.named_children[1]) in SERVER_FILE_KEYS and                         (not got or all(f[0].startswith("$_FILES") for f in got.values())) and                         (p.startswith("$_FILES.") or got):
                    return {}  # tmp_name / size / error of an upload are set by the server, not by the client
                if got or p.split(".")[0][1:] not in SUPERGLOBALS:
                    return got
                # `$_FILES['f']['name']`: nothing stored under that path, the value is part of the superglobal read
            if t == "scoped_property_access_expression":
                return {}
            base = n.named_children[0] if n.named_children else None
            bc = self.comp(base, env)
            if t == "subscript_expression":
                return _select(bc, self._key_of(n.named_children[1] if len(n.named_children) > 1 else None))
            nm = n.child_by_field_name("name")
            return _select(bc, node_text(nm, src)) if nm is not None and nm.type == "name" else self._whole(bc)
        if t == "array_creation_expression":
            return self._array(n, env)
        if t == "object_creation_expression":
            return self._new(n, env)
        if t in {"clone_expression", "reference_assignment_expression"} and n.named_children:
            return self.comp(n.named_children[-1], env)
        if t == "assignment_expression":
            return self.comp(n.child_by_field_name("right"), env)
        if t == "sequence_expression" and n.named_children:
            return self.comp(n.named_children[-1], env)
        if t == "dynamic_variable_name" or t == "complex_variable" or t == "{":
            return {}
        if t == "variadic_unpacking" and n.named_children:
            return self._whole(self.comp(n.named_children[0], env))
        if t in CALL_TYPES:
            return self._call(n, env)
        return {}

    def _validate_comp(self, n):
        """`$request->validate([...rules...])`: the returned array keeps the request values, except the keys whose
        rule restricts the value to a number / enumeration / fixed format (those cannot carry an injection)."""
        recv, name = call_name(n, self.src)
        if name != "validate" or n.type == "scoped_call_expression":
            return None
        obj = n.child_by_field_name("object")
        if obj is None or not self._is_reqobj(obj):
            return None
        args = call_args(n)
        if not args or args[0].type != "array_creation_expression":
            return None
        out = {}
        for el in args[0].named_children:
            kids = el.named_children
            if el.type != "array_element_initializer" or len(kids) != 2:
                continue
            key = string_value(kids[0], self.src)
            if key is None:
                continue
            if SAFE_RULE_RE.search(node_text(kids[1], self.src)):
                continue
            out["." + key.split(".")[0].replace(".", "·")] = (node_text(n, self.src), True)
        return out

    def _concat(self, parts, env) -> dict:
        if not parts:
            return {}
        facts = []
        first_tainted = False
        for i, c in enumerate(parts):
            if c.type in {"string_content", "escape_sequence", "string", "string_value", "heredoc_start",
                          "heredoc_end"}:
                continue
            f = self._collapse(self.comp(c, env))
            if f is None:
                continue
            if "sqlq" in _cleared(f[0]):
                f = self._quoted_context(f, parts, i)
            facts.append(f)
            if i == 0:
                first_tainted = f[1]
        if not facts:
            return {}
        best = facts[0]
        inter = frozenset.intersection(*[_cleared(f[0]) for f in facts])
        if _cleared(best[0]) != inter:
            best = (_set_cleared(best[0], inter), best[1])
        return {"": (best[0], self._lead_of_parts(parts, env, first_tainted, best))}

    def _literal_text(self, c):
        if c is None:
            return None
        if c.type == "string_content":
            return node_text(c, self.src)
        if c.type == "string":
            t = node_text(c, self.src)
            return t[1:-1] if len(t) >= 2 else ""
        return None

    def _quoted_context(self, f, parts, i):
        """An escaper that needs a string literal around the value (addslashes, esc_sql, real_escape_string): it counts
        only when the neighbouring literal text puts the value between matching quotes."""
        pt = self._literal_text(parts[i - 1]) if i > 0 else None
        nt = self._literal_text(parts[i + 1]) if i + 1 < len(parts) else None
        if pt and nt and pt[-1] in "'\"" and nt[0] == pt[-1]:
            return (_set_cleared(f[0], (_cleared(f[0]) - {"sqlq"}) | {"sql"}), f[1])
        return f

    def _lead_of_parts(self, parts, env, first_tainted, best) -> bool:
        """Request data controls the start of the value (scheme / host)."""
        first = parts[0]
        if first.type == "subscript_expression" and _own_host(node_text(first, self.src)):
            return False
        if first.type in {"string_content", "string"}:
            if len(parts) > 1 and parts[1].type == "subscript_expression" and _own_host(node_text(parts[1], self.src)):
                return False
            lit = node_text(first, self.src).strip("'\"")
            if re.fullmatch(r"(?i)(?:https?:)?//|[a-z]+://", lit) and len(parts) > 1:
                f = self._collapse(self.comp(parts[1], env))
                return bool(f)
            return False
        return bool(first_tainted)

    def _array(self, n, env) -> dict:
        out: dict = {}
        for el in n.named_children:
            if el.type == "array_element_initializer":
                kids = el.named_children
                if len(kids) == 2 and not any(c.type in {"by_ref"} for c in kids):
                    key = self._key_of(kids[0])
                    sub = self.comp(kids[1], env)
                    for k, f in sub.items():
                        out[f".{key}" + k] = self._join(out.get(f".{key}" + k), f)
                elif kids:
                    last = kids[-1]
                    if last.type == "variadic_unpacking":
                        sub = _prefixed(self._element(self.comp(last.named_children[0], env)) if last.named_children else {}, ".*")
                    else:
                        sub = _prefixed(self.comp(last.named_children[0] if last.type == "by_ref" and last.named_children
                                                  else last, env), ".*")
                    self._merge(out, sub)
            elif el.type == "variadic_unpacking" and el.named_children:
                self._merge(out, _prefixed(self._element(self.comp(el.named_children[0], env)), ".*"))
        return out

    # ------------------------------------------------------------------ calls
    def _args_by_param(self, call, F, env):
        """{param variable name: composite} for the arguments of `call` against the params of F."""
        params = self._params(F)
        names = [node_text(p.child_by_field_name("name"), self.src) for p in params]
        numeric = {nm for p, nm in zip(params, names)
                   if self._type_name(p.child_by_field_name("type")).lower() in NUMERIC_TYPES}  # `int $id` coerces: no payload
        out = {}
        pos = 0
        args = call.child_by_field_name("arguments")
        if args is None:
            args = next((c for c in call.named_children if c.type == "arguments"), None)
        for a in (args.named_children if args is not None else []):
            if a.type != "argument":
                continue
            nm = a.child_by_field_name("name")
            vals = [c for c in a.named_children if nm is None or c.id != nm.id]
            if not vals:
                continue
            v = vals[-1]
            if v.type == "variadic_unpacking":
                break
            if nm is not None:
                pn = "$" + node_text(nm, self.src)
            else:
                if pos >= len(names):
                    break
                pn = names[pos]
                pos += 1
            if pn in numeric:
                continue
            c = self.comp(v, env)
            if c:
                out[pn] = c
        return out

    def _resolve(self, n):
        """(function node, class node, receiver node, certain) for a call / `new` to something defined in this file."""
        t = n.type
        src = self.src
        if t == "function_call_expression":
            fn = n.child_by_field_name("function")
            if fn is None or fn.type not in {"name", "qualified_name"}:
                return None
            nm = node_text(fn, src).lstrip("\\").rsplit("\\", 1)[-1].lower()
            fs = self._fns.get(nm)
            return (fs[0], None, None, True) if fs and len(fs) == 1 else None
        if t == "object_creation_expression":
            cn = next((c for c in n.named_children if c.type in {"name", "qualified_name"}), None)
            if cn is None:
                return None
            cname = node_text(cn, src).lstrip("\\")
            if cname.lower() in {"self", "static"}:
                cls = self._class_of_fn(enclosing(n, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
            else:
                cls = self._class_by_name(cname)
            if cls is None:
                return None
            m = self._find_method(cls, "__construct")
            return (m, cls, None, True) if m is not None else None
        if t in {"member_call_expression", "nullsafe_member_call_expression"}:
            obj = n.child_by_field_name("object")
            nm = node_text(n.child_by_field_name("name"), src)
            if obj is None or n.child_by_field_name("name").type != "name":
                return None
            if node_text(obj, src) == "$this":
                cls = self._class_of_fn(enclosing(n, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
                m = self._find_method(cls, nm)
                if m is not None:
                    return (m, self._class_of_fn(m), obj, True)
                return None
            cls = self._class_of_expr(obj)
            if cls is not None:
                m = self._find_method(cls, nm)
                return (m, self._class_of_fn(m), obj, True) if m is not None else None
            low = nm.lower()
            if low in NO_FALLBACK_METHODS:
                return None
            hits = [(c, m) for c in self._classes.values() for m in [self._cmethods.get(c.id, {}).get(low)] if m]
            if len(hits) == 1:
                return (hits[0][1], hits[0][0], obj, False)
            return None
        if t == "scoped_call_expression":
            scope = n.child_by_field_name("scope")
            nm = node_text(n.child_by_field_name("name"), src)
            if scope is None:
                return None
            st = node_text(scope, src).lstrip("\\")
            here = self._class_of_fn(enclosing(n, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
            if st.lower() in {"self", "static"}:
                cls = here
            elif st.lower() == "parent":
                cls = None
                for pn in self._parents.get(here.id, []) if here is not None else []:
                    cls = self._classes.get(pn)
                    if cls is not None and self._find_method(cls, nm) is not None:
                        break
            else:
                cls = self._class_by_name(st)
            m = self._find_method(cls, nm) if cls is not None else None
            if m is None:
                return None
            return (m, self._class_of_fn(m), None, True)
        return None

    def _var_types(self, fn) -> dict:
        got = self._vt_cache.get(fn.id)
        if got is not None:
            return got
        out: dict = {}
        if fn.type != "program":
            for p in self._params(fn):
                ty = self._type_name(p.child_by_field_name("type"))
                nm = p.child_by_field_name("name")
                if ty and nm is not None and self._class_by_name(ty) is not None:
                    short = ty.lower().rsplit("\\", 1)[-1]
                    out[node_text(nm, self.src)] = self._aliases.get(short, short)
        for n in self._nodes(fn):
            if n.type == "assignment_expression":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if l is None or r is None or l.type != "variable_name":
                    continue
                cn = self._new_class_name(r)
                if cn:
                    k = node_text(l, self.src)
                    if k in out and out[k] != cn:
                        out[k] = ""
                    else:
                        out[k] = cn
        self._vt_cache[fn.id] = out
        return out

    def _new_class_name(self, r) -> str:
        """Class name produced by `new C`, `C::make()` (static factory returning self) in expression `r`."""
        if r.type == "object_creation_expression":
            cn = next((c for c in r.named_children if c.type in {"name", "qualified_name"}), None)
            if cn is not None:
                nm = node_text(cn, self.src).lstrip("\\").rsplit("\\", 1)[-1].lower()
                if nm in {"self", "static"}:
                    c = enclosing(r, CLASS_TYPES)
                    return self._name(c).lower() if c is not None else ""
                nm = self._aliases.get(nm, nm)
                return nm if nm in self._classes else ""
        if r.type == "scoped_call_expression":
            res = self._resolve(r)
            if res is not None:
                m, cls, _, _ = res
                rt = self._type_name(m.child_by_field_name("return_type"))
                if rt.lower() in {"self", "static"} and cls is not None:
                    return self._name(cls).lower()
                if rt and self._class_by_name(rt) is not None:
                    return rt.lower().rsplit("\\", 1)[-1]
                if cls is not None and re.search(r"return\s+new\s+(?:self|static|" + re.escape(self._name(cls)) + r")\b",
                                                 node_text(m, self.src)):
                    return self._name(cls).lower()
        return ""

    def type_name_of(self, e) -> str:
        """Lower-case short class name of the value of a receiver expression as far as the file says (declared parameter type,
        `new C`, typed property, `$this`), whether or not the class is defined in this file; '' when unknown."""
        try:
            t = e.type
            if t == "parenthesized_expression" and e.named_children:
                return self.type_name_of(e.named_children[0])
            if t == "object_creation_expression":
                return (self._new_class_name(e) or "").lower().rsplit("\\", 1)[-1]
            if t == "variable_name":
                nm = node_text(e, self.src)
                if nm == "$this":
                    c = self._class_of_fn(enclosing(e, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
                    n = c.child_by_field_name("name") if c is not None else None
                    return node_text(n, self.src).lower() if n is not None else ""
                a = e.parent
                while a is not None:
                    if a.type in FUNCTION_LIKE or a.type == "program":
                        if a.type != "program":
                            for p in self._params(a):
                                pn = p.child_by_field_name("name")
                                if pn is not None and node_text(pn, self.src) == nm:
                                    ty = self._type_name(p.child_by_field_name("type"))
                                    if ty:
                                        short = ty.lower().rsplit("\\", 1)[-1]
                                        return self._aliases.get(short, short)
                        for n in self._nodes(a):
                            if n.type == "assignment_expression":
                                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                                if l is not None and r is not None and l.type == "variable_name" and node_text(l, self.src) == nm:
                                    cn = self._new_class_name(r)
                                    if cn:
                                        return cn.lower().rsplit("\\", 1)[-1]
                    a = a.parent
                return ""
            if t in {"member_access_expression", "nullsafe_member_access_expression"}:
                obj, nm = e.child_by_field_name("object"), e.child_by_field_name("name")
                if obj is not None and nm is not None and node_text(obj, self.src) == "$this":
                    cls = self._class_of_fn(enclosing(e, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
                    for c in self._chain(cls):
                        ty = self._ptype.get((c.id, node_text(nm, self.src)))
                        if ty:
                            short = ty.lower().rsplit("\\", 1)[-1]
                            return self._aliases.get(short, short)
        except Exception:  # noqa: BLE001
            return ""
        return ""

    def _class_of_expr(self, e):
        t = e.type
        if t == "parenthesized_expression" and e.named_children:  # `(new Importer($db))->run($job)`
            return self._class_of_expr(e.named_children[0])
        if t == "variable_name":
            nm = node_text(e, self.src)
            if nm == "$this":
                return self._class_of_fn(enclosing(e, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
            a = e.parent
            while a is not None:
                if a.type in FUNCTION_LIKE or a.type == "program":
                    ty = self._var_types(a).get(nm)
                    if ty:
                        return self._classes.get(ty)
                a = a.parent
            return None
        if t in {"member_access_expression", "nullsafe_member_access_expression"}:
            obj, nm = e.child_by_field_name("object"), e.child_by_field_name("name")
            if obj is not None and nm is not None and node_text(obj, self.src) == "$this":
                cls = self._class_of_fn(enclosing(e, FUNCTION_LIKE - {"arrow_function", "anonymous_function"}))
                for c in self._chain(cls):
                    ty = self._ptype.get((c.id, node_text(nm, self.src)))
                    if ty:
                        return self._class_by_name(ty)
                # `$this->p = new C` anywhere in the class
                for c in self._chain(cls):
                    for n in iter_nodes(c):
                        if n.type == "assignment_expression":
                            l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                            if l is not None and r is not None and node_text(l, self.src) == node_text(e, self.src):
                                cn = self._new_class_name(r)
                                if cn:
                                    return self._classes.get(cn)
                                if r.type == "variable_name":  # `$this->p = $p` with a typed parameter
                                    fn = enclosing(n, FUNCTION_LIKE - {"arrow_function", "anonymous_function"})
                                    ty = self._var_types(fn).get(node_text(r, self.src)) if fn is not None else None
                                    if ty:
                                        return self._classes.get(ty)
            return None
        cn = self._new_class_name(e)
        if cn:
            return self._classes.get(cn)
        if t in {"member_call_expression", "scoped_call_expression", "function_call_expression"}:
            res = self._resolve(e)
            if res is not None:
                rt = self._type_name(res[0].child_by_field_name("return_type"))
                if rt:
                    return self._class_by_name(rt) if rt.lower() not in {"self", "static"} else res[1]
        return None

    def _call(self, n, env) -> dict:
        src = self.src
        t = n.type
        recv, name = call_name(n, src)
        low = name.lower()
        args = call_args(n)
        if low in self.SAN:
            return {}
        if t == "function_call_expression" and self.KIND_SAN and args and low in {"filter_var", "ldap_escape"}:
            return self._filter_or_ldap(low, args, env)
        if self.KIND_SAN and low in self.KIND_SAN and args and self._resolve(n) is None:
            ai = 1 if low in LINKED_ESCAPERS and len(args) > 1 else 0  # mysqli_real_escape_string($link, $value)
            return self._mark(self._whole(self.comp(args[ai], env)), self.KIND_SAN[low])
        if t == "function_call_expression":
            r = self._builtin(n, name, low, args, env)
            if r is not None:
                return r
        res = self._resolve(n)
        if res is not None:
            return self._inline_call(n, res, env)  # a same-file `cleanX()` is judged by its body, not its name
        kinds = self.KIND_SAN.get(low) if self.KIND_SAN else None
        if kinds is not None:
            ai = 1 if low in LINKED_ESCAPERS and len(args) > 1 else 0  # mysqli_real_escape_string($link, $value)
            return self._mark(self._whole(self.comp(args[ai], env)), kinds) if args else {}
        if self._sanitizes(low, name):
            ks = frozenset(k for w, k in NAME_KINDS if w in low) if self.KIND_SAN else frozenset()
            if ks and args:
                return self._mark(self._whole(self.comp(args[0], env)), ks)  # `escapeHtml()`: protects what its name says
            return {}
        obj = n.child_by_field_name("object") if t in {"member_call_expression", "nullsafe_member_call_expression"} else None
        if obj is not None:
            oc = self.comp(obj, env)
            if oc and low in CARRY_METHODS:
                if low in {"get", "first", "last", "value"} and args:
                    key = self._key_of(args[0]) if low == "get" else "*"
                    sel = _select(oc, key)
                    return sel if sel else {}
                return oc if low in {"all", "toarray", "only", "except", "json", "values", "getiterator",
                                     "getarraycopy"} else self._whole(oc)
            if low in {"map", "filter", "each", "reject", "transform", "flatmap", "mapwithkeys", "sortby", "unique",
                       "values", "keyby", "sort", "reverse", "merge", "collect", "pluck"} and oc:
                return self._whole(oc) if low != "pluck" else self._whole(oc)
        return {}

    def _filter_or_ldap(self, low, args, env) -> dict:
        src = self.src
        inner = self._whole(self.comp(args[0], env))
        if low == "filter_var":
            fl = node_text(args[1], src) if len(args) > 1 else ""
            if FILTER_NARROW_RE.search(fl):
                return {}
            if FILTER_HTML_RE.search(fl):
                return self._mark(inner, frozenset({"xss"}))
            return inner  # URL / e-mail / regexp / default filter: still request data
        fl = node_text(args[2], src).strip() if len(args) > 2 else ""
        if not fl or fl == "0":
            return self._mark(inner, frozenset({"ldap", "ldapdn"}))
        ks = set()
        if "LDAP_ESCAPE_FILTER" in fl or fl in {"1", "3"}:
            ks.add("ldap")
        if "LDAP_ESCAPE_DN" in fl or fl in {"2", "3"}:
            ks.add("ldapdn")
        return self._mark(inner, frozenset(ks))

    def _tagged(self, comp: dict) -> dict:
        """Facts forced to a scalar (cast, strval, is_string guard): operator arrays cannot get through."""
        return {k: (self._tag(f[0], "scalar-checked"), f[1]) for k, f in comp.items()}

    def _scalar_checked(self, sc) -> set:
        got = self._sc_cache.get(sc.id)
        if got is not None:
            return got
        top = not self._scal_busy  # a result cut short by a call cycle is not remembered
        out = self._scalar_checked_raw(sc)
        if top:
            self._sc_cache[sc.id] = out
        return out

    def _scalar_checked_raw(self, sc) -> set:
        """Paths tested with is_string() / is_scalar() / !is_array() somewhere in the scope."""
        out = set()
        for n in self._nodes(sc):
            if n.type in CALL_TYPES and call_name(n, self.src)[1].lower() in {"is_string", "is_scalar", "is_array"} \
                    and call_args(n):
                pp = self.path_of(call_args(n)[0])
                if pp:
                    out.add(pp)
            if sc.type != "program" and (n.type in CALL_TYPES or n.type == "object_creation_expression"):
                res = self._resolve(n)
                if res is None or not res[3] or res[0].id == sc.id or res[0].id in self._scal_busy:
                    continue
                self._scal_busy.add(res[0].id)
                try:
                    callee = self._scalar_checked(res[0])
                finally:
                    self._scal_busy.discard(res[0].id)
                if callee:
                    names = [node_text(pp.child_by_field_name("name"), self.src) for pp in self._params(res[0])]
                    for i, a in enumerate(call_args(n)):
                        if i < len(names) and names[i] in callee:
                            pa = self.path_of(a)
                            if pa:
                                out.add(pa)
        return out

    def _builtin(self, n, name, low, args, env):
        """Value of well-known functions, or None when `name` is not one."""
        src = self.src
        if low == "strval" and args:
            return self._tagged(self._whole(self.comp(args[0], env)))
        if low == "array_map" and len(args) >= 2:
            cb = args[0]
            arrs = [self.comp(a, env) for a in args[1:]]
            if cb.type in {"anonymous_function", "arrow_function"}:
                ret = self._closure_value(cb, [self._element(a) for a in arrs], env)
                return _prefixed(ret, ".*") if ret else {}
            cbn = (string_value(cb, src) or "").lstrip("\\")
            if cbn and self.KIND_SAN and cbn.lower() in self.KIND_SAN:
                merged: dict = {}
                for a in arrs:
                    self._merge(merged, a)
                return self._mark(merged, self.KIND_SAN[cbn.lower()])
            if cbn and (cbn.lower() in self.SAN or SANITIZER_NAME_RE.match(cbn)):
                return {}
            out: dict = {}
            for a in arrs:
                self._merge(out, a)
            return out
        if low in {"array_filter", "array_values", "array_slice", "array_unique", "array_reverse", "array_pad",
                   "array_splice", "iterator_to_array", "array_chunk", "array_flip", "collect", "array_diff",
                   "array_diff_key", "array_intersect_key", "array_intersect", "natsort"} and args:
            return dict(self.comp(args[0], env))
        if low in {"array_merge", "array_replace", "array_merge_recursive"}:
            if self.OVERRIDE:
                return self._override([self.comp(a, env) for a in args])
            out = {}
            for a in args:
                self._merge(out, self.comp(a, env))
            return out
        if low in {"current", "reset", "end", "array_pop", "array_shift", "next", "prev"} and args:
            return self._element(self.comp(args[0], env))
        if low in {"implode", "join"} and args:
            return self._whole(self.comp(args[-1], env)) if len(args) == 2 and args[0].type != "array_creation_expression" \
                else self._whole(self.comp(args[0], env))
        if low == "compact":
            out = {}
            for a in args:
                k = string_value(a, src)
                if k:
                    sub = _lookup(env, "$" + k)
                    for rel, f in sub.items():
                        out[f".{k}" + rel] = f
            return out
        if low in {"sprintf", "vsprintf", "printf"} and args:
            return self._sprintf(low, args, env)
        if low in {"call_user_func", "call_user_func_array"} and args:
            return {}
        if low in {"explode", "str_split", "preg_split", "str_getcsv", "mb_str_split"} and args:
            c = self.comp(args[1] if low == "explode" and len(args) > 1 else args[0], env)
            return _prefixed(self._whole(c), ".*") if c else {}
        if low in {"str_replace", "str_ireplace"} and args and ".." in node_text(args[0], src):
            return {}
        if low == "preg_replace" and len(args) == 3:
            kinds = _strip_class_kinds(string_value(args[0], src), string_value(args[1], src))
            if kinds:
                return self._mark(self._whole(self.comp(args[2], env)), kinds)
        if low in DECODERS and args:
            return {k: (_set_cleared(f[0], ()), f[1]) for k, f in self.comp(args[0], env).items()}
        if low == "realpath" and args:
            return self.comp(args[0], env)  # killed through the prefix-check validation (see _validated)
        if low in BUILDERS or low in EXTRA_BUILDERS:
            out = {}
            for a in args:
                f = self._collapse(self.comp(a, env))
                if f and not out:
                    out = {"": f}
            return out
        return None

    def _sprintf(self, low, args, env) -> dict:
        if low == "vsprintf":
            c = self._whole(self.comp(args[-1], env)) if len(args) > 1 else {}
            return c
        fmt = string_value(args[0], self.src)
        if fmt is None:
            for a in args[1:]:
                f = self._collapse(self.comp(a, env))
                if f:
                    return {"": (f[0], False)}
            return {}
        specs = []  # (arg index, conversion)
        nxt = 1
        for m in FMT_RE.finditer(fmt):
            conv = m.group(2)
            if conv == "%":
                continue
            if m.group(1):
                specs.append((int(m.group(1)), conv, m.start(), m.end()))
            else:
                specs.append((nxt, conv, m.start(), m.end()))
                nxt += 1
        best = None
        cleared = None
        for idx, conv, pos, end in specs:
            if conv in NUMERIC_FMT or idx >= len(args):
                continue
            f = self._collapse(self.comp(args[idx], env))
            if f:
                if "sqlq" in _cleared(f[0]) and pos > 0 and end < len(fmt) and fmt[pos - 1] in "'\"" and \
                        fmt[end] == fmt[pos - 1]:
                    f = (_set_cleared(f[0], (_cleared(f[0]) - {"sqlq"}) | {"sql"}), f[1])
                cl = _cleared(f[0])
                cleared = cl if cleared is None else cleared & cl
                lead = f[1] and pos == 0 or bool(re.fullmatch(r"(?i)(?:https?:)?//|[a-z]+://", fmt[:pos])) and f[1]
                best = (f[0], lead) if best is None or lead else best
        if best is not None and cleared is not None and _cleared(best[0]) != cleared:
            best = (_set_cleared(best[0], cleared), best[1])
        return {"": best} if best else {}

    def _closure_value(self, cb, param_comps, env) -> dict:
        """Return composite of closure / arrow function `cb` when its parameters hold `param_comps`."""
        fn = cb
        init = self._capture(cb, env)
        names = [node_text(p.child_by_field_name("name"), self.src) for p in self._params(fn)]
        for i, c in enumerate(param_comps):
            if i < len(names):
                for rel, f in c.items():
                    init[names[i] + rel] = f
        for i, nm in enumerate(names):
            if i >= len(param_comps) or not param_comps[i]:
                for k in [k for k in init if k == nm or k.startswith(nm + ".")]:
                    del init[k]
        key = ("cb", cb.id, tuple(sorted(init.items())))
        if key in self._inl_cache:
            return self._inl_cache[key]
        self._inl_cache[key] = {}
        if self._inl_count >= self.MAX_INLINE or self._depth >= self.MAX_DEPTH:
            return {}
        self._inl_count += 1
        self._depth += 1
        try:
            ret, _ = self._flow(fn, init, False)
        finally:
            self._depth -= 1
        self._inl_cache[key] = ret
        return ret

    def _capture(self, cb, env) -> dict:
        """Initial env of a closure: `use` variables (by value) / the whole parent env for an arrow fn; `$this.*`."""
        init: dict = {}
        if cb.type == "arrow_function":
            init.update({k: f for k, f in env.items() if f is not None})
        else:
            for k, f in env.items():
                if f is not None and (k == "$this" or k.startswith("$this.")):
                    init[k] = f
            for u in cb.named_children:
                if u.type == "anonymous_function_use_clause":
                    for v in iter_nodes(u):
                        if v.type == "variable_name":
                            nm = node_text(v, self.src)
                            for rel, f in _lookup(env, nm).items():
                                init[nm + rel] = f
        return init

    # ------------------------------------------------------------------ same-file calls
    def _inline_call(self, n, res, env) -> dict:
        F, cls, recv, certain = res
        key_extra = ()
        if not certain:
            init = {}
            wb = None
        else:
            by_param = self._args_by_param(n, F, env)
            init = {}
            for pn, c in by_param.items():
                for rel, f in c.items():
                    init[pn + rel] = f
            if recv is not None:
                rp = self.path_of(recv)
                if rp is not None:
                    pre = rp + "."
                    for k, f in env.items():
                        if f is not None and (k == rp or k.startswith(pre)):
                            init["$this" + k[len(rp):]] = f
                    if rp != "$this":
                        pass
        ret, exit_d, init_used = self._run_inline(F, cls, init, n.type == "object_creation_expression")
        if n.type == "object_creation_expression":
            out = {}
            for k, f in exit_d.items():
                if f is not None and k.startswith("$this."):
                    out[k[5:]] = f
            return out
        if not certain:
            return {k: v for k, v in ret.items()}
        return ret

    def _run_inline(self, F, cls, init, is_new):
        base = dict(init)  # no class-wide state here: a local object only has the facts its own writes gave it
        key = ("fn", F.id, tuple(sorted(base.items())))
        hit = self._inl_cache.get(key)
        if hit is not None:
            return hit
        if self._inl_count >= self.MAX_INLINE or self._depth >= self.MAX_DEPTH:
            return {}, {}, base
        self._inl_cache[key] = ({}, {}, base)  # recursion guard
        self._inl_count += 1
        self._depth += 1
        try:
            ret, exit_d = self._flow(F, base, False)
        finally:
            self._depth -= 1
        nm = self._name(F)
        if nm and F.type != "anonymous_function":
            ret = {k: (self._tag(f[0], f"returned by {nm}()"), f[1]) for k, f in ret.items()}
        out = (ret, exit_d, base)
        self._inl_cache[key] = out
        return out

    def _new(self, n, env) -> dict:
        res = self._resolve(n)
        if res is not None:
            return self._inline_call(n, res, env)
        cn = next((c for c in n.named_children if c.type in {"name", "qualified_name"}), None)
        if cn is not None and node_text(cn, self.src).lstrip("\\").rsplit("\\", 1)[-1] in {"ObjectId", "UUID", "Uuid"}:
            return {}  # the constructor rejects anything that is not a valid id
        if cn is not None and node_text(cn, self.src).lstrip("\\").rsplit("\\", 1)[-1] in \
                {"ArrayObject", "ArrayIterator", "Collection", "Fluent", "Stringable", "SplFixedArray", "ParameterBag",
                 "InputBag", "Stringy"}:
            args = call_args(n)
            return self.comp(args[0], env) if args else {}
        return {}

    def _class_seed(self, cls) -> dict:
        out: dict = {}
        for c in self._chain(cls):
            out.update({k: f for k, f in self._props.get(c.id, {}).items()})
        return out

    # ------------------------------------------------------------------ flow
    def _nodes(self, sc):
        """Nodes of a scope in document order; nested functions / closures / classes are separate scopes."""
        if sc.type == "program":
            body = sc
        else:
            body = sc.child_by_field_name("body")
        if body is None:
            return
        stack = [body]
        while stack:
            n = stack.pop()
            yield n
            kids = [c for c in n.children if c.type not in SCOPE_STOP]
            stack.extend(reversed(kids))

    def _validated_busy(self, fn) -> set:
        self._val_busy.add(fn.id)
        try:
            return self._validated(fn)
        finally:
            self._val_busy.discard(fn.id)

    def _validated(self, sc) -> set:
        got = self._val_cache.get(sc.id)
        if got is not None:
            return got
        src = self.src
        out = _Val()
        lim: dict = {}
        out.lim = lim

        def lim_add(path, kinds):
            lim[path] = lim.get(path, frozenset()) | kinds
        rp_vars = set()
        prefix_checks = []
        derived: list = []  # (derived path, source path): `$host = parse_url($url, PHP_URL_HOST)`
        for n in self._nodes(sc):
            if n.type in CALL_TYPES:
                if self._is_validator(n):
                    vargs = call_args(n)[:3]
                    if call_name(n, src)[1].lower() in NEEDLE_FIRST:
                        vargs = vargs[:1]  # the haystack / array is what is searched, not what is confirmed
                    if call_name(n, src)[1] in {"preg_match", "preg_match_all"}:
                        vargs = vargs[1:2]  # the subject is what the match validates, not the pattern
                    for a in vargs:
                        unwrapped = False
                        while a.type == "function_call_expression" and call_name(a, src)[1].lower() in DERIVE_FUNCS \
                                and call_args(a):
                            a = self._plain(call_args(a)[0])  # in_array(parse_url($u, PHP_URL_HOST), ...) checks $u
                            unwrapped = True
                        p = self.path_of(self._plain(a))
                        if p and unwrapped:
                            lim_add(p, REDIRECT_KINDS)  # a host check says nothing about the rest of the value
                        elif p:
                            out.add(p)
                nm = call_name(n, src)[1].lower()
                if nm in {"str_starts_with", "strncmp", "strncasecmp", "startswith", "mb_strpos", "strpos",
                          "stripos", "substr_compare", "str_contains"}:
                    prefix_checks.append(n)
            elif n.type == "assignment_expression":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if l is not None and r is not None and r.type == "function_call_expression" and \
                        call_name(r, src)[1].lower() == "realpath":
                    p = self.path_of(l)
                    if p:
                        rp_vars.add(p)
                if l is not None and r is not None and r.type == "function_call_expression" and                         call_name(r, src)[1].lower() in DERIVE_FUNCS and call_args(r):
                    lp, rp = self.path_of(l), self.path_of(self._plain(call_args(r)[0]))
                    if lp and rp:
                        derived.append((lp, rp))
            elif n.type == "binary_expression":
                op = n.child_by_field_name("operator")
                if op is not None and op.type in {"===", "=="}:
                    l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                    for a, b in ((l, r), (r, l)):
                        if a is not None and a.type == "variable_name" and b is not None and \
                                b.type in {"string", "integer"} and node_text(b, src) not in {"''", '""', "0"}:
                            out.add(node_text(a, src))
                        elif a is not None and a.type == "variable_name" and b is not None and                                 b.type != "variable_name" and OWN_HOST_RE.search(node_text(b, src)):
                            out.add(node_text(a, src))  # compared with the application's own host
            elif n.type == "match_expression" or n.type == "switch_statement":
                cond = n.child_by_field_name("condition")
                if cond is not None:
                    for c in iter_nodes(cond):
                        if c.type == "variable_name":
                            out.add(node_text(c, src))
        for p in self._relative_only(sc):
            lim_add(p, REDIRECT_KINDS)  # a local-path check protects redirects and requests only
        for _ in range(3):
            for lp, rp in derived:
                if lp in out or any(o.startswith(lp + ".") for o in out) or lp in lim or any(o.startswith(lp + ".") for o in lim):
                    lim_add(rp, REDIRECT_KINDS)  # the value was checked after being parsed / normalised from rp
        if sc.type != "program":
            for n in self._nodes(sc):
                if n.type in CALL_TYPES or n.type == "object_creation_expression":
                    res = self._resolve(n)
                    if res is None or not res[3] or res[0].id == sc.id or res[0].id in self._val_busy:
                        continue
                    callee_val = self._validated_busy(res[0])
                    clim = getattr(callee_val, "lim", None) or {}
                    if not callee_val and not clim:
                        continue
                    names = [node_text(pp.child_by_field_name("name"), src) for pp in self._params(res[0])]
                    for i, a in enumerate(call_args(n)):
                        if i < len(names):
                            p = self.path_of(a)
                            if p and names[i] in callee_val:
                                out.add(p)  # the helper validates this parameter: same leniency as check*() names
                            elif p and names[i] in clim:
                                lim_add(p, clim[names[i]])
        for c in prefix_checks:
            a = call_args(c)
            if a:
                p = self.path_of(a[0])
                if p and p in rp_vars:
                    lim_add(p, frozenset({"path"}))  # realpath() + prefix check: a path check only
        self._val_cache[sc.id] = out
        return out

    def _plain(self, a):
        """`$x ?? ''` and `($x)` stand for `$x` when asking which variable a check is about."""
        while a is not None and a.type == "cast_expression" and len(a.named_children) >= 2 and \
                node_text(a.named_children[0], self.src).lower() == "string":
            a = a.named_children[-1]
        while a is not None and (a.type == "parenthesized_expression" and a.named_children or
                                 a.type == "binary_expression" and a.child_by_field_name("operator") is not None and
                                 a.child_by_field_name("operator").type == "??"):
            a = a.named_children[0] if a.type == "parenthesized_expression" else a.child_by_field_name("left")
        return a

    def _relative_only(self, sc) -> set:
        """Paths checked to start with a single `/` (not `//` and not `/` + backslash): only local targets pass."""
        src = self.src
        one, two = set(), set()

        def kind(txt):
            t = txt.strip().strip("'\"")
            if t == "/":
                return 1
            if t.startswith("//") or t.startswith("/" + BSL) or t.startswith("/" + BSL + "x5c"):
                return 2
            return 0

        def idx_kind(txt):
            t = txt.strip().strip("'\"")
            return 1 if t == "/" else 2 if t in {BSL, BSL + BSL, BSL + "x5c"} else 0

        for n in self._nodes(sc):
            if n.type in CALL_TYPES:
                nm = call_name(n, src)[1].lower()
                a = call_args(n)
                if nm in {"str_starts_with", "strncmp", "strpos", "mb_strpos", "stripos", "str_contains", "strstr",
                          "substr_compare", "preg_match"} and len(a) >= 2 and a[1].type in {"string", "encapsed_string"}:
                    pp = self.path_of(a[0])
                    k = kind(node_text(a[1], src))
                    if pp and k == 1:
                        one.add(pp)
                    elif pp and k == 2:
                        two.add(pp)
            elif n.type == "binary_expression":
                op = n.child_by_field_name("operator")
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if op is None or l is None or r is None or op.type not in {"===", "==", "!==", "!="}:
                    continue
                for a, b in ((l, r), (r, l)):
                    if b.type not in {"string", "encapsed_string"}:
                        continue
                    if a.type == "subscript_expression" and len(a.named_children) == 2 and \
                            a.named_children[1].type == "integer":
                        pp = self.path_of(a.named_children[0])
                        i = node_text(a.named_children[1], src)
                        k = idx_kind(node_text(b, src))
                        if pp and i == "0" and k == 1:
                            one.add(pp)
                        elif pp and i == "1" and k:
                            two.add(pp)
                    elif a.type == "function_call_expression" and call_name(a, src)[1].lower() in {"substr", "mb_substr"} \
                            and call_args(a):
                        pp = self.path_of(call_args(a)[0])
                        k = kind(node_text(b, src))
                        if pp and k == 1:
                            one.add(pp)
                        elif pp and k == 2:
                            two.add(pp)
        return one & two

    def _is_blocked(self, path, validated) -> bool:
        if path in validated:
            return True
        parts = path.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[:i]) in validated:
                return True
        return False

    def _scope_init(self, sc, main) -> dict:
        """Starting env of a scope (main runs): seeds from call sites, class state, captures, route params."""
        init: dict = {}
        seeds = self._seeds.get(sc.id)
        if seeds:
            for pn, c in seeds.items():
                for rel, f in c.items():
                    init[pn + rel] = f
        cls = self._class_of_fn(sc) if sc.type != "program" else None
        if cls is not None:
            for k, f in self._class_seed(cls).items():
                init.setdefault(k, f)
        for pn, f in self._route_params(sc).items():
            init.setdefault(pn, f)
        if sc.type in {"anonymous_function", "arrow_function"}:
            parent = self._parent_env(sc)
            init.update(self._capture(sc, parent))
            cb = self._cb_seeds.get(sc.id)
            if cb:
                names = [node_text(p.child_by_field_name("name"), self.src) for p in self._params(sc)]
                for i, c in cb.items():
                    if i < len(names):
                        for rel, f in c.items():
                            init[names[i] + rel] = f
        return init

    def _is_queue_job(self, cls) -> bool:
        """A Laravel-style queued job: implements ShouldQueue or uses the Queueable trait."""
        for c in cls.named_children:
            if c.type in {"class_interface_clause", "base_clause"} and "ShouldQueue" in node_text(c, self.src):
                return True
            if c.type == "declaration_list":
                for u in c.named_children:
                    if u.type == "use_declaration" and "Queueable" in node_text(u, self.src):
                        return True
        return False

    def _extends_controller(self, cls) -> bool:
        """The class extends a framework / base controller (so its public methods are route actions)."""
        for c in cls.named_children:
            if c.type == "base_clause" and "Controller" in node_text(c, self.src):
                return True
        return False

    def _parent_env(self, sc) -> dict:
        n = sc.parent
        while n is not None:
            if n.id in self._snap:
                return self._snap[n.id]
            n = n.parent
        return {}

    def _route_params(self, sc) -> dict:
        """Parameters that carry URL data: Slim `$args`, controller action arguments, route closure arguments."""
        if sc.type == "program":
            return {}
        src = self.src
        params = self._params(sc)
        if not params:
            return {}
        types = []
        for p in params:
            types.append(self._type_name(p.child_by_field_name("type")))
        has_req = any(REQ_TYPE_RE.search(ty) for ty in types if ty)
        out = {}
        names = [node_text(p.child_by_field_name("name"), src) for p in params]
        # Slim / Mezzio style: (Request $request, Response $response, array $args)
        if (has_req or any(REQ_NAME_RE.match(nm) for nm in names)) and len(params) >= 3:
            for p, nm, ty in zip(params, names, types):
                if ARGS_NAME_RE.match(nm) and ty in {"", "array"}:
                    out[nm] = (f"route argument {nm}", True)
        # route closure: Route::get('/x/{id}', function ($id) {...})
        if sc.type in {"anonymous_function", "arrow_function"}:
            call = sc.parent
            while call is not None and call.type in {"argument", "arguments"}:
                call = call.parent
            if call is not None and call.type in CALL_TYPES:
                recv, nm = call_name(call, src)
                if nm in ROUTE_VERBS and ROUTER_RECV_RE.match(recv.replace(" ", "")):
                    for p, pn, ty in zip(params, names, types):
                        if (ty in {"", "string", "mixed"}) and not ARGS_NAME_RE.match(pn) and \
                                not REQ_NAME_RE.match(pn) and not pn.lower() in {"$response", "$res", "$next", "$app"}:
                            out[pn] = (f"route parameter {pn}", True)
        # controller actions: public methods of *Controller classes
        if sc.type == "method_declaration":
            cls = self._class_of_fn(sc)
            nm = self._name(sc)
            vis = next((c for c in sc.named_children if c.type == "visibility_modifier"), None)
            static = any(c.type == "static_modifier" for c in sc.named_children)
            if cls is not None and not static and (vis is None or node_text(vis, src) == "public") and \
                    not nm.startswith("_") and CONTROLLER_RE.search(self._name(cls)) and \
                    self._extends_controller(cls) and \
                    nm.lower() not in {"index", "middleware", "authorize", "boot", "register", "setup"}:
                for p, pn, ty in zip(params, names, types):
                    if p.type == "property_promotion_parameter" or ARGS_NAME_RE.match(pn):
                        continue
                    if ty in {"", "string", "mixed"} and not REQ_NAME_RE.match(pn):
                        out.setdefault(pn, (f"route parameter {pn}", True))
        if sc.type == "method_declaration" and self._name(sc).lower() == "__construct":
            cls = self._class_of_fn(sc)
            if cls is not None and self._is_queue_job(cls):
                for pn, ty in zip(names, types):  # a job's constructor arguments are whatever the dispatcher passed
                    if ty in {"", "string", "mixed", "array"}:
                        out.setdefault(pn, (f"queue job argument {pn} (data from the dispatcher)", True))
        for p, pn in zip(params, names):
            for a in p.named_children:
                if a.type == "attribute_list" and re.search(r"MapQueryString|MapRequestPayload|MapQueryParameter",
                                                            node_text(a, src)):
                    out[pn] = (f"request mapped parameter {pn}", True)
        return out

    def _flow(self, sc, init_d, main):
        """Walk scope `sc` from env `init_d`. Returns (return composite, exit env dict)."""
        src = self.src
        validated = self._validated(sc)
        prev_scal, self._scal = self._scal, self._scalar_checked(sc)
        try:
            return self._flow_body(sc, init_d, main, validated)
        finally:
            self._scal = prev_scal

    def _flow_body(self, sc, init_d, main, validated):
        src = self.src
        env = Env(dict(init_d))
        ret: dict = {}
        if self._scal:
            for k in [k for k, f in env.d.items() if f is not None and self._is_blocked(k, self._scal)]:
                env.d[k] = (self._tag(env.d[k][0], "scalar-checked"), env.d[k][1])
        if validated:
            for k in [k for k in env.d if self._is_blocked(k, validated)]:
                del env.d[k]
        vlim = getattr(validated, "lim", None)
        if vlim:
            for k in [k for k, f in env.d.items() if f is not None and self._is_blocked(k, vlim)]:
                env.d[k] = (_set_cleared(env.d[k][0], _cleared(env.d[k][0]) | _lim_kinds(k, vlim)), env.d[k][1])
        if sc.type == "method_declaration" and self._name(sc).lower() == "__construct":
            for p in self._params(sc):  # constructor promotion: `private string $x` assigns $this->x
                if p.type == "property_promotion_parameter":
                    nm = node_text(p.child_by_field_name("name"), src)
                    for k in [k for k in env.d if k == nm or k.startswith(nm + ".")]:
                        env.set("$this." + nm[1:] + k[len(nm):], env.d[k])
        if sc.type == "arrow_function":
            body = sc.child_by_field_name("body")
            if main:
                for n in iter_nodes(body):
                    self._snap[n.id] = env.snap()
                    self._scope_of[n.id] = sc
            ret = dict(self.comp(body, env.d))
            if main:
                for n in iter_nodes(body):
                    if n.type in CALL_TYPES or n.type == "object_creation_expression":
                        self._call_effects(n, env, main, validated)
            return ret, env.d
        first_env = {k: f for k, f in env.d.items() if f is not None}
        for rnd in range(2):  # second pass approximates loops
            if rnd == 1:
                env.merge_in(first_env, self._join)  # the loop body may run before or after what follows it
            ctxs: list[dict] = []  # open if / switch / try: env before it, union of finished branch ends
            for n in self._nodes(sc):
                while ctxs and n.start_byte >= ctxs[-1]["end"]:
                    c = ctxs.pop()
                    if c["alt"]:
                        env.merge_in(c["acc"], self._join)
                    if not c["closed"]:
                        env.merge_in(c["pre"], self._join)  # a branch that may not run does not clean the value
                if ctxs and n.parent is not None and n.parent.id == ctxs[-1]["id"] and \
                        n.type in BRANCH_ALTS[ctxs[-1]["kind"]]:
                    c = ctxs[-1]
                    c["acc"] = self._acc(c["acc"], env.d)
                    c["alt"] = True
                    if c["kind"] != "try_statement":
                        env.d = dict(c["pre"])
                        env._snap = None
                    if n.type in {"else_clause", "default_statement"}:
                        c["closed"] = True
                if main:
                    self._snap[n.id] = env.snap()
                    self._scope_of[n.id] = sc
                if n.type in BRANCH_ALTS:
                    ctxs.append({"id": n.id, "kind": n.type, "end": n.end_byte, "pre": dict(env.d),
                                 "acc": {}, "alt": False, "closed": False})
                t = n.type
                if t == "assignment_expression":
                    self._assign(n, env, validated, main)
                elif t == "augmented_assignment_expression":
                    self._augassign(n, env, validated, main)
                elif t == "foreach_statement":
                    self._foreach(n, env, validated, main)
                elif t == "return_statement":
                    if n.named_children:
                        self._merge(ret, self.comp(n.named_children[0], env.d))
                    if main:
                        self._record_exit(env.d)
                elif t == "unset_statement":
                    for c in n.named_children:
                        p = self.path_of(c)
                        if p:
                            self._unset(env, p)
                elif t in CALL_TYPES or t == "object_creation_expression":
                    self._call_effects(n, env, main, validated)
            while ctxs:
                c = ctxs.pop()
                if c["alt"]:
                    env.merge_in(c["acc"], self._join)
                if not c["closed"]:
                    env.merge_in(c["pre"], self._join)
        if main:
            self._record_exit(env.d)
        return ret, env.d

    # ---------------------------------------------------------- assignments
    def _store(self, env, path, comp, validated, append=False, main=False):
        if self._is_blocked(path, validated):
            comp = {}
        elif comp and validated and any(rel and self._is_blocked(path + rel, validated) for rel in comp):
            comp = {rel: f for rel, f in comp.items() if not (rel and self._is_blocked(path + rel, validated))}
        vlim = getattr(validated, "lim", None)
        if comp and vlim and any(self._is_blocked(path + rel, vlim) for rel in comp):
            comp = {rel: ((_set_cleared(f[0], _cleared(f[0]) | _lim_kinds(path + rel, vlim)), f[1])
                          if self._is_blocked(path + rel, vlim) else f) for rel, f in comp.items()}
        if comp and self._scal and any(self._is_blocked(path + rel, self._scal) for rel in comp):
            comp = {rel: ((self._tag(f[0], "scalar-checked"), f[1]) if self._is_blocked(path + rel, self._scal) else f)
                    for rel, f in comp.items()}
        if not append:
            env.kill(path)
        if comp:
            for rel, f in comp.items():
                env.set(path + rel, f)
        elif not append and "." in path and _covered(env.d, path):
            env.set(path, None)

    def _record_exit(self, d: dict):
        """Class state: the properties of `$this` that hold request data when a method returns (or ends)."""
        cls = self._cur_cls
        if cls is None:
            return
        slot = None
        for k, f in d.items():
            if f is not None and k.startswith("$this."):
                if slot is None:
                    slot = self._new_props.setdefault(cls.id, {})
                slot[k] = self._join(slot.get(k), f)

    def _assign(self, n, env, validated, main):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            return
        if left.type in {"list_literal", "array_creation_expression"}:
            self._destructure(left, self.comp(right, env.d), env, validated, main)
            return
        path = self.path_of(left)
        if path is None:
            return
        comp = self.comp(right, env.d)
        last = path.rsplit(".", 1)[-1]
        self._store(env, path, comp, validated, append=(last == "*"), main=main)

    def _augassign(self, n, env, validated, main):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        path = self.path_of(left) if left is not None else None
        if path is None or right is None:
            return
        op = n.child_by_field_name("operator")
        ot = op.type if op is not None else ""
        if ot in {"+=", "-=", "*=", "/=", "%=", "**="}:
            if ot == "+=" and right.type == "array_creation_expression":
                self._store(env, path, self.comp(right, env.d), validated, append=True, main=main)
            else:
                env.kill(path)  # arithmetic always yields a number
            return
        comp = self.comp(right, env.d)
        if comp:
            self._store(env, path, self._whole(comp), validated, append=True, main=main)

    def _destructure(self, target, comp, env, validated, main):
        """`[$a, 'k' => $b] = comp`, `list($a, $b) = comp`."""
        items = []
        key = None
        idx = 0
        pending = None
        skip = {"[", "]", "(", ")", "list"}
        started = False
        for c in target.children:
            if c.type in skip or (c.type == "list" and not c.is_named):
                continue
            if c.type == ",":
                if pending is None and key is None:
                    idx += 1  # empty slot
                elif pending is not None:
                    items.append((key if key is not None else str(idx), pending))
                    if key is None:
                        idx += 1
                    key, pending = None, None
                continue
            if c.type == "=>":
                continue
            if not c.is_named:
                continue
            if pending is None and key is None and self._is_key_node(c, target):
                key = self._key_of(c)
                continue
            pending = c
        if pending is not None:
            items.append((key if key is not None else str(idx), pending))
        for k, tgt in items:
            sub = _select(comp, k) if comp else {}
            if tgt.type == "by_ref" and tgt.named_children:
                tgt = tgt.named_children[0]
            if tgt.type in {"list_literal", "array_creation_expression"}:
                self._destructure(tgt, sub, env, validated, main)
                continue
            p = self.path_of(tgt)
            if p is not None:
                self._store(env, p, sub, validated, main=main)

    def _is_key_node(self, c, target) -> bool:
        """The node `c` is followed by `=>` inside `target`."""
        nxt = c.next_sibling
        return nxt is not None and nxt.type == "=>"

    def _foreach(self, n, env, validated, main):
        kids = n.named_children
        if len(kids) < 2:
            return
        it = self.comp(kids[0], env.d)
        tgt = kids[1]
        if tgt.type in {"compound_statement", "colon_block"} or tgt.type.endswith("statement"):
            return
        elem = self._element(it)
        keyc = {"": (it[""][0], True)} if "" in it else {}
        if tgt.type == "pair" and len(tgt.named_children) == 2:
            k, v = tgt.named_children
            kp = self.path_of(k)
            if kp is not None:
                self._store(env, kp, keyc, validated, main=main)
            tgt = v
        if tgt.type == "by_ref" and tgt.named_children:
            tgt = tgt.named_children[0]
        if tgt.type in {"list_literal", "array_creation_expression"}:
            self._destructure(tgt, elem, env, validated, main)
            return
        p = self.path_of(tgt)
        if p is not None:
            self._store(env, p, elem, validated, main=main)

    # ---------------------------------------------------------- call-site effects
    def _call_effects(self, n, env, main, validated):
        """Effects of a call node on the env, and (main runs) call-site seeds for same-file callees / callbacks."""
        src = self.src
        t = n.type
        if t != "object_creation_expression":
            recv, name = call_name(n, src)
            low = name.lower()
            args = call_args(n)
            if t == "function_call_expression":
                if low in {"array_push", "array_unshift"} and len(args) >= 2:
                    p = self.path_of(args[0])
                    if p:
                        for a in args[1:]:
                            self._store(env, p + ".*", self.comp(a, env.d), validated, append=True, main=main)
                elif low in {"preg_match", "preg_match_all"} and len(args) >= 3:
                    p = self.path_of(args[2])
                    c = self._whole(self.comp(args[1], env.d))
                    if p and c:
                        self._store(env, p, _prefixed(c, ".*"), validated, main=main)
                elif low == "parse_str" and len(args) >= 2:
                    p = self.path_of(args[1])
                    c = self._whole(self.comp(args[0], env.d))
                    if p and c:
                        self._store(env, p, _prefixed(c, ".*"), validated, main=main)
                elif low == "extract" and args:
                    c = self.comp(args[0], env.d)
                    for rel, f in c.items():
                        if rel == "":
                            env.set("$*", f)
                        else:
                            parts = rel.split(".")
                            if len(parts) >= 2 and parts[1] not in {"*"}:
                                self._store(env, "$" + parts[1], _select(c, parts[1]), validated, main=main)
                            elif len(parts) >= 2:
                                env.set("$*", f)
                elif low in {"unset"} and args:
                    for a in args:
                        p = self.path_of(a)
                        if p:
                            self._unset(env, p)
        if main:
            self._seed_callbacks(n, env)
        res = self._resolve(n)
        if res is None or not res[3]:
            return
        F, cls, recv_node, _ = res
        by_param = self._args_by_param(n, F, env.d)
        if main and by_param:
            slot = self._new_seeds.setdefault(F.id, {})
            fname = self._name(F)
            for pn, c in by_param.items():
                tgt = slot.setdefault(pn, {})
                for rel, f in c.items():
                    tgt[rel] = self._join(tgt.get(rel), (self._tag(f[0], f"argument of {fname}()"), f[1]))
        if t != "object_creation_expression" and self._is_guard_like(F) and self._guard_context(n) and                 not self._probe_only(F):
            for a in call_args(n):
                pa = self.path_of(a)
                if not pa:
                    continue
                for k, f in list(env.d.items()):
                    if f is not None and (k == pa or k.startswith(pa + ".")):
                        env.set(k, (self._tag(f[0], f"checked by guard helper {self._name(F)}()"), f[1]))
        if t == "object_creation_expression" or recv_node is None:
            return
        # copy property writes of the callee back to the receiver
        rp = self.path_of(recv_node)
        if rp is None:
            return
        if main and self._receiver_state:  # request data the receiver object carries (`$n->url = $_POST['u']; $n->send()`): the method's `$this`
            fname = self._name(F)
            slot = None
            for k, f in env.d.items():
                if f is not None and k.startswith(rp + "."):
                    if slot is None:
                        slot = self._new_seeds.setdefault(F.id, {}).setdefault("$this", {})
                    rel = k[len(rp):]
                    slot[rel] = self._join(slot.get(rel), (self._tag(f[0], f"property of the receiver of {fname}()"), f[1]))
        init = {}
        for pn, c in by_param.items():
            for rel, f in c.items():
                init[pn + rel] = f
        pre = rp + "."
        for k, f in env.d.items():
            if f is not None and (k == rp or k.startswith(pre)):
                init["$this" + k[len(rp):]] = f
        ret, exit_d, base = self._run_inline(F, cls, init, False)
        for k, f in exit_d.items():
            if f is not None and k.startswith("$this.") and base.get(k) != f:
                env.set(rp + k[5:], f)

    def _is_guard_like(self, F) -> bool:
        """A same-file helper that checks and throws / returns a verdict instead of returning a clean value."""
        got = self._guard_cache.get(F.id)
        if got is None:
            rt = node_text(F.child_by_field_name("return_type"), self.src).lstrip("?: ").lower()
            body = F.child_by_field_name("body")
            throws = body is not None and any(x.type == "throw_expression" for x in iter_nodes(body))
            got = rt in {"bool", "void", "never"} or throws
            self._guard_cache[F.id] = got
        return got

    def _probe_only(self, F) -> bool:
        """A helper whose verdict is only "does this path exist" (`return is_file(...)`): it confirms nothing about the value."""
        got = self._probe_cache.get(F.id)
        if got is None:
            body = F.child_by_field_name("body")
            rets = [r for r in iter_nodes(body) if r.type == "return_statement"] if body is not None else []
            got = bool(rets) and not any(x.type == "throw_expression" for x in iter_nodes(body))
            for r in rets:
                e = r.named_children[0] if r.named_children else None
                while e is not None and (e.type in {"parenthesized_expression", "unary_op_expression"} and e.named_children):
                    e = e.named_children[-1]
                if e is None or e.type != "function_call_expression" or call_name(e, self.src)[1].lower() not in FS_PROBES:
                    got = False
                    break
            self._probe_cache[F.id] = got
        return got

    def _guard_context(self, n) -> bool:
        """The call is a statement of its own, or (part of) an if / while condition: its result is a verdict."""
        p = n.parent
        while p is not None and p.type in {"unary_op_expression", "parenthesized_expression", "binary_expression"}:
            p = p.parent
        if p is None:
            return False
        if p.type == "expression_statement":
            return True
        return p.type in {"if_statement", "else_if_clause", "while_statement", "condition", "conditional_expression"}

    def _seed_callbacks(self, n, env):
        """Pass element facts to closure parameters of array_map / usort / ... and collection methods."""
        src = self.src
        if n.type not in CALL_TYPES:
            return
        recv, name = call_name(n, src)
        low = name.lower()
        args = call_args(n)
        cbs = [(i, a) for i, a in enumerate(args) if a.type in {"anonymous_function", "arrow_function"}]
        if not cbs:
            return
        seed = None
        if n.type == "function_call_expression":
            if low == "array_map" and len(args) >= 2:
                seed = {j: self._element(self.comp(a, env.d)) for j, a in enumerate(args[1:])}
            elif low in {"array_filter", "array_walk", "array_walk_recursive", "uasort", "usort", "uksort",
                         "array_find", "array_any", "array_all"} and args:
                el = self._element(self.comp(args[0], env.d))
                seed = {0: el, 1: el} if low in {"usort", "uasort", "uksort"} else {0: el}
            elif low == "array_reduce" and len(args) >= 3:
                seed = {0: self.comp(args[2], env.d), 1: self._element(self.comp(args[0], env.d))}
            elif low == "preg_replace_callback" and len(args) >= 3:
                w = self._whole(self.comp(args[2], env.d))
                seed = {0: _prefixed(w, ".*") if w else {}}
        else:
            obj = n.child_by_field_name("object")
            if obj is not None and low in {"map", "filter", "each", "reject", "transform", "flatmap", "mapwithkeys",
                                           "sortby", "sortbydesc", "groupby", "partition", "first", "contains",
                                           "keyby", "pipe", "tap", "reduce"}:
                oc = self.comp(obj, env.d)
                if oc:
                    seed = {0: self._element(oc)} if low != "pipe" and low != "tap" else {0: oc}
        if not seed:
            return
        for _, cb in cbs:
            slot = self._cb_new.setdefault(cb.id, {})
            for j, c in seed.items():
                if c:
                    slot.setdefault(j, c)

    # ------------------------------------------------------------------ fixed point
    def _fixpoint(self):
        scopes = list(self._all_scopes())
        kids: dict[int, list] = {}
        for sc in scopes:
            if sc.type in {"anonymous_function", "arrow_function"}:
                p = sc.parent
                while p is not None and p.type not in FUNCTION_LIKE and p.type != "program":
                    p = p.parent
                if p is not None:
                    kids.setdefault(p.id, []).append(sc)
        chains: dict[int, set] = {}
        for sc in scopes:
            cls = self._class_of_fn(sc) if sc.type != "program" else None
            chains[sc.id] = {c.id for c in self._chain(cls)}
        dirty = {sc.id for sc in scopes}
        for rnd in range(8):
            self._new_seeds: dict = {}
            self._new_props: dict = {}
            self._cb_new: dict = {}
            self._inl_cache = {}
            self._inl_count = 0
            for sc in scopes:
                if sc.id not in dirty:
                    continue
                self._cur_cls = self._class_of_fn(sc) if sc.type != "program" else None
                self._cur_fn = sc
                self._flow(sc, self._scope_init(sc, True), True)
            fn_ids, cls_ids = self._absorb()
            if not fn_ids and not cls_ids:
                break
            dirty = {sc.id for sc in scopes} if cls_ids else set(fn_ids)
            todo = [sc for sc in scopes if sc.id in dirty]
            while todo:
                sc = todo.pop()
                for k in kids.get(sc.id, []):
                    if k.id not in dirty:
                        dirty.add(k.id)
                        todo.append(k)

    def _absorb(self):
        """Merge this round's seeds / class state / callback seeds; returns (changed function ids, changed class ids)."""
        fn_ids: set = set()
        cls_ids: set = set()
        for fid, ps in self._new_seeds.items():
            cur = self._seeds.setdefault(fid, {})
            for pn, c in ps.items():
                t = cur.setdefault(pn, {})
                for rel, f in c.items():
                    nj = self._join(t.get(rel), f)
                    if nj != t.get(rel):
                        t[rel] = nj
                        fn_ids.add(fid)
        for cid, ps in self._new_props.items():
            cur = self._props.setdefault(cid, {})
            for k, f in ps.items():
                nj = self._join(cur.get(k), f)
                if nj != cur.get(k):
                    cur[k] = nj
                    cls_ids.add(cid)
        for cid, ps in self._cb_new.items():
            cur = self._cb_seeds.setdefault(cid, {})
            for j, c in ps.items():
                if j not in cur:
                    cur[j] = c
                    fn_ids.add(cid)
        return fn_ids, cls_ids

    def _all_scopes(self):
        yield self.root
        for n in iter_nodes(self.root):
            if n.type in FUNCTION_LIKE:
                yield n

    # ------------------------------------------------------------------ guards (validated superglobal reads)
    def _is_validator(self, call) -> bool:
        _, name = call_name(call, self.src)
        if name in self._ignore_validators:
            return False
        if name == "filter_var":
            a = call_args(call)
            return len(a) > 1 and bool(FILTER_NARROW_RE.search(node_text(a[1], self.src)))  # URL / e-mail do not narrow
        if name in {"preg_match", "preg_match_all"}:
            a = call_args(call)
            if a and SCHEME_ONLY_RE.match(string_value(a[0], self.src) or ""):
                return False  # `#^https?://#` says which protocol, not which host or path: it confirms nothing
        return name in VALIDATORS or bool(VALIDATOR_NAME_RE.match(name))

    @staticmethod
    def _read_key(txt: str) -> str:
        return re.sub(r"\s+", "", txt).replace('"', "'")

    def _scope_id(self, n) -> int:
        sc = enclosing(n, FUNCTION_LIKE - {"arrow_function"})
        return sc.id if sc is not None else self.root.id

    def _validated_subscripts(self, root) -> dict[tuple[int, str], list[tuple[int, int, int]]]:
        """(scope id, normalized read such as $_GET['cb']) -> [(validator end byte, region start, region end)].
        Only regions the validator's result guards (see _guard_regions); a discarded result guards nothing."""
        out: dict[tuple[int, str], list[tuple[int, int, int]]] = {}
        for n in iter_nodes(root):
            if n.type in CALL_TYPES and self._is_validator(n):
                reads = [a for a in call_args(n)[:1 if call_name(n, self.src)[1].lower() in NEEDLE_FIRST else 2]
                         if a.type == "subscript_expression"]
                if not reads:
                    continue
                regions = self._guard_regions(n)
                for a in reads:
                    key = (self._scope_id(n), self._read_key(node_text(a, self.src)))
                    out.setdefault(key, []).extend((n.end_byte, s, e) for s, e in regions)
        return out

    def _terminates(self, n) -> bool:
        """The statement / expression always leaves the block: exit, die, return, throw, break, continue."""
        if n is None:
            return False
        t = n.type
        if t in {"exit_statement", "return_statement", "break_statement", "continue_statement", "throw_expression"}:
            return True
        if t == "name":
            return node_text(n, self.src).lower() in {"exit", "die"}
        if t == "function_call_expression":
            return call_name(n, self.src)[1].lower() in {"exit", "die"}
        if t in {"expression_statement", "parenthesized_expression"}:
            return any(self._terminates(c) for c in n.named_children[:1])
        if t in {"compound_statement", "colon_block"}:
            return any(self._terminates(c) for c in n.named_children)
        return False

    @staticmethod
    def _after(stmt) -> list[tuple[int, int]]:
        """From the end of `stmt` to the end of the block that directly holds it (nothing for a brace-less body)."""
        block = stmt.parent
        if block is None or block.type not in BLOCK_TYPES:
            return []
        return [(stmt.end_byte, block.end_byte)]

    def _if_regions(self, stmt, when_true, when_false) -> list[tuple[int, int]]:
        body = stmt.child_by_field_name("body")
        alts = [c for i, c in enumerate(stmt.children) if stmt.field_name_for_child(i) == "alternative"]
        out = []
        if when_true is True and body is not None:
            out.append((body.start_byte, body.end_byte))
        if stmt.type != "if_statement":
            return out  # elseif / while: only the guarded body
        if when_false is True and alts:
            out.append((alts[0].start_byte, stmt.end_byte))  # else / elseif run only when the validator passed
        if when_false is True and self._terminates(body):
            out += self._after(stmt)  # if (!valid(x)) { exit; } ...
        if when_true is True and len(alts) == 1 and alts[0].type == "else_clause" and \
                self._terminates(alts[0].child_by_field_name("body")):
            out += self._after(stmt)  # if (valid(x)) { ... } else { exit; } ...
        return out

    def _guard_regions(self, call) -> list[tuple[int, int]]:
        """Byte ranges where the validator `call` is known to have returned true. Walks up through `!`, `&&` /
        `and`, `||` / `or` and parentheses, tracking what the enclosing expression being true / false implies
        about the validator (True = passed, False = failed, None = unknown):
        - `if (valid(x)) { HERE }`, `elseif (valid(x)) { HERE }`, `while (valid(x)) { HERE }`;
        - `if (!valid(x)) { exit/return/throw/die/break/continue } HERE...` (also `!a(x) || !b(y)`), and the else
          branch of `if (!valid(x))`;
        - `valid(x) && HERE`, `!valid(x) || HERE`, `valid(x) ? HERE : ...`;
        - `valid(x) or die(...); HERE...` / `|| exit` / `or throw` (statement level).
        A discarded or stored result guards nothing (also for `assert*` / `check*` names that may throw: the call
        cannot be told apart from one that only returns a bool)."""
        out: list[tuple[int, int]] = []
        node, when_true, when_false = call, True, False
        while True:
            p = node.parent
            if p is None:
                return out
            t = p.type
            if t == "parenthesized_expression":
                pp = p.parent
                cond = pp.child_by_field_name("condition") if pp is not None else None
                if cond is not None and cond.id == p.id and pp.type in {"if_statement", "else_if_clause",
                                                                         "while_statement"}:
                    return out + self._if_regions(pp, when_true, when_false)
                node = p
                continue
            if t == "unary_op_expression" and node_text(p, self.src).lstrip().startswith("!"):
                when_true, when_false = when_false, when_true
                node = p
                continue
            if t == "binary_expression":
                op = p.child_by_field_name("operator")
                op = op.type.lower() if op is not None else ""
                left, right = p.child_by_field_name("left"), p.child_by_field_name("right")
                is_left = left is not None and left.id == node.id
                if op in {"&&", "and"}:
                    if is_left and when_true is True and right is not None:
                        out.append((right.start_byte, right.end_byte))
                    when_false = None
                elif op in {"||", "or"}:
                    if is_left and when_false is True and right is not None:
                        out.append((right.start_byte, right.end_byte))
                    if is_left and when_true is True and self._terminates(right) and p.parent is not None and \
                            p.parent.type == "expression_statement":
                        out += self._after(p.parent)
                    when_true = None
                else:
                    return out
                node = p
                continue
            if t == "conditional_expression":
                kids = p.named_children
                if kids and kids[0].id == node.id:
                    body, alt = p.child_by_field_name("body"), p.child_by_field_name("alternative")
                    if when_true is True and body is not None:
                        out.append((body.start_byte, body.end_byte))
                    if when_false is True and alt is not None:
                        out.append((alt.start_byte, alt.end_byte))
                return out
            return out

    def _read_validated(self, n, txt: str) -> bool:
        """True when this superglobal read follows a validator call on the same read, in the same scope, inside a
        region the validator's result guards."""
        hits = self._validated_reads.get((self._scope_id(n), self._read_key(txt)))
        return bool(hits) and any(end <= n.start_byte and bs <= n.start_byte < be for end, bs, be in hits)

    # ------------------------------------------------------------------ public API
    def env_at(self, node) -> dict:
        n = node
        while n is not None:
            if n.id in self._snap:
                return self._snap[n.id]
            n = n.parent
        return {}

    def taint_of(self, node, kind=None) -> str | None:
        f = self._collapse(self.comp_of(node, kind))
        return f[0] if f else None

    def comp_of(self, node, kind=None) -> dict:
        """Composite of `node` for a sink of `kind` (None: nothing counts as cleared)."""
        return self._for_kind(self.comp(node, self.env_at(node)), kind)

    def whole_taint_of(self, node, kind=None) -> str | None:
        """Taint of a value that is itself tainted (a string), not only an array that has a tainted element."""
        c = self.comp_of(node, kind)
        return c[""][0] if "" in c else None

    def fact_of(self, node, kind=None):
        """(description, leading) of the value, or None."""
        return self._collapse(self.comp_of(node, kind))

    def key_taint_of(self, node, key: str, kind=None):
        """(description, leading) of the part of the value stored under array key / property `key`."""
        return self._collapse(_select(self.comp_of(node, kind), key))

    def leading_of(self, node, kind=None) -> str | None:
        f = self._collapse(self.comp_of(node, kind))
        return f[0] if f and f[1] else None


class ParamFlow(TaintAnalyzer):
    """The same engine with the parameters of functions and methods as the only sources (for rules where an
    injectable value is a problem even when the request is not in this file, such as LDAP filters)."""

    def is_source(self, n):
        return None

    def _route_params(self, sc) -> dict:
        if sc.type == "program":
            return {}
        out = {}
        nm = self._name(sc) or "closure"
        for p in self._params(sc):
            ty = self._type_name(p.child_by_field_name("type"))
            pn = node_text(p.child_by_field_name("name"), self.src)
            if ty in {"", "string", "mixed"}:
                out[pn] = (f"parameter {pn} of {nm}()", True)
        return out




def _own_host(txt: str) -> bool:
    return bool(re.match(r"""^\$_SERVER\[\s*['"](?:SERVER_NAME|HTTP_HOST)['"]\s*\]$""", txt.strip()))
