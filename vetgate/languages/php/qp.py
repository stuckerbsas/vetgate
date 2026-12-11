"""PHP / Laravel request-path quality and performance rules (all low; reported, never blocking).

focus quality (php-quality):
  SHARED_MUTABLE_STATE       self::$x / static::$x written in a method (shared by every request under Octane / Swoole /
                             RoadRunner workers), config([...]) set at runtime by a controller or middleware
  REQUEST_BODY_UNVALIDATED   $request->all() / ->input() / request()->all() stored (create / update / fill / insert) by a
                             method whose parameter is the plain Request and that never validates
  ENV_READ_OUTSIDE_CONFIG    env() / getenv() / $_ENV in Laravel application code outside config/ (null once the
                             configuration is cached)
  PLACEHOLDER_CHECK          a non-auth check method (is* / can* / validate* ...) whose whole body is `return true;`
focus practices (php-practices):
  PROCESS_EXIT_IN_HANDLER    exit / die in a controller or middleware
  HTTPCLIENT_PER_CALL        new GuzzleHttp\\Client(...) inside a method (not the constructor / a service provider)
  CLIENT_PER_REQUEST         new PDO / mysqli / Redis / MongoDB\\Client inside a method
focus performance (php-performance):
  UNBOUNDED_QUERY            Model::all() / an unfiltered ->get() without limit or paging in a controller
  QUERY_IN_LOOP              lazy-loaded relation ($item->relation->field) on a query result in a loop with no with()
  BLOCKING_CALL_IN_HANDLER   sleep() / usleep() in a controller
  UNBOUNDED_CACHE            static cache-named array written with variable keys and never pruned
  LOOP_INVARIANT_WORK        new DateTimeZone / NumberFormatter / file read + json_decode with constant arguments in a loop
"""
import re

from ...agentic import is_auth_name
from ...core import make_finding
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, enclosing, iter_nodes, line_of, node_text

METHODS = {"method_declaration", "function_definition"}
LOOPS = {"foreach_statement", "for_statement", "while_statement", "do_statement"}
CACHE_NAME_RE = re.compile(r"(?i)cache|memo|cached")
STORE_CALLS = {"create", "update", "fill", "forceFill", "insert", "forceCreate", "updateOrCreate", "firstOrCreate",
               "make", "upsert", "insertGetId"}
WHOLE_INPUT_RE = re.compile(r"^(?:\$request|request\(\))\s*->\s*(?:all|input|post|json|getContent)\(\s*\)$|^\$_(?:POST|REQUEST)$|"
                            r"^Request::(?:all|input)\(\s*\)$|^(?:\$request|request\(\))\s*->\s*json\(\s*\)\s*->\s*all\(\s*\)$")
VALIDATE_RE = re.compile(r"->validate(?:d|WithBag)?\s*\(|Validator::make|\$this->validate\s*\(|->safe\s*\(|validator\s*\(")
FACADES = {"DB", "Cache", "Config", "Request", "Session", "Arr", "Str", "Route", "Http", "Log", "Storage", "Auth", "App",
           "Collection", "Carbon", "Schema", "Queue", "Event", "Mail", "Gate", "Hash", "Crypt", "Cookie", "Redis",
           "Validator", "View", "Lang", "URL", "Redirect", "Response", "File", "Artisan", "Bus", "Notification",
           "Password", "RateLimiter", "Blade", "Vite", "Process", "Date", "Number", "Context", "parent", "self", "static"}
UNBOUNDED_BREAK_RE = re.compile(r"->\s*(?:where\w*|limit|take|paginate|simplePaginate|cursorPaginate|forPage|first\w*|"
                                r"find\w*|chunk\w*|cursor|lazy\w*|skip|offset|value|pluck|count|exists|sum|max|min|avg|"
                                r"latest\s*\(\s*\)\s*->\s*take|whereIn|whereKey|has|whereHas|search)\s*\(|::\s*(?:where\w*|find\w*|"
                                r"first\w*|paginate|simplePaginate|limit|take|count|pluck|query\s*\(\s*\)\s*->\s*where)")
RELATION_SKIP_RE = re.compile(r"(?i)^(?:\w+_at|pivot|meta|data|settings|options|attributes|original|extra|config|"
                              r"properties|payload|details|json|address)$")


def _f(rule, node, module, source, guard, sink, reason, confidence=0.7):
    f = make_finding(rule, line_of(node), severity="low", confidence=confidence, source=source, guard=guard, sink=sink,
                     reason=reason)
    f["module"] = module
    return f


def _cls(n):
    return enclosing(n, {"class_declaration"})


def _cls_head(cls, src) -> str:
    if cls is None:
        return ""
    body = cls.child_by_field_name("body")
    return src[cls.start_byte:body.start_byte].decode("utf-8", errors="ignore") if body is not None else ""


def _is_http_class(cls, src, path_txt) -> bool:
    head = _cls_head(cls, src)
    return bool(re.search(r"extends\s+\\?(?:[\w\\]*\\)?(?:\w*Controller)\b|class\s+\w+Controller\b", head)) or \
        "/Http/Controllers/" in path_txt or "/Http/Middleware/" in path_txt or \
        bool(re.search(r"function\s+handle\s*\(\s*(?:\\?[\w\\]*Request\s+)?\$request\s*,\s*(?:\\?Closure\s+)?\$next", node_text(cls, src)
                       if cls is not None else ""))


def _laravel(code: str, path_txt: str) -> bool:
    return bool(re.search(r"\bnamespace\s+App\\|\buse\s+Illuminate\\", code)) or \
        bool(re.search(r"(?:^|/)(?:app|routes|resources|database)/", path_txt))


def _method(n):
    return enclosing(n, METHODS)


def _method_name(m, src) -> str:
    nm = m.child_by_field_name("name") if m is not None else None
    return node_text(nm, src) if nm is not None else ""


def analyze(root, src: bytes, focuses, path) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    path_txt = "/" + str(path).replace("\\", "/").lstrip("/")
    out: list[dict] = []
    laravel = _laravel(code, path_txt)
    in_config = bool(re.search(r"/config/[^/]+\.php$|/bootstrap/|/tests?/|\.env|/database/seeders/", path_txt))
    test = bool(re.search(r"(?i)/(?:tests?|specs?|fakes?|mocks?|stubs?)/|Test\.php$", path_txt))
    console = bool(re.search(r"extends\s+Command\b|/Console/|/Commands?/|/Jobs/|/Providers/", code + path_txt))
    statics = {}
    static_writes = {}
    for n in iter_nodes(root):
        t = n.type
        if t == "property_declaration" and any(c.type == "static_modifier" for c in n.children):
            for el in n.named_children:
                if el.type == "property_element":
                    vn = next((c for c in el.named_children if c.type == "variable_name"), None)
                    if vn is not None:
                        statics[node_text(vn, src).lstrip("$")] = n
        elif t == "assignment_expression" or t == "augmented_assignment_expression":
            left = n.child_by_field_name("left")
            base = left
            while base is not None and base.type == "subscript_expression":
                base = base.named_children[0] if base.named_children else None
            if base is not None and base.type == "scoped_property_access_expression":
                scope = node_text(base.named_children[0], src) if base.named_children else ""
                vn = next((c for c in base.named_children if c.type == "variable_name"), None)
                m = _method(n)
                if vn is not None and m is not None and scope in {"self", "static"} and _method_name(m, src) not in \
                        {"boot", "booted", "register", "__construct"}:
                    static_writes.setdefault(node_text(vn, src).lstrip("$"), []).append(n)
        elif t in CALL_TYPES:
            recv, name = call_name(n, src)
            m = _method(n)
            cls = _cls(n)
            http = _is_http_class(cls, src, path_txt) and not console
            if t == "function_call_expression":
                if name == "config" and "quality" in focuses and http and laravel:
                    args = call_args(n)
                    if args and args[0].type == "array_creation_expression":
                        out.append(_f("SHARED_MUTABLE_STATE", n, "php-quality", "config([...]) set while handling a request",
                                      "application-wide configuration used as per-request / per-tenant storage",
                                      "every later request of a long-lived worker",
                                      "Runtime config writes persist in Octane / queue workers and leak the value to "
                                      "other requests and tenants; keep request data on the request, a scoped service "
                                      "or the container's scoped bindings."))
                elif name in {"env", "getenv"} and "quality" in focuses and laravel and not in_config:
                    out.append(_f("ENV_READ_OUTSIDE_CONFIG", n, "php-quality", f"{name}(...) in application code",
                                  "read outside config/*.php", "configuration value",
                                  "After `php artisan config:cache` the .env file is no longer loaded, so env() "
                                  "returns null here in production. Read it in a config file and use config('...').", 0.8))
                elif name in {"sleep", "usleep"} and "performance" in focuses and http:
                    out.append(_f("BLOCKING_CALL_IN_HANDLER", n, "php-performance", f"{name}() in a request handler",
                                  "the worker waits idle while the request is held open", "worker pool / latency",
                                  "A sleeping request keeps a PHP-FPM worker busy; a few such requests exhaust the "
                                  "pool. Poll from the client or use a queued job / broadcast."))
            if "quality" in focuses and name in STORE_CALLS and m is not None and not console:
                args = call_args(n)
                whole = next((a for a in args if WHOLE_INPUT_RE.match(node_text(a, src).replace(" ", "")) or
                              (a.type in {"variable_name"} and node_text(a, src) in {"$_POST", "$_REQUEST"})), None)
                if whole is not None and not VALIDATE_RE.search(node_text(m, src)):
                    params = m.child_by_field_name("parameters")
                    ptxt = node_text(params, src) if params is not None else ""
                    form_request = re.search(r"\b(\w+Request)\s+\$request", ptxt) and \
                        not re.search(r"(?<![\w\\])(?:Illuminate\\Http\\)?Request\s+\$request", ptxt)
                    if not form_request:
                        out.append(_f("REQUEST_BODY_UNVALIDATED", n, "php-quality",
                                      f"{node_text(whole, src)} passed to {name}()",
                                      "no validation and no field allowlist", "stored model",
                                      "Every submitted field is stored unchecked (types, required fields, extra "
                                      "columns such as role or price). Validate ($request->validate / a FormRequest) and "
                                      "store $request->validated() or ->only(['name', 'price'])."))
        elif t == "exit_statement" or (t == "function_call_expression" and node_text(n.child_by_field_name("function"), src) in {"die", "exit"}):
            pass
        if (t == "exit_statement" or (t == "expression_statement" and re.match(r"^(?:die|exit)\b", node_text(n, src)))) \
                and "practices" in focuses and not console:
            m = _method(n)
            if m is not None and _is_http_class(_cls(n), src, path_txt):
                out.append(_f("PROCESS_EXIT_IN_HANDLER", n, "php-practices", f"{node_text(n, src)[:40]} in a controller",
                              "ends the PHP process / worker instead of returning a response",
                              "response lifecycle (middleware, sessions, Octane worker)",
                              "exit skips terminating middleware, session saving and logging, and kills long-lived "
                              "Octane / RoadRunner workers. Return a response or abort(4xx)."))
        if t == "object_creation_expression" and "practices" in focuses:
            ty = next((node_text(c, src) for c in n.named_children if c.type in {"name", "qualified_name"}), "").lstrip("\\")
            m = _method(n)
            if m is None or _method_name(m, src) == "__construct" or console or \
                    re.search(r"extends\s+\\?(?:[\w\\]*\\)?ServiceProvider", code):
                continue
            short_ty = ty.rsplit("\\", 1)[-1]
            guzzle = ty in {"GuzzleHttp\\Client"} or (short_ty == "Client" and re.search(r"use\s+GuzzleHttp\\Client\s*;", code))
            if guzzle:
                out.append(_f("HTTPCLIENT_PER_CALL", n, "php-practices", f"new {ty}(...) inside {_method_name(m, src)}()",
                              "HTTP client built per call", "connections / handler stack",
                              "A new Guzzle client per call rebuilds the handler stack and drops keep-alive "
                              "connections; inject one ClientInterface (or use the Http facade)."))
            elif short_ty in {"PDO", "mysqli", "Redis"} or ty in {"MongoDB\\Client"}:
                out.append(_f("CLIENT_PER_REQUEST", n, "php-practices", f"new {ty}(...) inside {_method_name(m, src)}()",
                              "connection opened per call instead of the framework's managed connection",
                              "database / cache connections",
                              "Each call opens a fresh connection (handshake, auth) next to the one the framework "
                              "already manages; use DB::connection() / the injected client."))
        if t == "method_declaration" and "quality" in focuses:
            nm = _method_name(n, src)
            body = n.child_by_field_name("body")
            params = n.child_by_field_name("parameters")
            if body is not None and re.match(r"^(?:is|can|has|should|validate|verify|check|ensure|allow)[A-Z]\w*$", nm) and \
                    not is_auth_name(nm) and params is not None and params.named_children and not test and \
                    not re.search(r"class\s+(?:Fake|Stub|Mock|Dummy|Null|InMemory|Noop|AllowAll)\w*|class\s+\w*(?:Fake|Stub|Mock|Dummy)\b",
                                  _cls_head(_cls(n), src)):
                stmts = [c for c in body.named_children if c.type != "comment"]
                if len(stmts) == 1 and re.fullmatch(r"return\s+true\s*;", node_text(stmts[0], src)):
                    out.append(_f("PLACEHOLDER_CHECK", stmts[0], "php-quality", f"{nm}(...) always returns true",
                                  "the check ignores its input", "every caller relying on the check",
                                  "A check that always passes makes the feature look done while it validates nothing. "
                                  "Implement it, or fail closed until it is."))
    for name, writes in static_writes.items():
        if name not in statics:
            continue
        esc = re.escape(name)
        if CACHE_NAME_RE.search(name):
            if "performance" in focuses and not re.search(rf"unset\s*\(\s*(?:self|static)::\${esc}\[|count\s*\(\s*(?:self|static)::\${esc}\)|"
                                                          rf"(?:self|static)::\${esc}\s*=\s*(?:\[\s*\]|array_slice)", code):
                keyed = [w for w in writes if w.child_by_field_name("left") is not None and
                         w.child_by_field_name("left").type == "subscript_expression"]
                if keyed:
                    out.append(_f("UNBOUNDED_CACHE", statics[name], "php-performance", f"static ${name} declared as a cache",
                                  "no size limit or eviction", "worker memory", "See the write site reported below.", 0.6))
                    out.append(_f("UNBOUNDED_CACHE", keyed[0], "php-performance", f"static ${name} grows with every key",
                                  "no size limit or eviction", "worker memory",
                                  "In long-lived workers (Octane, queue workers, daemons) the static array is never "
                                  "freed and grows with the key space. Bound it, or use Cache:: with a TTL."))
            continue
        if "quality" in focuses:
            out.append(_f("SHARED_MUTABLE_STATE", statics[name], "php-quality", f"static ${name} written per request",
                          "class-level state shared by every request handled by the worker",
                          "state shared across requests", "See the write sites reported below.", 0.6))
            for w in writes[:3]:
                out.append(_f("SHARED_MUTABLE_STATE", w, "php-quality", f"static ${name} written in a method",
                              "class-level state shared by every request handled by the worker",
                              "state shared across requests",
                              "Static properties survive between requests in Octane / RoadRunner / Swoole workers and "
                              "in queue workers: one user's data leaks into the next request. Keep it on an instance "
                              "or in a scoped service."))
    if "performance" in focuses:
        out += _unbounded(root, src, path_txt, console)
        out += _lazy_relations(root, src)
        out += _invariants(root, src)
    return out


def _unbounded(root, src, path_txt, console):
    out = []
    for n in iter_nodes(root):
        if n.type not in CALL_TYPES:
            continue
        recv, name = call_name(n, src)
        if n.parent is not None and n.parent.type in {"member_call_expression", "nullsafe_member_call_expression"} and \
                n.parent.child_by_field_name("object") is not None and n.parent.child_by_field_name("object").id == n.id:
            continue  # only the end of a chain
        hit = False
        if n.type == "scoped_call_expression" and name == "all" and re.fullmatch(r"[A-Z]\w*", recv.rsplit("\\", 1)[-1]) \
                and recv.rsplit("\\", 1)[-1] not in FACADES and not call_args(n):
            hit = True
        elif n.type == "member_call_expression" and name in {"get", "all"} and not call_args(n):
            chain = node_text(n, src)
            start = re.match(r"^\\?([A-Z]\w*)::\s*(\w+)", chain)
            if start and not UNBOUNDED_BREAK_RE.search(chain):
                cls_name, first = start.groups()
                hit = cls_name not in FACADES or (cls_name == "DB" and first == "table")
        if not hit:
            continue
        m = enclosing(n, METHODS)
        cls = _cls(n)
        if m is None or console or not _is_http_class(cls, src, path_txt):
            continue
        if _php_filtered(n, m, src):
            out.append(_f("UNBOUNDED_QUERY", n, "php-performance", f"{node_text(n, src)[:60]} then filtered in memory",
                          "the whole table is loaded; where / filter / take run on the collection afterwards",
                          "database, memory and response time",
                          "Every row is read only to keep a few. Put the where / limit on the query builder, before "
                          "->get()."))
            continue
        if not _to_response(n, m, src):
            continue
        out.append(_f("UNBOUNDED_QUERY", n, "php-performance", f"{node_text(n, src)[:60]} in a controller",
                      "no where, limit or paginate: the whole table is loaded", "database, memory and response size",
                      "The response grows with the table (slow, memory-heavy, a denial-of-service lever). Use "
                      "->paginate() / ->cursorPaginate() or a capped ->limit()."))
    return out


RESPONSE_WRAP_RE = re.compile(r"(?:response\(\)\s*->\s*json|Response::json|->toJson|::collection|->json)\s*\(")


PHP_FILTERS = {"where", "whereIn", "filter", "take", "first", "firstWhere", "slice", "reject", "whereNotIn",
               "whereBetween"}


def _php_filtered(n, m, src) -> bool:
    """$all = Model::all(); ... $all->where(...)->take(10): every later use is a filter the query could have done."""
    a = enclosing(n, {"assignment_expression"})
    if a is None or a.child_by_field_name("left") is None:
        return False
    var = node_text(a.child_by_field_name("left"), src)
    rest = node_text(m, src).replace(node_text(a, src), "", 1)
    uses = re.findall(rf"{re.escape(var)}\b(?:\s*->\s*(\w+))?", rest)
    return bool(uses) and all(u in PHP_FILTERS | {"sortBy", "sortByDesc"} for u in uses) and \
        any(u in PHP_FILTERS for u in uses)


def _to_response(n, m, src) -> bool:
    """The rows are sent back as data: returned, or handed to response()->json() / a resource collection."""
    p = n.parent
    while p is not None and p.type in {"argument", "arguments", "parenthesized_expression"}:
        p = p.parent
    if p is not None and p.type == "return_statement":
        return True
    if p is not None and p.type in CALL_TYPES | {"object_creation_expression"} and RESPONSE_WRAP_RE.search(
            node_text(p, src)[:80] + "("):
        return True
    a = enclosing(n, {"assignment_expression"})
    if a is None or a.child_by_field_name("left") is None:
        return False
    var = re.escape(node_text(a.child_by_field_name("left"), src))
    mtxt = node_text(m, src)
    if re.search(rf"foreach\s*\(\s*{var}\b|{var}\s*->\s*(?:map|each|filter|transform|load)\b", mtxt):
        return False
    return bool(re.search(rf"return\s+{var}\s*;|(?:response\(\)\s*->\s*json|Response::json|::collection)\s*\(\s*{var}\b", mtxt))


COLLECTION_CALLBACKS = {"map", "each", "transform", "filter", "flatMap", "reject", "mapWithKeys", "sortBy",
                        "sortByDesc", "groupBy", "keyBy", "sum", "every", "contains"}


def _iterations(root, src):
    """(node, collection text, item variable, body) for foreach loops and collection callbacks
    ($posts->map(fn ($p) => ...), ->each(function ($p) {...})): a callback over a query result is the same loop."""
    for n in iter_nodes(root):
        if n.type == "foreach_statement":
            body = n.child_by_field_name("body")
            parts = [c for c in n.named_children if body is None or c.id != body.id]
            if len(parts) < 2 or body is None:
                continue
            item = node_text(parts[-1], src)
            if parts[-1].type == "pair":
                item = node_text(parts[-1].named_children[-1], src)
            yield n, node_text(parts[0], src), item, body
        elif n.type in {"anonymous_function", "arrow_function"}:
            call = n.parent.parent.parent if n.parent is not None and n.parent.parent is not None else None
            if n.parent.type != "argument" or call is None or call.type not in {"member_call_expression",
                                                                                 "nullsafe_member_call_expression"}:
                continue
            nm = call.child_by_field_name("name")
            obj = call.child_by_field_name("object")
            if nm is None or obj is None or node_text(nm, src) not in COLLECTION_CALLBACKS:
                continue
            params = n.child_by_field_name("parameters")
            first = next((c for c in params.named_children if c.type == "simple_parameter"), None) if params is not None else None
            body = n.child_by_field_name("body")
            if first is None or body is None or first.child_by_field_name("name") is None:
                continue
            yield n, node_text(obj, src), node_text(first.child_by_field_name("name"), src), body


def _lazy_relations(root, src):
    """foreach ($posts as $post) { ... $post->author->name ... } over a query result loaded without with()."""
    out = []
    for loop, coll, item, body in _iterations(root, src):
        m = enclosing(loop, FUNCTION_LIKE)
        if m is None:
            continue
        mtxt = node_text(m, src)
        # the collection comes from an Eloquent query in this function, loaded without eager loading
        src_m = None
        if re.fullmatch(r"\$\w+", coll):
            src_m = re.search(rf"{re.escape(coll)}\s*=\s*([^;]+);", mtxt)
            qtxt = src_m.group(1) if src_m else ""
        else:
            qtxt = coll
        if not re.search(r"^\\?[A-Z]\w*::|->\s*(?:get|all|paginate|simplePaginate|cursor)\s*\(", qtxt.strip()) or \
                re.match(r"^\\?(?:" + "|".join(FACADES - {"DB"}) + r")::", qtxt.strip()) or not re.search(
                    r"->\s*(?:get|paginate|simplePaginate|cursorPaginate)\s*\(|::\s*all\s*\(", qtxt):
            continue
        for n in iter_nodes(body):
            if n.type not in {"member_access_expression", "member_call_expression"}:
                continue
            obj = n.child_by_field_name("object")
            if obj is None:
                continue
            rel = None
            if n.type == "member_access_expression" and obj.type == "member_access_expression":
                base = obj.child_by_field_name("object")
                if base is not None and node_text(base, src) == item:
                    rel = node_text(obj.child_by_field_name("name"), src)
            elif n.type == "member_call_expression" and obj.type == "member_call_expression":
                base = obj.child_by_field_name("object")
                qn = node_text(n.child_by_field_name("name"), src)
                if base is not None and node_text(base, src) == item and qn in {"count", "get", "first", "sum", "exists",
                                                                                  "pluck", "latest", "where", "avg"}:
                    rel = node_text(obj.child_by_field_name("name"), src)
            if not rel or RELATION_SKIP_RE.match(rel):
                continue
            if re.search(rf"(?:with|load|loadMissing|withCount|loadCount)\s*\([^;]*['\"]{re.escape(rel)}\b", mtxt) or \
                    re.search(r"\$with\s*=", node_text(root, src)):
                continue
            out.append(_f("QUERY_IN_LOOP", n, "php-performance", f"{node_text(n, src)[:50]} inside a loop",
                          f"relation '{rel}' lazy-loaded once per item", "database round-trip per row",
                          "N+1: each iteration runs another query for the relation. Eager-load it in the query "
                          f"(->with('{rel}') / ->withCount('{rel}')) before the loop."))
            break
    return out


def _invariants(root, src):
    out = []
    for n in iter_nodes(root):
        if n.type not in {"object_creation_expression", "function_call_expression"}:
            continue
        loop = enclosing(n, LOOPS)
        if loop is None:
            continue
        what = None
        if n.type == "object_creation_expression":
            ty = next((node_text(c, src) for c in n.named_children if c.type in {"name", "qualified_name"}), "").lstrip("\\")
            if ty in {"DateTimeZone", "NumberFormatter", "IntlDateFormatter", "Collator"}:
                what = f"new {ty}(...)"
        else:
            _, name = call_name(n, src)
            if name == "file_get_contents" and n.parent is not None:
                what = "file_get_contents(...)"
            elif name == "json_decode" and any(c.type == "function_call_expression" and call_name(c, src)[1] ==
                                               "file_get_contents" for c in iter_nodes(n)):
                continue  # reported on the inner read
        if what is None:
            continue
        if loop.type == "foreach_statement":
            body = loop.child_by_field_name("body")
            vars_ = {node_text(c, src) for c in iter_nodes(loop) if c.type == "variable_name" and
                     (body is None or not (c.start_byte >= body.start_byte and c.end_byte <= body.end_byte))}
        else:
            init = loop.child_by_field_name("initialize")
            vars_ = {node_text(c, src) for c in iter_nodes(init)} if init is not None else set()
        used = {node_text(c, src) for c in iter_nodes(n) if c.type == "variable_name"}
        args = call_args(n)
        if used & vars_ or (what.startswith("file_get_contents") and args and
                            re.match(r"""^["']https?://""", node_text(args[0], src))):
            continue
        assigned_in_loop = {node_text(c.child_by_field_name("left"), src) for c in iter_nodes(loop)
                            if c.type == "assignment_expression" and c.child_by_field_name("left") is not None}
        if used & assigned_in_loop:
            continue
        out.append(_f("LOOP_INVARIANT_WORK", n, "php-performance", f"{what} inside a loop",
                      "same arguments on every iteration", "CPU / I/O per item",
                      "This work does not depend on the loop; do it once before the loop and reuse the result."))
    return out


BLADE_LOOP_RE = re.compile(r"@(?:foreach|forelse)\s*\(\s*(\$[\w\->()]+)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)")
BLADE_REL_CALL_RE = r"{item}\s*->\s*(\w+)\s*\(\s*\)\s*->\s*(count|get|first|sum|exists|pluck|latest|where|avg|max|min)\s*\("


def blade_perf(text: str) -> list[dict]:
    """QUERY_IN_LOOP in Blade: `$post->comments()->count()` inside @foreach runs one query per row (the relation method
    builds a fresh query; ->withCount / ->with in the controller avoids it). Plus RENDER_BLOCKING_SCRIPT / IMG_NOT_LAZY."""
    from ...markup import perf_analyze
    out = perf_analyze(text, "php")
    lines = text.split("\n")
    stack: list[str] = []
    for i, ln in enumerate(lines):
        m = BLADE_LOOP_RE.search(ln)
        if m:
            stack.append(m.group(2))
        for item in stack:
            r = re.search(BLADE_REL_CALL_RE.format(item=re.escape(item)), ln)
            if r:
                f = make_finding("QUERY_IN_LOOP", i + 1, severity="low", confidence=0.7,
                                 source=f"{item}->{r.group(1)}()->{r.group(2)}() inside @foreach",
                                 guard="relation queried once per row", sink="database round-trip per row",
                                 reason=f"N+1 in the view: use ->withCount('{r.group(1)}') / ->with('{r.group(1)}') in "
                                        "the controller and read the loaded value here.")
                f["module"] = "php-performance"
                out.append(f)
                break
        if re.search(r"@end(?:foreach|forelse)\b", ln) and stack:
            stack.pop()
    return out
