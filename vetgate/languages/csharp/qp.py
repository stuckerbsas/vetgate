"""C# request-path quality and performance rules (all low; reported, never blocking).

focus quality (csharp-quality):
  SHARED_MUTABLE_STATE       static (or middleware / declared-singleton) non-thread-safe collection or scalar written
                             in a method outside `lock`
  CANCELLATION_NOT_FORWARDED method with a CancellationToken parameter awaits an EF / HttpClient call that gets no token
  REQUEST_BODY_UNVALIDATED   SuppressModelStateInvalidFilter = true; a bound parameter persisted as-is by a minimal-API
                             lambda or a non-[ApiController] action that never checks ModelState
  ENV_READ_OUTSIDE_CONFIG    Environment.GetEnvironmentVariable inside a controller (not the configuration layer)
  PLACEHOLDER_CHECK          a non-auth check method (Is* / Can* / Validate* ...) whose whole body is `return true;`
focus practices (csharp-practices):
  PROCESS_EXIT_IN_HANDLER    Environment.Exit / Process.Kill in a controller action or minimal-API handler
  FIRE_AND_FORGET_TASK       `_ = x.SomethingAsync(..)` or a bare `x.SomethingAsync(..);` statement in an async method
  STRING_CONCAT_IN_LOOP      `s = s + ...` on a string inside a loop (the `+=` form is in practices_more.py)
  HTTPCLIENT_PER_CALL        (practices.py) / CLIENT_PER_REQUEST: SmtpClient, MongoClient, RestClient ... built per call
focus performance (csharp-performance):
  UNBOUNDED_QUERY            a whole DbSet (no Where / Take / paging) materialised and returned by a handler
  UNBOUNDED_CACHE            static / injected dictionary or IMemoryCache used as a cache with no eviction, size or expiry
  SEQUENTIAL_AWAITS          independent HttpClient calls awaited one after another
  SYNC_HASH_IN_HANDLER       BCrypt / PBKDF2 hashing inside an async request handler (blocks a pool thread)
"""
import re

from ...agentic import is_auth_name
from .common import call_arguments, enclosing, extract_attribute_names, invocation_name, iter_nodes, line_of, \
    make_finding, node_text

METHODS = {"method_declaration", "local_function_statement", "constructor_declaration"}
FUNCS = METHODS | {"lambda_expression", "anonymous_method_expression", "accessor_declaration"}
LOOPS = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
HTTP_ATTRS = {"HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "Route", "AcceptVerbs"}
MAP_METHODS = {"MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods", "Map"}
MUTABLE_COLL_RE = re.compile(r"^(?:System\.Collections\.Generic\.)?(?:Dictionary|List|HashSet|Queue|Stack|SortedDictionary|"
                             r"SortedList|SortedSet|LinkedList)<|^(?:Hashtable|ArrayList)$")
SAFE_COLL_RE = re.compile(r"Concurrent|Immutable|Frozen|IReadOnly|ReadOnly|ThreadLocal|AsyncLocal|Lazy<|Channel<|"
                          r"BlockingCollection|ObjectPool")
SCALAR_TYPES = {"int", "long", "string", "string?", "bool", "decimal", "double", "DateTime", "DateTime?", "int?", "long?",
                "Guid", "Guid?", "object", "object?"}
MUTATORS = {"Add", "Remove", "Clear", "Insert", "AddRange", "RemoveAt", "RemoveAll", "Enqueue", "Dequeue", "Push",
            "Pop", "TryAdd", "RemoveRange", "Sort", "Reverse", "InsertRange", "AddOrUpdate", "TryRemove"}
CACHE_NAME_RE = re.compile(r"(?i)cache|memo|lookup")
EF_MATERIALISERS = {"ToListAsync", "ToArrayAsync", "ToList", "ToArray", "AsAsyncEnumerable"}
DB_ROOT_RE = re.compile(r"(?i)^(?:_?(?:db|ctx|context|dbContext|dbCtx|dataContext)|\w*(?:Context|DbContext))$")
BOUND_RE = re.compile(r"\.(?:Where|Take|TakeWhile|Skip|First\w*|Single\w*|Find\w*|Page\w*|ToPaged\w*|Limit|"
                      r"FromSql\w*|GroupBy|Count\w*|Any\w*|Sum\w*|Max\w*|Min\w*|Distinct)\b")
CT_AWARE = {"ToListAsync", "ToArrayAsync", "ToDictionaryAsync", "FirstAsync", "FirstOrDefaultAsync", "SingleAsync",
            "SingleOrDefaultAsync", "AnyAsync", "AllAsync", "CountAsync", "LongCountAsync", "SumAsync", "MaxAsync",
            "MinAsync", "AverageAsync", "SaveChangesAsync", "ExecuteUpdateAsync", "ExecuteDeleteAsync", "LoadAsync",
            "GetAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync", "SendAsync", "GetStringAsync",
            "GetByteArrayAsync", "GetStreamAsync", "GetFromJsonAsync", "PostAsJsonAsync", "PutAsJsonAsync",
            "ReadAsStringAsync", "ReadFromJsonAsync", "ReadAsByteArrayAsync", "ReadAsStreamAsync", "LastOrDefaultAsync",
            "LastAsync", "ExecuteSqlRawAsync", "ExecuteSqlInterpolatedAsync"}
CT_WRITES = {"SaveChangesAsync", "ExecuteUpdateAsync", "ExecuteDeleteAsync", "ExecuteSqlRawAsync",
             "ExecuteSqlInterpolatedAsync"}
HTTP_CALLS = {"GetAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync", "SendAsync", "GetStringAsync",
              "GetByteArrayAsync", "GetStreamAsync", "GetFromJsonAsync", "PostAsJsonAsync", "PutAsJsonAsync"}
HTTP_RECV_RE = re.compile(r"(?i)http|client$|^_?client|api$")
PER_CALL_CLIENTS = {"SmtpClient", "MongoClient", "RestClient", "WebClient", "ServiceBusClient", "BlobServiceClient",
                    "CosmosClient", "ConnectionMultiplexer", "AmazonS3Client", "SecretClient"}
EXIT_CALLS = {("Environment", "Exit"), ("Environment", "FailFast")}
CHECK_NAME_RE = re.compile(r"^(?:Is|Can|Has|Should|Validate|Verify|Check|Ensure|Allow)[A-Z]\w*$")
FAKE_CLASS_RE = re.compile(r"class\s+(?:Fake|Stub|Mock|Dummy|Null|InMemory|Noop|NoOp|AllowAll|Test)\w*|"
                           r"class\s+\w*(?:Fake|Stub|Mock|Dummy|Double)\b")
TEST_PATH_RE = re.compile(r"(?:^|/)(?i:tests?|specs?|__tests__|__mocks__|fakes?|mocks?|stubs?)/|Tests?\.cs$|\.Tests?/")
MOCK_BUILDERS = {"ReturnsAsync", "ThrowsAsync", "CallbackAsync", "ReturnsForAnyArgsAsync"}
INIT_NAME_RE = re.compile(r"^(?:Init\w*|Initialize\w*|Configure\w*|Setup|SetUp|Seed\w*|"
                          r"Bootstrap\w*|Warm\w*|Main)$")
WRITE_RE = re.compile(r"\b(?:SaveChanges(?:Async)?|ExecuteUpdate\w*|ExecuteDelete\w*)\s*\(")


def _f(rule, node, module, source, guard, sink, reason, confidence=0.7):
    f = make_finding(rule, line_of(node) if not isinstance(node, int) else node, severity="low",
                     confidence=confidence, source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = module
    return f


def _modifiers(n, src) -> set[str]:
    return {node_text(c, src) for c in n.children if c.type == "modifier"}


def _cls(n):
    return enclosing(n, {"class_declaration", "record_declaration", "struct_declaration"})


def _cls_head(cls, src) -> str:
    if cls is None:
        return ""
    body = cls.child_by_field_name("body")
    return src[cls.start_byte:body.start_byte].decode("utf-8", errors="ignore") if body is not None else ""


def _is_controller(cls, src) -> bool:
    head = _cls_head(cls, src)
    return bool(re.search(r":\s*(?:[\w.]+\.)?(?:Controller|ControllerBase|ApiController)\b|class\s+\w+Controller\b", head))


def _map_lambda(fn, src) -> bool:
    if fn is None or fn.type not in {"lambda_expression", "anonymous_method_expression"}:
        return False
    p = fn.parent
    while p is not None and p.type in {"argument", "argument_list"}:
        p = p.parent
    return p is not None and p.type == "invocation_expression" and invocation_name(p, src)[1] in MAP_METHODS


def _is_handler(fn, src) -> bool:
    if fn is None:
        return False
    if _map_lambda(fn, src):
        return True
    if fn.type != "method_declaration":
        return False
    if extract_attribute_names(fn, src) & HTTP_ATTRS:
        return True
    cls = _cls(fn)
    return _is_controller(cls, src) and "public" in _modifiers(fn, src) and "static" not in _modifiers(fn, src)


def _handler_of(n, src):
    fn = enclosing(n, FUNCS)
    while fn is not None:
        if _is_handler(fn, src):
            return fn
        fn = enclosing(fn, FUNCS)
    return None


def _is_async(fn, src) -> bool:
    if fn.type in {"lambda_expression", "anonymous_method_expression"}:
        return node_text(fn, src).lstrip().startswith("async")
    return "async" in _modifiers(fn, src)


def _params(fn, src) -> list[tuple[str, str, object]]:
    pl = fn.child_by_field_name("parameters") or next((c for c in fn.children if c.type == "parameter_list"), None)
    out = []
    if pl is None:
        if fn.type == "lambda_expression":  # x => ...
            p = fn.child_by_field_name("parameters")
            if p is not None and p.type == "identifier":
                out.append(("", node_text(p, src), p))
        return out
    for p in pl.children:
        if p.type == "parameter":
            t, nm = p.child_by_field_name("type"), p.child_by_field_name("name")
            if nm is not None:
                out.append((node_text(t, src) if t is not None else "", node_text(nm, src), p))
    return out


# ---------------------------------------------------------------------------------------------- shared state
def _fields(root, src):
    """name -> (field node, type text, modifiers, initializer text) for class fields of the file."""
    out = {}
    for n in iter_nodes(root):
        if n.type != "field_declaration":
            continue
        mods = _modifiers(n, src)
        vd = next((c for c in n.children if c.type == "variable_declaration"), None)
        if vd is None or "const" in mods:
            continue
        ty = node_text(vd.child_by_field_name("type"), src)
        for d in vd.children:
            if d.type == "variable_declarator":
                nm = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                init = [c for c in d.named_children if nm is None or c.id != nm.id]
                out[node_text(nm, src)] = (n, ty, mods, node_text(init[-1], src) if init else "")
    return out


def _singletonish(cls, src, code) -> bool:
    """Middleware (a RequestDelegate constructor), a hosted service, or a class this file registers as a singleton."""
    if cls is None:
        return False
    name_n = cls.child_by_field_name("name")
    name = node_text(name_n, src) if name_n is not None else ""
    head = _cls_head(cls, src)
    if re.search(r":\s*.*\bIMiddleware\b", head):
        return True
    if re.search(r"\bRequestDelegate\s+\w+", node_text(cls, src)):
        return True
    return bool(name) and bool(re.search(rf"AddSingleton\s*(?:<\s*(?:\w+\s*,\s*)?{re.escape(name)}\s*>|\(\s*(?:typeof\s*\(\s*)?"
                                         rf"{re.escape(name)}\b)", code))


def _target_name(expr, src) -> str:
    """Last identifier of the written / mutated target (`Carts[k]` -> Carts, `AuditTrail.Entries` -> Entries)."""
    while expr is not None and expr.type == "element_access_expression":
        expr = expr.child_by_field_name("expression") or expr.named_children[0]
    if expr is None:
        return ""
    if expr.type == "member_access_expression":
        obj = expr.child_by_field_name("expression")
        if obj is not None and obj.type not in {"this_expression", "identifier", "member_access_expression"}:
            return ""
        return node_text(expr.child_by_field_name("name"), src)
    return node_text(expr, src) if expr.type == "identifier" else ""


def _shared_state(root, src, code):
    fields = _fields(root, src)
    if not fields:
        return [], []
    quality, perf = [], []
    seen = set()
    for n in iter_nodes(root):
        t = n.type
        target = None
        kind = None
        if t == "assignment_expression":
            left = n.child_by_field_name("left")
            target = _target_name(left, src)
            kind = "index" if left is not None and left.type == "element_access_expression" else "assign"
        elif t in {"postfix_unary_expression", "prefix_unary_expression"} and re.search(r"\+\+|--", node_text(n, src)):
            e = n.named_children[0] if n.named_children else None
            target, kind = (_target_name(e, src), "assign") if e is not None else (None, None)
        elif t == "invocation_expression":
            recv, name = invocation_name(n, src)
            fn = n.child_by_field_name("function")
            if name in MUTATORS and fn is not None and fn.type == "member_access_expression":
                target, kind = _target_name(fn.child_by_field_name("expression"), src), "mutate"
        if not target or target not in fields:
            continue
        fdecl, ty, mods, init = fields[target]
        m = enclosing(n, METHODS | {"accessor_declaration"})
        if m is None or m.type == "constructor_declaration" or enclosing(n, {"lock_statement"}) is not None:
            continue
        if "Interlocked" in node_text(m, src) or "[ThreadStatic]" in node_text(fdecl, src):
            continue
        mname = node_text(m.child_by_field_name("name"), src) if m.child_by_field_name("name") is not None else ""
        if INIT_NAME_RE.match(mname):
            continue  # one-time setup (provider Initialize, Configure, Register...)
        coll = bool(MUTABLE_COLL_RE.search(ty)) or (ty == "var" and bool(MUTABLE_COLL_RE.search(init.replace("new ", ""))))
        if SAFE_COLL_RE.search(ty) or SAFE_COLL_RE.search(init):
            coll_safe = True
        else:
            coll_safe = False
        static = "static" in mods
        owner = _cls(fdecl)
        shared = static or _singletonish(owner, src, code)
        if not shared:
            continue
        # static scalar written outside the constructor, or a non-thread-safe collection mutated
        scalar = ty in SCALAR_TYPES and kind == "assign" and "readonly" not in mods and (
            _handler_of(n, src) is not None or _is_controller(owner, src) or _singletonish(owner, src, code))
        if (coll and not coll_safe and kind in {"index", "mutate"}) or scalar:
            if CACHE_NAME_RE.search(target) and coll:
                pass  # reported below as a cache (and as shared state: a plain Dictionary is not thread-safe)
            key = (target, line_of(n))
            if key in seen:
                continue
            seen.add(key)
            if target not in seen:  # the declaration too: the problem is the field as much as each write
                seen.add(target)
                quality.append(_f("SHARED_MUTABLE_STATE", fdecl, "csharp-quality",
                                  f"'{target}' declared {'static' if static else 'in a singleton'} and written per call",
                                  "not thread-safe", "state shared across requests and users",
                                  "Every request shares this field; see the write sites reported below it.", 0.6))
            quality.append(_f("SHARED_MUTABLE_STATE", n, "csharp-quality",
                              f"'{target}' ({'static ' if static else 'singleton '}{ty}) written during a call",
                              "no lock / thread-safe collection; every concurrent request shares it",
                              "state shared across requests and users",
                              "Concurrent requests race on it: lost updates, corrupted collections, one user's data "
                              "seen by another. Keep request data request-scoped, or use a ConcurrentDictionary / lock "
                              "/ an external store."))
    return quality, perf


def _unbounded_cache(root, src, code, test=False):
    """A dictionary field used as get-then-store cache (TryGetValue / ContainsKey and a write) with no eviction."""
    out = []
    if test:
        return out  # a test process lives for one run
    fields = _fields(root, src)
    for name, (fdecl, ty, mods, init) in fields.items():
        if not (re.search(r"Dictionary<|Hashtable", ty) or re.search(r"Dictionary<", init)):
            continue
        cls = _cls(fdecl)
        cache_named = bool(CACHE_NAME_RE.search(name))
        cls_name = node_text(cls.child_by_field_name("name"), src) if cls is not None and \
            cls.child_by_field_name("name") is not None else ""
        # long-lived only: static, a singleton-looking class, or a class that is itself a cache (an instance field of
        # a scoped / transient service dies with the request)
        if cls is None or not ("static" in mods or _singletonish(cls, src, code) or
                               (cache_named and CACHE_NAME_RE.search(cls_name))):
            continue
        body = node_text(cls, src).replace(node_text(fdecl, src), "")
        esc = re.escape(name)
        if not re.search(rf"\b{esc}\s*\.\s*(?:TryGetValue|ContainsKey|GetOrAdd)\b", body):
            continue
        if re.search(rf"\b{esc}\s*\.\s*(?:Remove|TryRemove|Clear|Count\b|Keys\.Count)|\b{esc}\s*=\s*new\b", body):
            continue
        for n in iter_nodes(cls):
            hit = None
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "element_access_expression" and _target_name(left, src) == name:
                    hit = n
            elif n.type == "invocation_expression":
                recv, m = invocation_name(n, src)
                if m in {"TryAdd", "Add", "GetOrAdd", "AddOrUpdate"} and recv.split(".")[-1] == name:
                    hit = n
            if hit is not None and enclosing(hit, {"constructor_declaration"}) is None:
                m = enclosing(hit, METHODS | {"accessor_declaration"})
                mtxt = node_text(m, src) if m is not None else ""
                # cache-shaped use: a miss check and a store in the same method (memoisation). GetOrAdd on a
                # throttle / lock / rate window keyed per entity is per-key state, not a cache, unless it is named one.
                miss = re.search(rf"\b{esc}\s*\.\s*(?:TryGetValue|ContainsKey)\b", mtxt) or \
                    (cache_named and re.search(rf"\b{esc}\s*\.\s*GetOrAdd\b", mtxt))
                if not miss or re.search(r"(?i)ttl|expir|maxage|lifetime|stale", mtxt):
                    continue  # no memo shape, or entries are aged out on read (time-to-live)
                val = node_text(hit.child_by_field_name("right"), src) if hit.type == "assignment_expression" else \
                    " ".join(node_text(a, src) for a in call_arguments(hit)[1:])
                if not CACHE_NAME_RE.search(name) and re.search(r"(?i)^\s*(?:\w*now\w*|DateTime(?:Offset)?\.\w*Now|"
                                                                r"\(?\s*\w+\s*\+\s*1\s*\)?)\s*$", val or ""):
                    continue  # a last-seen time / counter per key (log throttle), not a stored result

                out.append(_f("UNBOUNDED_CACHE", fdecl, "csharp-performance", f"'{name}' declared as an unbounded cache",
                              "no size limit, eviction or expiry", "process memory",
                              "See the write site reported below.", 0.6))
                out.append(_f("UNBOUNDED_CACHE", hit, "csharp-performance", f"'{name}' grows with every new key",
                              "no size limit, eviction or expiry", "process memory",
                              "A dictionary used as a cache keeps every key forever: memory grows with the key "
                              "space until the process is recycled. Use IMemoryCache with SizeLimit and expirations "
                              "(or a bounded LRU)."))
                break
    for n in iter_nodes(root):  # IMemoryCache.Set(key, value) with no expiry / options
        if n.type != "invocation_expression":
            continue
        recv, m = invocation_name(n, src)
        if m == "Set" and re.search(r"(?i)cache$", recv) and len(call_arguments(n)) == 2 \
                and "SizeLimit" not in code and "IDistributedCache" not in code:
            out.append(_f("UNBOUNDED_CACHE", n, "csharp-performance", f"{recv}.Set(key, value) with no options",
                          "no absolute / sliding expiration and no size", "process memory",
                          "An entry with no expiration stays until memory pressure evicts everything; pass "
                          "MemoryCacheEntryOptions with an expiration (and a size when SizeLimit is set)."))
    return out


# ---------------------------------------------------------------------------------------------- cancellation
def _cancellation(root, src):
    out = []
    for fn in iter_nodes(root):
        if fn.type not in FUNCS:
            continue
        tokens = [nm for ty, nm, _ in _params(fn, src) if ty.rstrip("?") == "CancellationToken"]
        if not tokens or not _is_async(fn, src):
            continue
        body = fn.child_by_field_name("body") or next((c for c in fn.children if c.type in {"block", "arrow_expression_clause"}), None)
        if body is None:
            continue
        btxt = node_text(body, src)
        # the token is visibly managed (linked / timeout source) or already forwarded elsewhere: a write left without
        # it is a deliberate "finish what was decided" (an audit row, a status update), not a forgotten token
        managed = bool(re.search(r"CreateLinkedTokenSource|CancelAfter", btxt))
        forwards = any(re.search(rf"[(,]\s*(?:\w+\s*:\s*)?{re.escape(t)}\s*[),]", btxt) for t in tokens)
        for aw in iter_nodes(body):
            if aw.type != "await_expression" or enclosing(aw, FUNCS).id != fn.id:
                continue
            inv = next((c for c in aw.named_children if c.type == "invocation_expression"), None)
            if inv is None:
                continue
            recv, name = invocation_name(inv, src)
            if name == "ConfigureAwait":
                f = inv.child_by_field_name("function")
                inner = f.child_by_field_name("expression") if f is not None else None
                if inner is None or inner.type != "invocation_expression":
                    continue
                inv = inner
                recv, name = invocation_name(inv, src)
            if name not in CT_AWARE:
                continue
            if managed or (forwards and name in CT_WRITES):
                continue
            args_txt = node_text(inv.child_by_field_name("arguments") or inv, src)
            above = src[max(0, inv.start_byte - 300):inv.start_byte].decode("utf-8", errors="ignore").split("\n")[-4:]
            if any(re.search(r"(?i)//.*(?:cancel|token|disconnect|abort|must (?:complete|finish)|intentional|deliberate)", x)
                   for x in above):
                continue
            if any(re.search(rf"\b{re.escape(t)}\b", args_txt) for t in tokens) or "CancellationToken" in args_txt \
                    or re.search(r"(?i)\b\w*(?:token|ct|cancel)\w*\b", args_txt):
                continue
            out.append(_f("CANCELLATION_NOT_FORWARDED", inv, "csharp-quality",
                          f"await {recv.split('.')[-1] or name}.{name}(...) without '{tokens[0]}'"[:90],
                          "the method receives a CancellationToken but does not pass it on",
                          "database / HTTP work for an abandoned request",
                          "When the client disconnects the query or call keeps running and holds a connection. Pass "
                          f"{tokens[0]} to every awaited call (or CancellationToken.None, deliberately).", 0.8))
    return out


# ---------------------------------------------------------------------------------------------- validation
def _validation(root, src, code, path=None):
    from ...projectfacts import proves_fact
    out = []
    for n in iter_nodes(root):
        if n.type == "assignment_expression" and re.match(r"(?:\w+\.)*SuppressModelStateInvalidFilter\s*=\s*true",
                                                          node_text(n, src).replace("\n", " ")):
            out.append(_f("REQUEST_BODY_UNVALIDATED", n, "csharp-quality", "SuppressModelStateInvalidFilter = true",
                          "automatic 400 on invalid models switched off for every [ApiController]",
                          "every action's model binding",
                          "Invalid models now reach the actions, which rarely check ModelState themselves. Keep the "
                          "filter, or check ModelState.IsValid in each action.", 0.8))
    for fn in iter_nodes(root):
        if fn.type not in {"method_declaration", "lambda_expression"}:
            continue
        if fn.type == "lambda_expression":
            if not _map_lambda(fn, src):
                continue
        else:
            cls = _cls(fn)
            if not _is_handler(fn, src) or not _is_controller(cls, src):
                continue
            if "ApiController" in (extract_attribute_names(cls, src) if cls is not None else set()) and \
                    "SuppressModelStateInvalidFilter" not in code:
                continue
            if not (extract_attribute_names(fn, src) & {"HttpPost", "HttpPut", "HttpPatch"}):
                continue
        btxt = node_text(fn, src)
        if re.search(r"ModelState|TryValidateModel|Validator\.|\.Validate(?:Async)?\(|IValidator|AddEndpointFilter|"
                     r"WithParameterValidation|Validate\w*\(", btxt):
            continue
        complex_params = {nm for ty, nm, p in _params(fn, src)
                          if ty and ty[0].isupper() and not re.match(r"^(?:CancellationToken|HttpContext|HttpRequest|"
                                                                    r"ClaimsPrincipal|I[A-Z]\w*|\w*(?:Context|Db|Service|"
                                                                    r"Repository|Logger|Options|Manager)\b|String|Guid|"
                                                                    r"DateTime|IFormFile)", ty)
                          and "Bind" not in node_text(p, src)}
        if not complex_params:
            continue
        hit_any = False
        for inv in iter_nodes(fn):
            if inv.type != "invocation_expression":
                continue
            recv, name = invocation_name(inv, src)
            if name not in {"Add", "AddAsync", "Update", "Attach", "AddRange", "InsertOne", "InsertOneAsync", "Insert",
                            "InsertAsync", "ReplaceOne", "ReplaceOneAsync"}:
                continue
            args = call_arguments(inv)
            if args and args[0].type == "identifier" and node_text(args[0], src) in complex_params and \
                    (DB_ROOT_RE.match(recv.split(".")[0].lstrip("_")) or re.search(r"(?i)db|context|repo|collection|set",
                                                                                     recv)):
                out.append(_f("REQUEST_BODY_UNVALIDATED", inv, "csharp-quality",
                              f"bound parameter '{node_text(args[0], src)}' persisted as-is",
                              "no ModelState / validator check and no field allowlist",
                              "database row", "Every posted field, valid or not and including ones the form never "
                              "showed (overposting), is stored. Validate the model and map an input DTO onto the "
                              "entity field by field."))
                hit_any = True
        if hit_any or fn.type != "method_declaration" or (path is not None and proves_fact(path, "cs_validation_global")):
            continue
        # the DTO is copied field by field onto an entity that is then stored: still unvalidated (empty required
        # fields, bad formats reach the database). Manual checks (BadRequest / ValidationProblem / throw) count.
        if re.search(r"\b(?:BadRequest|ValidationProblem|UnprocessableEntity)\s*\(|\bthrow\s+new\s+\w*(?:Argument|"
                     r"Validation)\w*|string\s*\.\s*IsNullOrWhiteSpace|string\s*\.\s*IsNullOrEmpty", btxt):
            continue
        if not any(re.search(rf"\b{re.escape(nm)}\s*\.\s*[A-Z]\w*", btxt) for nm in complex_params):
            continue
        persists = []
        for inv in iter_nodes(fn):
            if inv.type != "invocation_expression":
                continue
            recv, name = invocation_name(inv, src)
            if name in {"Add", "AddAsync", "AddRange", "Update", "SaveChanges", "SaveChangesAsync", "InsertOne",
                        "InsertOneAsync", "Insert", "InsertAsync"} and \
                    (DB_ROOT_RE.match(recv.replace("this.", "").split(".")[0].lstrip("_")) or
                     re.search(r"(?i)db|context|repo|collection", recv)):
                persists.append(inv)
        if persists:
            first = persists[0]
            out.append(_f("REQUEST_BODY_UNVALIDATED", first, "csharp-quality",
                          "posted model stored without validation",
                          "controller without [ApiController], no ModelState / validator check",
                          "database row", "The model binder never rejects invalid input here: missing required "
                          "fields and bad formats are copied onto the entity and stored. Add [ApiController] or "
                          "check ModelState.IsValid (return the errors) before saving."))
            last = persists[-1]
            if line_of(last) - line_of(first) > 3:
                out.append(_f("REQUEST_BODY_UNVALIDATED", last, "csharp-quality", "posted model stored without validation",
                              "see the first persist call reported above", "database row",
                              "Same unvalidated input, saved here.", 0.6))
    return out


# ---------------------------------------------------------------------------------------------- misc quality
def _misc(root, src, code, path_txt, focuses, test=False):
    out = []
    for n in iter_nodes(root):
        t = n.type
        if t == "invocation_expression":
            recv, name = invocation_name(n, src)
            r = recv.split(".")[-1]
            if "practices" in focuses and ((r, name) in EXIT_CALLS or (name == "Kill" and "GetCurrentProcess" in recv)) \
                    and _handler_of(n, src) is not None:
                out.append(_f("PROCESS_EXIT_IN_HANDLER", n, "csharp-practices", f"{recv}.{name}() in a request handler",
                              "request input can stop the server", "service availability",
                              "One bad request takes the whole server down; return an error status instead."))
            if "quality" in focuses and r == "Environment" and name == "GetEnvironmentVariable" and \
                    _is_controller(_cls(n), src):
                out.append(_f("ENV_READ_OUTSIDE_CONFIG", n, "csharp-quality", "Environment.GetEnvironmentVariable in a controller",
                              "bypasses IConfiguration (appsettings, user secrets, Key Vault, test overrides)",
                              "configuration lookup",
                              "Read settings through IConfiguration / IOptions bound at startup; a raw environment "
                              "read is null wherever the value comes from another provider.", 0.6))
            if "practices" in focuses and name.endswith("Async") and name != "Run" and not recv.endswith("Task") and \
                    not test and name not in MOCK_BUILDERS and not re.search(r"\b(?:It|Arg)\.\w+|\.Received\(|\.DidNotReceive",
                                                                          node_text(n, src)):
                p = n.parent
                discard = p is not None and p.type == "assignment_expression" and \
                    node_text(p.child_by_field_name("left"), src) == "_"
                bare = p is not None and p.type == "expression_statement"
                fn = enclosing(n, FUNCS)
                if (discard or (bare and fn is not None and _is_async(fn, src))) and \
                        not re.search(r"(?i)queue|channel|writer|background|fire", recv + name) and \
                        not (discard and (re.search(r"(?i)log|audit|trace|telemetry|metric", recv.split(".")[-1] + name)
                                          or enclosing(n, {"catch_clause"}) is not None)):
                    # `_ = log.WriteAsync(..)` / a discard inside a catch: deliberate best-effort side work
                    out.append(_f("FIRE_AND_FORGET_TASK", n, "csharp-practices", f"{name}(...) not awaited",
                                  "task discarded: no await, error handling or host lifetime",
                                  "unobserved failures / work cut off",
                                  "Failures of this call vanish and the request can finish (and dispose its scope) "
                                  "before the work does. Await it, or hand it to a background queue / hosted service."))
        elif t == "object_creation_expression" and "practices" in focuses:
            ty = node_text(n.child_by_field_name("type"), src).split(".")[-1].split("<")[0]
            stmt = enclosing(n, {"local_declaration_statement", "using_statement"})
            if ty == "SmtpClient" and stmt is not None and (stmt.type == "using_statement" or
                                                             node_text(stmt, src).lstrip().startswith("using")):
                continue  # one disposed SmtpClient per message is its intended use (it cannot send concurrently)
            if ty in PER_CALL_CLIENTS:
                m = enclosing(n, FUNCS)
                if m is not None and enclosing(n, {"constructor_declaration"}) is None and \
                        enclosing(n, {"field_declaration"}) is None and not re.search(r"(?i)program|startup", path_txt):
                    out.append(_f("CLIENT_PER_REQUEST", n, "csharp-practices", f"new {ty}(...) inside a method",
                                  "client built per call instead of one shared / injected instance",
                                  "sockets, connections, handshakes",
                                  f"{ty} is meant to be created once and reused; one per call pays the connection "
                                  "setup every time and can exhaust sockets under load. Register it once in DI."))
        elif t == "assignment_expression" and "practices" in focuses:
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or right is None or left.type != "identifier" or right.type != "binary_expression":
                continue
            if not node_text(n, src).replace(" ", "").startswith(node_text(left, src) + "=" + node_text(left, src) + "+"):
                continue
            if enclosing(n, LOOPS) is None:
                continue
            m = enclosing(n, METHODS)
            name = node_text(left, src)
            if m is not None and re.search(rf"\b(?:string|String)\s+{re.escape(name)}\b|\bvar\s+{re.escape(name)}\s*=\s*"
                                           rf"(?:\$?@?\"|string\.Empty|String\.Empty)", node_text(m, src)):
                out.append(_f("STRING_CONCAT_IN_LOOP", n, "csharp-practices", f"{name} = {name} + ... inside a loop",
                              "repeated string concatenation instead of StringBuilder / string.Join",
                              "allocations / GC pressure",
                              "Each concatenation copies the whole string (O(n^2)); use StringBuilder or string.Join."))
        elif t == "method_declaration" and "quality" in focuses:
            nm = node_text(n.child_by_field_name("name"), src)
            body = n.child_by_field_name("body")
            if body is None or not CHECK_NAME_RE.match(nm) or is_auth_name(nm) or test or \
                    FAKE_CLASS_RE.search(_cls_head(_cls(n), src)):
                continue
            stmts = [c for c in body.named_children if c.type != "comment"]
            if len(stmts) == 1 and re.fullmatch(r"return\s+true\s*;", node_text(stmts[0], src)) and \
                    "override" not in _modifiers(n, src) and _params(n, src):
                out.append(_f("PLACEHOLDER_CHECK", stmts[0], "csharp-quality", f"{nm}(...) always returns true",
                              "the check ignores its input", "every caller relying on the check",
                              "A check that always passes makes the feature look done while it validates nothing. "
                              "Implement it, or fail closed until it is."))
    return out


# ---------------------------------------------------------------------------------------------- performance
def _unbounded_query(root, src):
    out = []
    for inv in iter_nodes(root):
        if inv.type != "invocation_expression":
            continue
        recv, name = invocation_name(inv, src)
        if name not in EF_MATERIALISERS:
            continue
        root_txt = recv.replace("this.", "").split(".")[0].split("(")[0]
        if not DB_ROOT_RE.match(root_txt) or "." not in recv.replace("this.", ""):
            continue
        if BOUND_RE.search(recv) or "Set<" in root_txt:
            continue
        h = _handler_of(inv, src)
        if h is None or (h.type == "method_declaration" and
                         (extract_attribute_names(h, src) & {"HttpPost", "HttpPut", "HttpDelete", "HttpPatch"})):
            continue
        # the whole table reaches the response: returned directly, or a local that is returned / passed to Ok()
        p = inv.parent
        while p is not None and p.type in {"await_expression", "parenthesized_expression", "argument", "argument_list"}:
            p = p.parent
        direct = p is not None and (p.type in {"return_statement", "lambda_expression", "arrow_expression_clause"} or
                                    (p.type == "invocation_expression" and invocation_name(p, src)[1] in
                                     {"Ok", "Json", "View", "PartialView"}))
        if not direct:
            decl = enclosing(inv, {"variable_declarator"})
            if decl is None or enclosing(decl, FUNCS) is None:
                continue
            var = node_text(decl.child_by_field_name("name") or decl.named_children[0], src)
            ftxt = node_text(h, src)
            if _filtered_in_memory(var, ftxt.replace(node_text(decl, src), "", 1)) and \
                    not SMALL_TABLE_RE.search(recv.split(".")[-1]):
                out.append(_f("UNBOUNDED_QUERY", inv, "csharp-performance", f"{recv}.{name}() then filtered in memory"[:90],
                              "the whole table is loaded; Where / Take run on the list afterwards",
                              "database, memory and response time",
                              "Every row is read and materialised only to keep a few. Apply the Where / Take on the "
                              "query, before ToList, so the database does the filtering."))
                continue
            if re.search(rf"\bforeach\s*\([^)]*\bin\s+{re.escape(var)}\b|\b{re.escape(var)}\s*\.\s*(?:Select|Where|Take|"
                         rf"Skip|GroupBy|ForEach|Count|First)", ftxt):
                continue
            if not re.search(rf"(?:return|Ok|Json|View|Results\.Ok)\s*\(?\s*{re.escape(var)}\s*[);]", ftxt):
                continue
        out.append(_f("UNBOUNDED_QUERY", inv, "csharp-performance", f"{recv}.{name}() returned by a handler"[:90],
                      "no filter, Take or paging: every row is loaded and serialized",
                      "database, memory and response size",
                      "The response grows with the table (slow, memory-heavy, a denial-of-service lever). Page it "
                      "(Skip/Take with a capped page size) or cap it in the query."))
    return out


# reference tables that stay small (a fixed lookup set loaded whole is fine)
SMALL_TABLE_RE = re.compile(r"(?i)countr|currenc|languag|locale|status|type|role|setting|config|lookup|enum|unit|"
                            r"timezone|region|permission|feature|flag")
IN_MEMORY_FILTERS = {"Where", "Take", "Skip", "First", "FirstOrDefault", "Single", "SingleOrDefault", "TakeLast",
                     "Last", "LastOrDefault"}
ORDERING = {"OrderBy", "OrderByDescending", "ThenBy", "ThenByDescending"}


def _filtered_in_memory(var, ftxt) -> bool:
    """Every later use of the loaded list is a filter / take the query could have done (load then filter)."""
    uses = re.findall(rf"(?<![\w.]){re.escape(var)}\b(?:\s*\.\s*(\w+))?", ftxt)
    if not uses or any(u not in IN_MEMORY_FILTERS | ORDERING for u in uses):
        return False
    return any(u in IN_MEMORY_FILTERS for u in uses)


def _sequential(root, src):
    out = []
    for blk in iter_nodes(root):
        if blk.type != "block":
            continue
        run: list = []
        declared: set = set()

        def flush():
            if len(run) >= 2:
                out.append(_f("SEQUENTIAL_AWAITS", run[0][0], "csharp-performance",
                              f"{len(run)} independent remote calls awaited one after another",
                              "no Task.WhenAll: total latency is the sum of the calls", "request latency",
                              "None of these calls uses another's result; start them together and await "
                              "Task.WhenAll so the request waits for the slowest call, not for all of them in turn.", 0.6))
        for st in blk.named_children:
            if st.type == "comment":
                continue
            hit = None
            if st.type == "local_declaration_statement":
                vd = next((c for c in st.named_children if c.type == "variable_declaration"), None)
                dcl = next((c for c in vd.named_children if c.type == "variable_declarator"), None) if vd else None
                aw = next((c for c in iter_nodes(dcl) if c.type == "await_expression"), None) if dcl else None
                if aw is not None:
                    inv = next((c for c in aw.named_children if c.type == "invocation_expression"), None)
                    if inv is not None:
                        recv, name = invocation_name(inv, src)
                        if name in HTTP_CALLS and HTTP_RECV_RE.search(recv.split(".")[-1]):
                            args = node_text(inv.child_by_field_name("arguments") or inv, src)
                            var = node_text(dcl.child_by_field_name("name") or dcl.named_children[0], src)
                            hit = (inv, var, args)
            if hit is None:
                flush()
                run, declared = [], set()
                continue
            if any(re.search(rf"\b{re.escape(v)}\b", hit[2]) for v in declared):
                flush()
                run, declared = [], set()
            run.append(hit)
            declared.add(hit[1])
        flush()
    return out


def _sync_hash(root, src):
    out = []
    for inv in iter_nodes(root):
        if inv.type != "invocation_expression":
            continue
        recv, name = invocation_name(inv, src)
        if not ((recv.endswith("BCrypt") and name in {"HashPassword", "EnhancedHashPassword", "Verify", "EnhancedVerify"})
                or (recv.split(".")[-1] == "Rfc2898DeriveBytes" and name == "Pbkdf2")
                or (recv.split(".")[-1] == "KeyDerivation" and name == "Pbkdf2")):
            continue
        h = _handler_of(inv, src)
        if h is None or not _is_async(h, src):
            continue
        out.append(_f("SYNC_HASH_IN_HANDLER", inv, "csharp-performance", f"{recv}.{name}(...) inside an async handler",
                      "CPU-bound key stretching on the request thread", "thread pool / request throughput",
                      "Password hashing is deliberately slow (tens to hundreds of ms); under load it starves the "
                      "thread pool. Keep the work factor sane and offload heavy hashing (Task.Run or a queue).", 0.6))
    return out


TEST_CLASS_RE = re.compile(r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase|TestFixture|TestClass)\b")


def analyze(root, src: bytes, code: str, path, focuses) -> list[dict]:
    out: list[dict] = []
    path_txt = str(path).replace("\\", "/")
    test_code = bool(TEST_CLASS_RE.search(code)) or (TEST_PATH_RE.search(path_txt) is not None and
                                                     not re.search(r"(?i)controller|endpoint|handler", path_txt))
    if "quality" in focuses:
        q, _ = _shared_state(root, src, code)
        out += [] if test_code else q
        out += _cancellation(root, src)
        out += _validation(root, src, code, path)
    if {"quality", "practices"} & set(focuses):
        out += _misc(root, src, code, path_txt, focuses, TEST_PATH_RE.search(path_txt) is not None)
    if "performance" in focuses:
        out += _unbounded_cache(root, src, code, test_code)
        out += _unbounded_query(root, src)
        out += [] if test_code else _sequential(root, src)
        out += _sync_hash(root, src)
    return out
