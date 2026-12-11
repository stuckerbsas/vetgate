"""Node / Express request-path quality and performance rules (all low; reported, never blocking).

focus quality (nodejs-quality):
  SHARED_MUTABLE_STATE       module-level `let` reassigned, or a module-level object / array / Map mutated, inside a request
                             handler; `app.locals.x = ...` written per request
  CANCELLATION_NOT_FORWARDED a handler that creates an AbortController but calls fetch / axios without its signal
  REQUEST_BODY_UNVALIDATED   the whole `req.body` stored (create / insert / update / Object.assign / spread) by a route with
                             no validation middleware and no schema parse in the handler
  STREAM_PIPE_CRASH          `createReadStream(..).pipe(res)` in a handler with no 'error' listener: a missing file
                             emits an unhandled 'error' event that terminates the process
  CALLBACK_CRASHES_PROCESS   `if (err) throw err` inside a callback (fs / db style) of a request handler
  RESPONSE_WITHOUT_RETURN    an `if` that sends a response (or calls next) without returning, followed by another response
  LOOSE_EQUALITY             `==` / `!=` against a boolean / number / string literal or request data in a handler
  PLACEHOLDER_CHECK          a non-auth check function (is* / can* / validate* ...) whose whole body is `return true`
focus practices (nodejs-practices):
  HTTPCLIENT_PER_CALL        axios.create / got.extend / new http(s).Agent inside a request handler
  CLIENT_PER_REQUEST         new PrismaClient / Pool / MongoClient / Redis / Sequelize ... inside a request handler
focus performance (nodejs-performance):
  UNBOUNDED_QUERY            Model.find({}) / findMany() / findAll() / SELECT without WHERE or LIMIT sent whole to the response
  BLOCKING_CALL_IN_HANDLER   bcrypt hashSync / compareSync, crypto pbkdf2Sync / scryptSync, zlib *Sync in a handler
  SEQUENTIAL_AWAITS          independent remote calls (fetch / axios / *Api / *Client / *Service) awaited one by one
  UNBOUNDED_CACHE            a module-level Map / object used as a cache, written with variable keys, never evicted
  STATIC_ASSETS_NO_CACHE     express.static(dir) with no maxAge / setHeaders
"""
import re

from ...agentic import is_auth_name
from .common import FUNCTION_LIKE, call_args, callee, enclosing, iter_nodes, line_of, make_finding, node_text
from .practices import _in_handler, _is_request_function

RES_METHODS = {"send", "json", "end", "redirect", "render", "sendStatus", "sendFile", "jsonp", "download"}
RES_NAMES = {"res", "response", "reply"}
CACHE_NAME_RE = re.compile(r"(?i)cache|memo|cached")
STORE_CALLS = {"create", "insert", "insertOne", "insertMany", "update", "updateOne", "updateMany", "save", "upsert",
               "findByIdAndUpdate", "findOneAndUpdate", "bulkCreate", "build", "createMany", "replaceOne"}
# a custom repository method named for a write (updateById, saveProduct, createForUser) on a store-like receiver
STORE_VERB_RE = re.compile(r"^(?:update|save|create|insert|upsert|patch|replace|add|store|put)(?:[A-Z_]\w*)$")
STORE_RECV_RE = re.compile(r"(?i)repo(?:sitory)?s?$|model$|store$|dao$|^_?db$|database$|collection$|table$")
VALIDATION_RE = re.compile(r"\.(?:parse|safeParse|parseAsync|validate|validateAsync|validateSync|assert|cast)\s*\(|"
                           r"validationResult\s*\(|matchedData\s*\(|\bcheckSchema\b|\bajv\b|\bJoi\b|\byup\b|\bcelebrate\b|"
                           r"\bvalidate\w*\s*\(|\bpick\s*\(|sanitize\w*\s*\(")
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "all"}
PER_CALL_HTTP = {("axios", "create"), ("got", "extend"), ("https", "Agent"), ("http", "Agent"), ("", "Agent")}
PER_CALL_CLIENTS = {"PrismaClient", "Pool", "MongoClient", "Redis", "Sequelize", "Knex", "DataSource"}
PER_CALL_FACTORIES = {("mysql", "createConnection"), ("mysql", "createPool"), ("mysql2", "createConnection"),
                      ("mysql2", "createPool"), ("redis", "createClient"), ("", "createClient"), ("mongoose", "connect"),
                      ("", "knex")}
BLOCKING = {"hashSync", "compareSync", "genSaltSync", "pbkdf2Sync", "scryptSync", "gzipSync", "gunzipSync",
            "deflateSync", "inflateSync", "brotliCompressSync", "brotliDecompressSync", "generateKeyPairSync"}
REMOTE_RECV_RE = re.compile(r"(?i)^(?:axios|got|ky|superagent|needle|http|https|undici)$|(?:api|client|service|sdk|gateway)$")
REMOTE_FNS = {"fetch", "got", "ky", "$fetch", "ofetch"}
CHECK_NAME_RE = re.compile(r"^(?:is|can|has|should|validate|verify|check|ensure|allow)[A-Z]\w*$")
STRING_NAME_RE = re.compile(r"(?i)^(?:text|str|string|name|message|msg|content|body|html|title|description|query|q|path|"
                            r"url|href|address|line|word|label|value|input|key|prefix|suffix|s|email|slug)s?$")


def _f(rule, node, module, source, guard, sink, reason, confidence=0.7):
    f = make_finding(rule, line_of(node), severity="low", confidence=confidence, source=source, guard=guard, sink=sink,
                     reason=reason)
    f["module"] = module
    return f


def _handler_fn(node, src):
    fn = enclosing(node, FUNCTION_LIKE)
    while fn is not None:
        if _is_request_function(fn, src):
            return fn
        p = fn.parent
        if p is not None and p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
            recv, name = callee(p.parent, src)
            if name in ROUTE_METHODS | {"use"}:
                return fn
        fn = enclosing(fn, FUNCTION_LIKE)
    return None


def _module_decls(root, src):
    """name -> (kind, declaration node, initializer text) for program-level declarations."""
    out = {}
    for st in root.named_children:
        node = st.named_children[0] if st.type == "export_statement" and st.named_children else st
        if node.type not in {"lexical_declaration", "variable_declaration"}:
            continue
        kw = node_text(node, src).split(None, 1)[0]
        for d in node.named_children:
            if d.type != "variable_declarator":
                continue
            nm, val = d.child_by_field_name("name"), d.child_by_field_name("value")
            if nm is None or nm.type != "identifier":
                continue
            vt = node_text(val, src) if val is not None else ""
            if kw in {"let", "var"}:
                kind = "let"
            elif val is not None and (val.type in {"object", "array"} or re.match(r"new\s+(?:Map|Set|WeakMap)\b", vt)):
                kind = "container"
            else:
                continue
            out[node_text(nm, src)] = (kind, d, vt)
    return out


def _root_ident(n, src):
    while n is not None and n.type in {"subscript_expression", "member_expression"}:
        n = n.child_by_field_name("object")
    return node_text(n, src) if n is not None and n.type == "identifier" else ""


STORE_PATH_RE = re.compile(r"(?i)repositor|repo(?:s)?\b|store|models?\b|dao\b|(?:^|[/_.-])(?:data|db|database|seed\w*)(?:[/_.-]|$)")


def _memo_shape(n, fn, target, src, path) -> bool:
    """A get miss followed by a set of a computed value in the same function (memoisation). A record store (a
    repository module standing in for a database, or a set that updates the record just read) is not a cache."""
    if path is not None and STORE_PATH_RE.search("/".join(str(path).replace("\\", "/").split("/")[-2:])):
        return False
    ftxt = node_text(fn, src)
    esc = re.escape(target)
    got = re.search(rf"(?:const|let|var)\s+(\w+)\s*=\s*{esc}\s*\.\s*get\s*\([^;]*;?\s*if\s*\(\s*(!?)\s*\1\b", ftxt)
    has = re.search(rf"if\s*\(\s*(!?)\s*{esc}\s*\.\s*has\s*\(", ftxt)
    if not (got or has):
        return False
    wtxt = node_text(n, src)
    if got and re.search(rf"\b{re.escape(got.group(1))}\b", wtxt):
        return False  # the set stores an update of the record it just read: a store, not a memo
    return True


def _shared_and_cache(root, src, focuses, path=None):
    decls = _module_decls(root, src)
    code = src.decode("utf-8", errors="ignore")
    out = []
    cache_hits = {}
    declared_reported: set = set()
    for n in iter_nodes(root):
        t = n.type
        if t not in {"assignment_expression", "augmented_assignment_expression", "update_expression", "call_expression"}:
            continue
        if enclosing(n, FUNCTION_LIKE) is None:
            continue  # module load: startup-time population
        target, write_kind = None, None
        if t in {"assignment_expression", "augmented_assignment_expression"}:
            left = n.child_by_field_name("left")
            if left is None:
                continue
            ltxt = node_text(left, src)
            if re.match(r"^(?:req\.)?app\.locals\.\w+", ltxt) and "quality" in focuses and _handler_fn(n, src) is not None:
                out.append(_f("SHARED_MUTABLE_STATE", n, "nodejs-quality", f"{ltxt} = ... in a request handler",
                              "app.locals is one object for the whole application", "every later request",
                              "Per-request values written to app.locals leak to concurrent requests of other users "
                              "(and tenants). Use res.locals or req for request-scoped data."))
                continue
            if left.type == "identifier":
                target, write_kind = ltxt, "assign"
            elif left.type in {"subscript_expression", "member_expression"}:
                target, write_kind = _root_ident(left, src), "index"
        elif t == "update_expression":
            arg = n.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                target, write_kind = node_text(arg, src), "assign"
        else:
            recv, name = callee(n, src)
            if name in {"push", "set", "add", "unshift", "splice"}:
                fnode = n.child_by_field_name("function")
                obj = fnode.child_by_field_name("object") if fnode is not None and fnode.type == "member_expression" else None
                target, write_kind = _root_ident(obj, src) if obj is not None else "", "index"
        if not target or target not in decls:
            continue
        kind, d, init = decls[target]
        if (kind == "let") != (write_kind == "assign") and not (kind == "let" and write_kind == "index"):
            continue
        # a local declaration with the same name shadows the module one
        fn = enclosing(n, FUNCTION_LIKE)
        if re.search(rf"\b(?:const|let|var)\s+{re.escape(target)}\b|\(\s*{re.escape(target)}\s*[,)]",
                     node_text(fn, src)):
            continue
        if t in {"assignment_expression", "augmented_assignment_expression"} and write_kind == "assign":
            op = node_text(n, src)[len(node_text(n.child_by_field_name("left"), src)):].lstrip()[:3]
            cond = enclosing(n, {"if_statement"})
            ctxt = node_text(cond.child_by_field_name("condition"), src) if cond is not None else ""
            if op.startswith(("??=", "||=")) or re.search(rf"!\s*{re.escape(target)}\b|\b{re.escape(target)}\s*[!=]==?\s*"
                                                          rf"(?:null|undefined)", ctxt):
                continue  # lazy one-time initialisation of a shared client
        memo_use = init.startswith("new Map") and _handler_fn(n, src) is None and _memo_shape(n, fn, target, src, path)
        if CACHE_NAME_RE.search(target) or re.search(r"(?i)lru|ttl|max", init) or memo_use:
            if write_kind == "index" and target not in cache_hits:
                cache_hits[target] = n
            continue
        h = _handler_fn(n, src)
        if h is None or "quality" not in focuses:
            continue
        if target not in declared_reported:
            declared_reported.add(target)
            out.append(_f("SHARED_MUTABLE_STATE", d, "nodejs-quality", f"module-level '{target}' written by request handlers",
                          "one instance shared by every request and user", "state shared across requests",
                          "Module state outlives the request; see the write sites reported below.", 0.6))
        out.append(_f("SHARED_MUTABLE_STATE", n, "nodejs-quality", f"module-level '{target}' written in a request handler",
                      "one instance shared by every request and user", "state shared across requests",
                      "Module state outlives the request: concurrent requests overwrite each other and one user's "
                      "data is seen by another. Keep it on req / res.locals, or in a store keyed per user."))
    if "performance" in focuses:
        for target, n in cache_hits.items():
            kind, d, init = decls[target]
            esc = re.escape(target)
            if re.search(rf"\b{esc}\s*\.\s*(?:delete|clear|size)\b|delete\s+{esc}\s*\[|\b{esc}\s*=\s*(?:new\b|\{{)|"
                         rf"(?i:lru|ttl|maxSize|max\s*:)", code.replace(node_text(d, src), "")) or \
                    re.search(r"(?i)lru|ttl|max", init):
                continue
            out.append(_f("UNBOUNDED_CACHE", d, "nodejs-performance", f"'{target}' declared as an unbounded cache",
                          "no size limit, eviction or time-to-live", "process memory",
                          "See the write site reported below.", 0.6))
            out.append(_f("UNBOUNDED_CACHE", n, "nodejs-performance", f"'{target}' grows with every new key",
                          "no size limit, eviction or time-to-live", "process memory",
                          "A plain Map / object cache keeps every key forever: memory grows with the key space until "
                          "the process dies. Use an LRU with max and ttl (lru-cache) or delete stale entries."))
    return out


FAKE_CLASS_RE = re.compile(r"class\s+(?:Fake|Stub|Mock|Dummy|Null|InMemory|Noop|AllowAll)\w*|class\s+\w*(?:Fake|Stub|Mock|Dummy)\b")
TEST_PATH_RE = re.compile(r"(?i)(?:^|/)(?:tests?|specs?|__tests__|__mocks__|fakes?|mocks?|stubs?)/|\.(?:test|spec)\.[jt]sx?$")


def _route_has_middleware(fn, src) -> bool:
    p = fn.parent
    if p is None or p.type != "arguments" or p.parent is None or p.parent.type != "call_expression":
        return False
    recv, name = callee(p.parent, src)
    args = call_args(p.parent)
    if name not in ROUTE_METHODS:
        return False
    rest = [a for a in args if a.id != fn.id and a.type not in {"string", "template_string", "regex"}]
    return bool(rest)


def _validation(fn, src, path=None):
    out = []
    if _route_has_middleware(fn, src):
        return out
    from ...projectfacts import proves_fact
    if path is not None and proves_fact(path, "js_validation_global"):
        return out  # a validation middleware mounted app-wide (app.use(validate...)) covers the routes
    body = fn.child_by_field_name("body")
    if body is None:
        return out
    btxt = node_text(body, src)
    if VALIDATION_RE.search(btxt) or "req.body" not in btxt:
        return out
    for n in iter_nodes(body):
        if n.type != "member_expression" or node_text(n, src) != "req.body":
            continue
        p = n.parent
        if p is not None and p.type in {"member_expression", "subscript_expression"} and p.child_by_field_name("object") \
                is not None and p.child_by_field_name("object").id == n.id:
            continue  # req.body.field
        hit = None
        q = p
        if q is not None and q.type == "spread_element":
            q = q.parent.parent if q.parent is not None else None  # object -> its parent
        while q is not None and q.type in {"pair", "object", "arguments"}:
            q = q.parent
        if q is not None and q.type in {"call_expression", "new_expression"}:
            recv, name = callee(q, src)
            if name in STORE_CALLS or (recv == "Object" and name == "assign") or \
                    (STORE_VERB_RE.match(name or "") and STORE_RECV_RE.search(recv.split(".")[-1] or "")) or \
                    (q.type == "new_expression" and re.match(r"[A-Z]", name or recv)):
                hit = q
        if hit is not None:
            out.append(_f("REQUEST_BODY_UNVALIDATED", n, "nodejs-quality", f"req.body passed whole to {node_text(hit, src)[:40]}",
                          "no schema validation and no field allowlist on the route", "stored record",
                          "Whatever the client sends is stored: wrong types, missing fields and extra properties "
                          "(role, ownerId, price). Parse req.body with a schema (zod / joi / express-validator) and "
                          "store only the allowed fields."))
            break
    return out


def _resp_call(n, src) -> bool:
    if n.type != "call_expression":
        return False
    recv, name = callee(n, src)
    root = recv.split(".")[0].split("(")[0]
    return (name in RES_METHODS and root in RES_NAMES) or (recv == "" and name == "next")


def _stmt_sends(st, src) -> bool:
    if st.type != "expression_statement":
        return False
    e = st.named_children[0] if st.named_children else None
    while e is not None and e.type == "await_expression":
        e = e.named_children[0] if e.named_children else None
    return e is not None and _resp_call(e, src)


def _early_exit(fn, src):
    out = []
    body = fn.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return out
    for blk in iter_nodes(body):
        if blk.type != "statement_block" or enclosing(blk, FUNCTION_LIKE).id != fn.id:
            continue
        stmts = [c for c in blk.named_children if c.type != "comment"]
        for i, st in enumerate(stmts):
            if st.type != "if_statement" or st.child_by_field_name("alternative") is not None:
                continue
            cons = st.child_by_field_name("consequence")
            inner = [c for c in cons.named_children if c.type != "comment"] if cons is not None and \
                cons.type == "statement_block" else [cons] if cons is not None else []
            if not inner or not _stmt_sends(inner[-1], src):
                continue
            later = stmts[i + 1:]
            if not any(_stmt_sends(s, src) or any(_resp_call(c, src) for c in iter_nodes(s) if c.type == "call_expression")
                       for s in later):
                continue
            out.append(_f("RESPONSE_WITHOUT_RETURN", inner[-1], "nodejs-quality",
                          f"{node_text(inner[-1], src)[:60]} without return",
                          "the handler keeps running after it responded", "second response / wrong branch",
                          "Execution falls through to the code below, which responds again (ERR_HTTP_HEADERS_SENT) "
                          "or acts on invalid input. Write `return res.status(..).json(..)` (or `return next()`)."))
    return out


def _loose(fn, src):
    out = []
    for n in iter_nodes(fn):
        if n.type != "binary_expression" or enclosing(n, FUNCTION_LIKE).id != fn.id:
            continue
        op = next((c for c in n.children if not c.is_named and c.type in {"==", "!="}), None)
        if op is None:
            continue
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            continue
        sides = (node_text(left, src), node_text(right, src))
        if any(s in {"null", "undefined"} for s in sides) or any(x.type == "unary_expression" and
                                                                  node_text(x, src).startswith("typeof") for x in (left, right)):
            continue
        lit = any(x.type in {"true", "false", "number"} or (x.type == "string" and len(node_text(x, src)) <= 2)
                  for x in (left, right))
        req = any(re.match(r"req\.(?:query|body|params|headers|cookies)\b", s) for s in sides)
        if lit or req:
            out.append(_f("LOOSE_EQUALITY", n, "nodejs-quality", f"{node_text(n, src)[:60]}",
                          "loose comparison with implicit type coercion", "branch decision",
                          "`==` coerces types ('0' == false, '' == 0, [1] == 1); request values are strings, so the "
                          "branch can go the wrong way. Use === and convert the input explicitly.", 0.6))
    return out


def _streams(fn, src):
    out = []
    body = fn.child_by_field_name("body")
    if body is None:
        return out
    btxt = node_text(body, src)
    if "pipeline(" in btxt:
        return out
    for n in iter_nodes(body):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        if name == "createReadStream":
            p = n.parent
            if p is not None and p.type == "member_expression":  # createReadStream(..).pipe(res) chained
                gp = p.parent
                chain = node_text(gp, src) if gp is not None else ""
                if re.search(r"\.pipe\s*\(", node_text(p, src) + chain) and ".on(" not in chain[:200]:
                    if not re.search(r"\.on\(\s*['\"]error", node_text(gp.parent, src) if gp is not None and gp.parent is not None else ""):
                        out.append(_stream_f(n))
                continue
            d = enclosing(n, {"variable_declarator"})
            if d is None:
                continue
            nm = node_text(d.child_by_field_name("name"), src)
            esc = re.escape(nm)
            if re.search(rf"\b{esc}\s*\.\s*pipe\s*\(", btxt) and not re.search(rf"\b{esc}\s*\.\s*(?:on|once)\s*\(\s*['\"]error",
                                                                               btxt):
                out.append(_stream_f(n))
        elif name == "throw":
            pass
    for n in iter_nodes(body):  # if (err) throw err; inside a callback
        if n.type != "throw_statement":
            continue
        cb = enclosing(n, FUNCTION_LIKE)
        if cb is None or cb.id == fn.id or node_text(cb, src).lstrip().startswith("async"):
            continue
        params = cb.child_by_field_name("parameters")
        first = params.named_children[0] if params is not None and params.named_children else None
        if first is None or not re.fullmatch(r"(?i)e|err|error", node_text(first, src)):
            continue
        p = cb.parent
        if p is None or p.type != "arguments" or enclosing(n, {"try_statement"}) is not None:
            continue
        out.append(_f("CALLBACK_CRASHES_PROCESS", n, "nodejs-quality", f"{node_text(n, src)[:40]} inside a callback",
                      "nothing above an async callback can catch it", "process (uncaughtException)",
                      "A throw inside an fs / db callback is not caught by Express: it becomes an uncaught exception "
                      "that terminates the server. Respond with an error or call next(err) instead."))
    return out


def _stream_f(n):
    return _f("STREAM_PIPE_CRASH", n, "nodejs-quality", "createReadStream(..).pipe(res) with no 'error' listener",
              "a missing / unreadable file emits an unhandled 'error' event", "process",
              "An 'error' event with no listener is thrown as an uncaught exception and terminates the server. "
              "Use stream.pipeline (or res.sendFile), or attach .on('error', ...) that ends the response.")


def _cancellation(fn, src):
    out = []
    body = fn.child_by_field_name("body")
    if body is None or "AbortController" not in node_text(body, src):
        return out
    for n in iter_nodes(body):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        if (recv == "" and name == "fetch") or (recv in {"axios", "got"} and name in {"get", "post", "put", "delete", "request", ""}):
            if "signal" not in node_text(n, src):
                out.append(_f("CANCELLATION_NOT_FORWARDED", n, "nodejs-quality", f"{recv + '.' if recv else ''}{name}(...) without signal",
                              "the handler builds an AbortController but does not pass its signal",
                              "network work for an abandoned request",
                              "The upstream call keeps running after the client went away. Pass { signal: "
                              "controller.signal } to every downstream call.", 0.8))
    return out


def _sequential(fn, src):
    out = []
    body = fn.child_by_field_name("body")
    if body is None:
        return out
    for blk in iter_nodes(body):
        if blk.type != "statement_block" or enclosing(blk, FUNCTION_LIKE).id != fn.id:
            continue
        run, declared = [], set()

        def flush():
            if len(run) >= 2:
                out.append(_f("SEQUENTIAL_AWAITS", run[0][0], "nodejs-performance",
                              f"{len(run)} independent remote calls awaited one after another",
                              "no Promise.all: total latency is the sum of the calls", "request latency",
                              "None of these calls uses another's result; start them together (Promise.all / "
                              "Promise.allSettled) so the request waits for the slowest one only.", 0.6))
        for st in blk.named_children:
            if st.type == "comment":
                continue
            hit = None
            if st.type in {"lexical_declaration", "variable_declaration"} and len(st.named_children) == 1:
                d = st.named_children[0]
                val = d.child_by_field_name("value")
                nm = d.child_by_field_name("name")
                if val is not None and val.type == "await_expression" and nm is not None:
                    call = next((c for c in iter_nodes(val) if c.type == "call_expression"), None)
                    while call is not None:  # fetch(url).then(r => r.json()): judge the base call
                        fnode = call.child_by_field_name("function")
                        obj = fnode.child_by_field_name("object") if fnode is not None and fnode.type == "member_expression" else None
                        if obj is None or obj.type != "call_expression":
                            break
                        call = obj
                    if call is not None and _remote(call, src):
                        names = {node_text(x, src) for x in iter_nodes(nm) if x.type in {"identifier",
                                                                                         "shorthand_property_identifier_pattern"}}
                        hit = (call, names, node_text(val, src))
            if hit is None:
                flush()
                run, declared = [], set()
                continue
            if any(re.search(rf"(?<![\w.$]){re.escape(v)}\b", hit[2]) for v in declared):
                flush()
                run, declared = [], set()
            run.append(hit)
            declared |= hit[1]
        flush()
    return out


def _remote(call, src) -> bool:
    recv, name = callee(call, src)
    if recv == "" and name in REMOTE_FNS:
        return True
    r = recv.split(".")[-1].split("(")[0]
    return bool(recv) and bool(REMOTE_RECV_RE.search(r)) and not re.search(r"(?i)prisma|db|repo|model|cache|redis", recv)


JS_FILTERS = {"filter", "slice", "find", "findLast", "some"}


def _js_filtered(var, btxt) -> bool:
    """Every later use of the loaded array is a filter / slice the query could have done (load then filter)."""
    uses = re.findall(rf"(?<![\w.$]){re.escape(var)}\b(?:\s*\.\s*(\w+))?", btxt)
    return bool(uses) and all(u in JS_FILTERS | {"sort"} for u in uses) and any(u in JS_FILTERS for u in uses)


def _unbounded(fn, src):
    out = []
    body = fn.child_by_field_name("body")
    if body is None:
        return out
    btxt = node_text(body, src)
    for n in iter_nodes(body):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        args = call_args(n)
        a0 = node_text(args[0], src) if args else ""
        unbounded = False
        if name == "find" and re.fullmatch(r"[A-Z]\w*", recv) and (not args or re.fullmatch(r"\{\s*\}", a0)):
            unbounded = True
        elif name == "findAll" and re.fullmatch(r"[A-Z]\w*", recv) and not re.search(r"\b(?:limit|where)\b", a0):
            unbounded = True
        elif name == "findMany" and re.search(r"(?i)prisma|db|tx", recv.split(".")[0]) and \
                not re.search(r"\b(?:take|where|cursor)\b", a0):
            unbounded = True
        elif name in {"query", "execute"} and args and args[0].type in {"string", "template_string"} and \
                re.search(r"(?is)^\W*select\b.*\bfrom\b", a0) and not re.search(r"(?i)\b(?:where|limit|fetch|top)\b|count\s*\(",
                                                                               a0) and \
                re.search(r"(?i)^(?:this\.)?(?:pool|client|db|pg|conn|connection|sql|database|mysql|knex)$", recv):
            unbounded = True
        if not unbounded:
            continue
        top = n
        while top.parent is not None and top.parent.type in {"member_expression", "call_expression", "await_expression"}:
            top = top.parent
        chain = node_text(top, src)
        if re.search(r"\.(?:limit|skip|paginate|take|first|findOne)\s*\(", chain):
            continue
        # it reaches the response whole
        d = enclosing(n, {"variable_declarator"})
        var = None
        if d is not None:
            nm = d.child_by_field_name("name")
            names = [node_text(x, src) for x in iter_nodes(nm) if x.type in {"identifier", "shorthand_property_identifier_pattern"}]
            var = names[0] if names else None
        if var and d is not None and _js_filtered(var, btxt.replace(node_text(d, src), "", 1)):
            out.append(_f("UNBOUNDED_QUERY", n, "nodejs-performance", f"{node_text(n, src)[:60]} then filtered in memory",
                          "the whole collection is loaded; filter / slice run on the array afterwards",
                          "database, memory and response time",
                          "Every row is read only to keep a few. Put the condition and the limit in the query."))
            continue
        direct = enclosing(n, {"call_expression"})
        if not ((var and re.search(rf"\b(?:res|reply)\.(?:json|send|render)\(\s*(?:\{{\s*)?{re.escape(var)}\b|return\s+{re.escape(var)}\s*;",
                                   btxt)) or (direct is not None and _resp_call(direct, src))):
            continue
        out.append(_f("UNBOUNDED_QUERY", n, "nodejs-performance", f"{node_text(n, src)[:60]} sent whole to the response",
                      "no filter, limit or paging", "database, memory and response size",
                      "The response grows with the collection (slow, memory-heavy, a denial-of-service lever). Add "
                      "limit / take with a capped page size, or cursor paging."))
    return out


def analyze(root, src: bytes, focuses, path=None) -> list[dict]:
    out: list[dict] = []
    test = path is not None and bool(TEST_PATH_RE.search(str(path).replace("\\", "/")))
    if {"quality", "performance"} & set(focuses):
        out += _shared_and_cache(root, src, focuses, path)
    for n in iter_nodes(root):
        t = n.type
        if t in FUNCTION_LIKE:
            is_h = _is_request_function(n, src) or (
                n.parent is not None and n.parent.type == "arguments" and n.parent.parent is not None and
                n.parent.parent.type == "call_expression" and callee(n.parent.parent, src)[1] in ROUTE_METHODS | {"use"}
                and n.child_by_field_name("parameters") is not None and len(n.child_by_field_name("parameters").named_children) >= 2)
            if is_h:
                if "quality" in focuses:
                    out += _validation(n, src, path)
                    out += _early_exit(n, src)
                    out += _loose(n, src)
                    out += _streams(n, src)
                    out += _cancellation(n, src)
                if "performance" in focuses:
                    out += _unbounded(n, src)
            if "performance" in focuses:
                out += _sequential(n, src)
            if "quality" in focuses and not test and (t in {"function_declaration", "method_definition"} or (
                    t in {"arrow_function", "function_expression"} and n.parent is not None and
                    n.parent.type == "variable_declarator")):
                cls = enclosing(n, {"class_declaration", "class"})
                if cls is None or not FAKE_CLASS_RE.search(node_text(cls, src)[:200]):
                    out += _placeholder(n, src)
        elif t in {"call_expression", "new_expression"}:
            recv, name = callee(n, src)
            if t == "call_expression" and name in BLOCKING and "performance" in focuses and _in_handler(n, src):
                out.append(_f("BLOCKING_CALL_IN_HANDLER", n, "nodejs-performance", f"{recv + '.' if recv else ''}{name}(...) in a request handler",
                              "CPU-heavy synchronous call on the event loop", "every concurrent request",
                              "While it runs (tens to hundreds of ms for password hashing / key derivation / "
                              "compression) no other request is served. Use the async variant (bcrypt.hash, "
                              "crypto.pbkdf2, zlib.gzip) or a worker."))
            if "practices" in focuses and _in_handler(n, src) and not _lazy_init(n, src):
                r = recv.split(".")[-1]
                if t == "call_expression" and (r, name) in PER_CALL_HTTP:
                    out.append(_per_call(n, "HTTPCLIENT_PER_CALL", f"{recv}.{name}(...)"))
                elif t == "new_expression" and (name in PER_CALL_CLIENTS or (r in {"http", "https"} and name == "Agent") or
                                                (recv in {"http", "https"} and name == "Agent")):
                    out.append(_per_call(n, "HTTPCLIENT_PER_CALL" if name == "Agent" else "CLIENT_PER_REQUEST",
                                         f"new {recv + '.' if recv else ''}{name}(...)"))
                elif t == "call_expression" and (r, name) in PER_CALL_FACTORIES:
                    out.append(_per_call(n, "CLIENT_PER_REQUEST", f"{recv + '.' if recv else ''}{name}(...)"))
            if t == "call_expression" and "performance" in focuses and recv == "express" and name == "static" and \
                    len(call_args(n)) == 1 and not re.search(r"well-known", node_text(n.parent.parent, src)
                                                             if n.parent is not None and n.parent.parent is not None else ""):
                # (/.well-known files: protocol documents that must not be cached long)
                out.append(_f("STATIC_ASSETS_NO_CACHE", n, "nodejs-performance", "express.static(dir) with default options",
                              "no maxAge / immutable cache headers", "repeat downloads of every asset",
                              "Browsers revalidate every asset on every page view. Serve fingerprinted assets with "
                              "{ maxAge: '1y', immutable: true } (and compression in front).", 0.5))
    return out


def _lazy_init(n, src) -> bool:
    """`if (!client) client = new X()`: a shared client created once, on first use."""
    a = enclosing(n, {"assignment_expression"})
    cond = enclosing(n, {"if_statement"})
    if a is None or cond is None:
        return False
    left = node_text(a.child_by_field_name("left"), src)
    ctxt = node_text(cond.child_by_field_name("condition"), src)
    return bool(re.search(rf"!\s*{re.escape(left)}\b|\b{re.escape(left)}\s*[!=]==?\s*(?:null|undefined)", ctxt))


def _per_call(n, rule, what):
    return _f(rule, n, "nodejs-practices", f"{what} inside a request handler",
              "client / pool built per request instead of once at module load or via DI",
              "sockets, connections, handshakes",
              "Every request pays the connection setup and leaves pools / sockets behind until GC; under load the "
              "database or remote host runs out of connections. Create it once and reuse it.")


def _placeholder(fn, src):
    nm_node = fn.child_by_field_name("name")
    if nm_node is None and fn.parent is not None and fn.parent.type == "variable_declarator":
        nm_node = fn.parent.child_by_field_name("name")
    nm = node_text(nm_node, src) if nm_node is not None else ""
    if not CHECK_NAME_RE.match(nm) or is_auth_name(nm):
        return []
    body = fn.child_by_field_name("body")
    params = fn.child_by_field_name("parameters")
    if body is None or body.type != "statement_block" or params is None or not params.named_children:
        return []
    stmts = [c for c in body.named_children if c.type != "comment"]
    if len(stmts) == 1 and re.fullmatch(r"return\s+true\s*;?", node_text(stmts[0], src)):
        return [_f("PLACEHOLDER_CHECK", stmts[0], "nodejs-quality", f"{nm}(...) always returns true",
                   "the check ignores its input", "every caller relying on the check",
                   "A check that always passes makes the feature look done while it validates nothing. Implement "
                   "it, or fail closed until it is.")]
    return []
