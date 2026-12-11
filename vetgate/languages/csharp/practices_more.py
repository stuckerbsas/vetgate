"""More csharp-practices rules (low): STRING_CONCAT_IN_LOOP, DISPOSABLE_NOT_DISPOSED, COUNT_INSTEAD_OF_ANY,
GC_COLLECT, FIRE_AND_FORGET_TASK, DEV_EXCEPTION_PAGE_UNGUARDED, EXCEPTION_HANDLER_AFTER_ENDPOINTS."""
import re

from .common import enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text

LOOP_TYPES = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
DISPOSABLE_TYPES = {
    "SqlConnection", "NpgsqlConnection", "SqliteConnection", "MySqlConnection", "SqlCommand", "NpgsqlCommand",
    "FileStream", "StreamReader", "StreamWriter", "MemoryStream", "BinaryReader", "BinaryWriter",
    "HttpResponseMessage", "HttpRequestMessage", "Process", "Timer", "CancellationTokenSource", "SemaphoreSlim",
    "Aes", "RSA", "SHA256", "HMACSHA256", "ZipArchive", "GZipStream", "DeflateStream", "X509Certificate2",
}



def _string_locals(scope, src: bytes) -> set[str]:
    names = set()
    for n in iter_nodes(scope):
        if n.type == "variable_declaration":
            t = n.child_by_field_name("type")
            ttxt = node_text(t, src) if t is not None else ""
            for d in n.children:
                if d.type != "variable_declarator":
                    continue
                name = d.child_by_field_name("name")
                vals = [c for c in d.children if c.is_named and c is not name]
                if name is None:
                    continue
                if ttxt in {"string", "string?"} or (ttxt == "var" and vals and vals[-1].type in {
                        "string_literal", "interpolated_string_expression", "verbatim_string_literal"}):
                    names.add(node_text(name, src))
    return names


def _owned_by_using_or_escape(creation) -> bool:
    """True if the created object is disposed (using), returned, stored in a field/property, or passed on."""
    p = creation.parent
    while p is not None and p.type in {"parenthesized_expression", "cast_expression"}:
        p = p.parent
    if p is None:
        return True
    if p.type in {"argument", "return_statement", "arrow_expression_clause", "assignment_expression",
                  "initializer_expression", "anonymous_object_creation_expression", "yield_statement",
                  "using_statement", "lambda_expression"}:
        return True
    if p.type == "equals_value_clause" or p.type == "variable_declarator":
        decl = enclosing(creation, {"local_declaration_statement", "using_statement", "field_declaration",
                                    "property_declaration"})
        if decl is None or decl.type != "local_declaration_statement":
            return True
        return any(c.type == "using" or c.type == "await" or (not c.is_named and c.type == "using") for c in decl.children)
    return True


_STORE_METHODS = {"Add", "AddRange", "Push", "Enqueue", "TryAdd", "Register", "Attach", "Track", "Insert", "Set",
                  "Append", "Wrap", "Use", "Store", "AddOrUpdate", "TryAddDisposable", "RegisterForDispose"}


def _handed_off_or_disposed(ident, src: bytes) -> bool:
    """One later use of the local: Dispose/Close, `using (x)`, returned/stored/assigned as-is, wrapped in a new object
    (the wrapper owns it) or given to a storing call. Reading from it (`x.ToArray()`, `x.IsSuccessStatusCode`) or
    passing it to a plain helper (`Serialize(d, x)`) keeps ownership with the method."""
    p = ident.parent
    if p is None:
        return False
    if p.type == "member_access_expression":
        member = p.child_by_field_name("name")
        return member is not None and node_text(member, src) in {"Dispose", "DisposeAsync", "Close", "ConfigureAwait"}             and p.parent is not None and p.parent.type == "invocation_expression"
    if p.type in {"conditional_access_expression", "element_access_expression", "invocation_expression"}:
        return False
    cur, child = p, ident
    while cur is not None and cur.type in {"parenthesized_expression", "cast_expression", "await_expression",
                                          "postfix_unary_expression", "prefix_unary_expression"}:
        child, cur = cur, cur.parent
    if cur is None:
        return False
    if cur.type in {"return_statement", "arrow_expression_clause", "yield_statement", "using_statement",
                    "initializer_expression", "anonymous_object_creation_expression", "lambda_expression",
                    "equals_value_clause", "tuple_expression"}:
        return True
    if cur.type == "assignment_expression":
        return True
    if cur.type == "argument":
        al = cur.parent
        call = al.parent if al is not None else None
        if call is None:
            return True
        if call.type in {"object_creation_expression", "implicit_object_creation_expression"}:
            ct = call.child_by_field_name("type")
            cname = node_text(ct, src).split(".")[-1].split("<")[0] if ct is not None else ""
            return not cname.endswith(("Command", "DataAdapter"))  # a command borrows its connection, a stream wrapper owns
        if call.type == "invocation_expression":
            fn = call.child_by_field_name("function")
            mname = node_text(fn, src).split(".")[-1].split("<")[0] if fn is not None else ""
            top = call.parent
            while top is not None and top.type in {"await_expression", "parenthesized_expression"}:
                top = top.parent
            if top is not None and top.type == "expression_statement":
                return mname in _STORE_METHODS
            return True  # result is used (returned, assigned, nested): ownership may move with it
        return True
    return False


def _disposed_later(creation, src: bytes) -> bool:
    """The local is disposed, returned, stored or handed off later in the method (ownership moves)."""
    decl = enclosing(creation, {"variable_declarator"})
    method = enclosing(creation, {"method_declaration", "local_function_statement", "constructor_declaration",
                                  "lambda_expression", "accessor_declaration"})
    if decl is None or method is None:
        return True
    name_node = decl.child_by_field_name("name")
    if name_node is None:
        return True
    name = node_text(name_node, src)
    for n in iter_nodes(method):
        if n.type == "identifier" and n.start_byte >= decl.end_byte and node_text(n, src) == name                 and _handed_off_or_disposed(n, src):
            return True
    return False


_HTTP_CALLS = {"GetAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync", "SendAsync"}
_FILE_OPENERS = {"OpenRead", "OpenWrite", "Open", "Create", "OpenText", "CreateText", "AppendText"}


def _is_http_client(recv: str, src: bytes) -> bool:
    """The receiver is an HttpClient: named like one, or declared / created as one in this file (an SMS, e-mail or search
    `client.SendAsync(..)` returns a plain response object, not an HttpResponseMessage)."""
    tail = recv.split(".")[-1].lstrip("_")
    if not tail:
        return False
    if re.search(r"http", tail, re.I):
        return True
    text = src.decode("utf-8", errors="ignore")
    t = re.escape(tail)
    return bool(re.search(r"HttpClient\s+_?" + t + r"\b|\b_?" + t + r"\s*=[^;]*(?:CreateClient|new\s+HttpClient)\(", text))


def _factory_made_disposable(declarator, src: bytes) -> bool:
    """`HttpResponseMessage r = await http.GetAsync(..)`, `var r = await _client.SendAsync(..)`, `var fs = File.OpenRead(..)`
    in a plain local (no `using`): the call hands the caller an IDisposable it must dispose."""
    decl = declarator.parent
    stmt = decl.parent if decl is not None else None
    if stmt is None or stmt.type != "local_declaration_statement":
        return False
    if any(c.type in {"using", "await"} for c in stmt.children):
        return False
    name_node = declarator.child_by_field_name("name")
    val = [c for c in declarator.children if c.is_named and c is not name_node]
    if not val:
        return False
    e = val[-1]
    if e.type == "equals_value_clause":
        inner = [c for c in e.children if c.is_named]
        e = inner[-1] if inner else None
    while e is not None and e.type in {"await_expression", "parenthesized_expression"}:
        inner = [c for c in e.children if c.is_named]
        e = inner[-1] if inner else None
    if e is None or e.type != "invocation_expression":
        return False
    recv, name = invocation_name(e, src)
    if recv.split(".")[-1] == "File" and name in _FILE_OPENERS:
        return True
    if name in _HTTP_CALLS and _is_http_client(recv, src):
        t = decl.child_by_field_name("type")
        ttxt = node_text(t, src) if t is not None else ""
        return ttxt in {"var", "HttpResponseMessage"}
    return False


# endpoint mapping that closes the pipeline description, and the exception-handling middleware that belongs before it
ENDPOINT_MAP_RE = re.compile(r"^(?:MapControllers|MapControllerRoute|MapDefaultControllerRoute|MapRazorPages|MapGet|"
                             r"MapPost|MapPut|MapDelete|MapPatch|MapMethods|MapGroup|MapHub|MapBlazorHub|MapGrpcService|"
                             r"MapFallback\w*|UseEndpoints)$")
ERROR_MW_NAME_RE = re.compile(r"(?i)exception|error|problem")


def _exception_middleware(n, recv_name: tuple[str, str], src: bytes) -> str | None:
    """`app.UseExceptionHandler(..)`, `app.UseDeveloperExceptionPage()`, `app.UseMiddleware<ErrorMiddleware>()`,
    `app.UseGlobalErrorHandler()`: the label to report, or None."""
    _, name = recv_name
    if name in {"UseExceptionHandler", "UseDeveloperExceptionPage"}:
        return name
    if name == "UseMiddleware":
        m = re.search(r"UseMiddleware\s*<\s*([\w.]+)\s*>", node_text(n, src))
        return f"UseMiddleware<{m.group(1)}>" if m and ERROR_MW_NAME_RE.search(m.group(1).split(".")[-1]) else None
    if name.startswith("Use") and re.search(r"(?:Exception|Error)\w*(?:Handl|Middleware|Handling)", name):
        return name
    return None


def _exception_handler_after_endpoints(root, src: bytes) -> list[dict]:
    """EXCEPTION_HANDLER_AFTER_ENDPOINTS: in one method / top-level program, the exception-handling middleware is
    registered on the same app after its endpoints were mapped. Middleware wraps only what is registered after it,
    so everything registered before (routing, auth, and on Startup / UseEndpoints pipelines the endpoints themselves)
    runs outside it."""
    out: list[dict] = []
    first_map: dict[tuple[int, str], int] = {}
    calls = [n for n in iter_nodes(root) if n.type == "invocation_expression"]
    calls.sort(key=lambda n: n.start_byte)
    for n in calls:
        rn = invocation_name(n, src)
        recv = rn[0].split(".")[0].split("(")[0].strip()
        if not recv:
            continue
        scope = enclosing(n, {"method_declaration", "local_function_statement", "compilation_unit", "constructor_declaration"})
        key = (scope.id if scope is not None else 0, recv)
        if ENDPOINT_MAP_RE.match(rn[1]):
            first_map.setdefault(key, line_of(n))
            continue
        label = _exception_middleware(n, rn, src)
        if label and key in first_map:
            out.append(make_finding(
                "EXCEPTION_HANDLER_AFTER_ENDPOINTS", line_of(n),
                source=f"{recv}.{label} registered after endpoints mapped at line {first_map[key]}",
                guard="exception middleware placed late in the pipeline",
                sink="unhandled exceptions (default error response / crash of the request)",
                reason="Middleware only wraps what is registered after it: exceptions from earlier middleware (and, "
                       "with UseEndpoints / Startup, the endpoints) bypass it. Register the exception handler first."))
    return out


def analyze_more(root, src: bytes) -> list[dict]:
    out: list[dict] = _exception_handler_after_endpoints(root, src)
    string_locals_cache: dict[int, set[str]] = {}
    for n in iter_nodes(root):
        t = n.type
        if t == "assignment_expression":
            op = n.child_by_field_name("operator")
            left = n.child_by_field_name("left")
            if op is not None and node_text(op, src) == "+=" and left is not None and left.type == "identifier":
                loop = enclosing(n, LOOP_TYPES)
                method = enclosing(n, {"method_declaration", "local_function_statement", "constructor_declaration"})
                if loop is not None and method is not None:
                    locs = string_locals_cache.setdefault(method.id, _string_locals(method, src))
                    if node_text(left, src) in locs:
                        out.append(make_finding(
                            "STRING_CONCAT_IN_LOOP", line_of(n),
                            source=f"{node_text(left, src)} += ... inside a loop",
                            guard="repeated string concatenation instead of StringBuilder / string.Join",
                            sink="allocations / GC pressure",
                            reason="Each += copies the whole string (O(n^2)); use StringBuilder or string.Join.",
                        ))
        elif t == "object_creation_expression":
            ctype = n.child_by_field_name("type")
            tname = node_text(ctype, src).split(".")[-1].split("<")[0] if ctype is not None else ""
            if tname in DISPOSABLE_TYPES and not _owned_by_using_or_escape(n) and not _disposed_later(n, src):
                out.append(make_finding(
                    "DISPOSABLE_NOT_DISPOSED", line_of(n),
                    source=f"new {tname}(...) stored in a local without using",
                    guard="IDisposable not wrapped in using / await using",
                    sink="handles, sockets, connections",
                    reason=("Undisposed connections/streams leak until GC finalization (connection-pool exhaustion, "
                            "locked files). Declare it with `using var` / `await using var`."),
                ))
        elif t == "variable_declarator":
            if _factory_made_disposable(n, src) and not _disposed_later(n.children[-1], src):
                out.append(make_finding(
                    "DISPOSABLE_NOT_DISPOSED", line_of(n),
                    source="IDisposable returned by a call stored in a local without using",
                    guard="IDisposable not wrapped in using / await using",
                    sink="handles, sockets, connections",
                    reason=("Undisposed responses/streams hold sockets and handles until GC finalization. "
                            "Declare it with `using var` / `await using var`."),
                ))
        elif t == "invocation_expression":
            recv, name = invocation_name(n, src)
            if name == "Collect" and recv.split(".")[-1] == "GC":
                out.append(make_finding(
                    "GC_COLLECT", line_of(n), source="GC.Collect()", guard="manual garbage collection",
                    sink="runtime performance",
                    reason="Forcing a full GC pauses all threads and usually hides a leak; remove it and fix ownership.",
                ))
            elif name == "Count" and n.parent is not None and n.parent.type == "binary_expression":
                ptxt = node_text(n.parent, src).replace(" ", "")
                if re.search(r"Count\(\)(?:>0|!=0|>=1)$", ptxt) or re.match(r"^(?:0<|0!=|1<=)", ptxt):
                    out.append(make_finding(
                        "COUNT_INSTEAD_OF_ANY", line_of(n), source=node_text(n.parent, src)[:60],
                        guard="Count() compared to 0 instead of Any()", sink="query / enumeration cost",
                        reason="Count() enumerates everything (or runs COUNT(*) in SQL); Any() stops at the first item.",
                    ))
            elif name == "Run" and recv.split(".")[-1] == "Task":
                parent = n.parent
                discarded = parent is not None and (
                    parent.type == "expression_statement"
                    or (parent.type == "assignment_expression" and node_text(parent.child_by_field_name("left"), src) == "_"))
                if discarded:
                    out.append(make_finding(
                        "FIRE_AND_FORGET_TASK", line_of(n), source="Task.Run(...) not awaited",
                        guard="background work with no await, error handling or host lifetime",
                        sink="unobserved exceptions / lost work",
                        reason=("Exceptions vanish and work is killed on shutdown; await it or use a hosted "
                                "service / background queue."),
                    ))
            elif name == "UseSetting" and _detailed_errors_setting(n, src):
                # r3-err: UseSetting(WebHostDefaults.DetailedErrorsKey, "true") renders exception details like the
                # developer page
                cond = enclosing(n, {"if_statement"})
                if cond is None or not re.search(r"IsDevelopment|IsEnvironment", node_text(
                        cond.child_by_field_name("condition") or cond, src)):
                    out.append(make_finding(
                        "DEV_EXCEPTION_PAGE_UNGUARDED", line_of(n),
                        source="UseSetting(DetailedErrorsKey, \"true\")", guard="detailed errors on in every environment",
                        sink="error pages in production",
                        reason="Detailed errors show exception messages and stack traces to anyone; enable them only "
                               "under env.IsDevelopment() (or via appsettings.Development.json).",
                    ))
            elif name == "UseDeveloperExceptionPage":
                cond = enclosing(n, {"if_statement"})
                if cond is None or "IsDevelopment" not in node_text(cond.child_by_field_name("condition") or cond, src):
                    out.append(make_finding(
                        "DEV_EXCEPTION_PAGE_UNGUARDED", line_of(n),
                        source="app.UseDeveloperExceptionPage()", guard="not wrapped in if (env.IsDevelopment())",
                        sink="error pages in production",
                        reason="The developer page shows stack traces, source and config to anyone in production.",
                    ))
    return out


def _detailed_errors_setting(n, src: bytes) -> bool:
    """UseSetting(WebHostDefaults.DetailedErrorsKey, "true") / UseSetting("detailedErrors", "true")."""
    txt = re.sub(r"\s+", "", node_text(n, src))
    return bool(re.search(r"UseSetting\((?:WebHostDefaults\.DetailedErrorsKey|\"detailedErrors\"),\"true\"\)", txt, re.I))
