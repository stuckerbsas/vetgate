"""csharp-performance: shared performance rules (vetgate/perf.py) with C# / EF Core / Dapper / HttpClient knowledge."""
import re

from ...perf import Frame, capped, Spec, analyze as perf_analyze, identifiers, logic_ops, norm, table_arm, text
from .common import FUNCTION_LIKE, call_arguments, invocation_name
from .security import DAPPER_METHODS
from .security_web import HTTP_URL_METHODS

EF_ASYNC = {"ToListAsync", "ToArrayAsync", "ToDictionaryAsync", "ToHashSetAsync", "FirstAsync", "FirstOrDefaultAsync",
            "SingleAsync", "SingleOrDefaultAsync", "LastOrDefaultAsync", "AnyAsync", "AllAsync", "CountAsync",
            "LongCountAsync", "SumAsync", "MaxAsync", "MinAsync", "AverageAsync", "FindAsync", "SaveChangesAsync",
            "ExecuteUpdateAsync", "ExecuteDeleteAsync", "LoadAsync", "ExecuteSqlRawAsync",
            "ExecuteSqlInterpolatedAsync", "ExecuteSqlAsync"}
EF_SYNC = {"ToList", "ToArray", "ToDictionary", "First", "FirstOrDefault", "Single", "SingleOrDefault", "Any",
           "Count", "LongCount", "Sum", "Max", "Min", "Find", "SaveChanges", "Load", "ExecuteSqlRaw",
           "ExecuteUpdate", "ExecuteDelete"}
ADO = {"ExecuteReader", "ExecuteReaderAsync", "ExecuteNonQuery", "ExecuteNonQueryAsync", "ExecuteScalar",
       "ExecuteScalarAsync"}
HTTP = HTTP_URL_METHODS | {"SendAsync", "DeleteAsync"}
DB_ROOT_RE = re.compile(r"(?i)^(?:_?(?:db|ctx|context|dbContext|dbCtx|dataContext)|\w*(?:Context|DbContext))$")
CONN_RE = re.compile(r"(?i)conn|connection|^_?db$|sql")
HTTP_RE = re.compile(r"(?i)http|client$|^_?client")
LOOKUPS = {"Contains", "IndexOf", "LastIndexOf", "Find", "FindIndex", "Exists"}
# LINQ scans that take a predicate: a linear search when called on a list inside a loop / per-item lambda
# (First / FirstOrDefault joins are left out: a batched query combined in memory often looks like that)
PREDICATE_LOOKUPS = {"Any", "All", "Count"}
# per-item LINQ callbacks over an in-memory sequence (a DbSet / IQueryable root becomes SQL instead)
LINQ_CALLBACKS = {"Select", "SelectMany", "Where", "Any", "All", "Count", "First", "FirstOrDefault", "ToDictionary",
                  "Sum", "OrderBy", "OrderByDescending", "GroupBy", "ToLookup"}
INVARIANT_TYPES = {"JsonSerializerOptions": "build it once (static readonly) and reuse it; each new instance rebuilds "
                                            "its serializer metadata cache",
                   "XmlSerializer": "the serializer type is generated on every construction; cache it in a static field",
                   "Random": "seeding a new Random per item is slow and repeats values; use Random.Shared",
                   "CultureInfo": "use CultureInfo.GetCultureInfo (cached) or hoist it out of the loop",
                   "HttpClient": "one client per iteration exhausts sockets; reuse a single instance"}
INVARIANT_FACTORIES = {("SHA256", "Create"), ("SHA1", "Create"), ("MD5", "Create"), ("SHA512", "Create"),
                       ("Aes", "Create"), ("RandomNumberGenerator", "Create"),
                       ("TimeZoneInfo", "FindSystemTimeZoneById")}
METHOD_TYPES = {"method_declaration", "constructor_declaration", "local_function_statement", "accessor_declaration",
                "operator_declaration", "conversion_operator_declaration"}
SET_INIT_RE = re.compile(r"\.To(?:HashSet|Dictionary|Lookup|FrozenSet|FrozenDictionary|ImmutableHashSet|"
                         r"ImmutableDictionary|SortedSet)\b|new\s+(?:HashSet|Dictionary|SortedSet)\b")


def _ends_as_set(init: str) -> bool:
    """`(await q.ToListAsync()).ToHashSet()`: the last materialisation decides the type, not the first."""
    flat = init.strip()
    for _ in range(20):  # drop nested argument lists / initializers: only the outer construction and chain remain
        nxt = re.sub(r"\([^()]*\)", "<args>", re.sub(r"\{[^{}]*\}", "<init>", flat))
        if nxt == flat:
            break
        flat = nxt
    s = [m.start() for m in SET_INIT_RE.finditer(flat)]
    l = [m.start() for m in re.finditer(r"\.To(?:List|Array)(?:Async)?\b|new\s+(?:List<|\w+\[)", flat)]
    return bool(s) and (not l or max(s) > max(l))


LIST_TYPE_RE = re.compile(r"^(?:System\.Collections\.Generic\.)?(?:List|IList|IReadOnlyList|ICollection|"
                          r"IReadOnlyCollection|IEnumerable|Collection)<.+>\??$|^\w+(?:<.+>)?\[\]\??$")
LIST_INIT_RE = re.compile(r"\.ToList\(\)|\.ToArray\(\)|new\s+List<|\.ToListAsync\(|new\s+\w+\[\s*\w*\s*\]$")
STRING_INIT_RE = re.compile(r'^(?:""|string\.Empty|String\.Empty|\$?@?".*")$', re.S)
LITERAL_INIT = {"initializer_expression", "collection_expression", "array_creation_expression"}
LOOP_TYPES = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
COUNT_RE = re.compile(r"<=?\s*([\w.\[\]]+?)\s*\.\s*(?:Count|Length)\b")


def root_name(n, src: bytes) -> str:
    """Leftmost identifier of a member / invocation chain (`this._db.Users.Where(..)` -> `_db`)."""
    while n is not None:
        if n.type == "invocation_expression":
            n = n.child_by_field_name("function")
        elif n.type == "member_access_expression":
            e = n.child_by_field_name("expression")
            if e is None or e.type == "this_expression":
                return text(n.child_by_field_name("name"), src)
            n = e
        elif n.type in {"conditional_access_expression", "parenthesized_expression", "await_expression"}:
            n = n.named_children[0] if n.named_children else None
        elif n.type == "identifier":
            return text(n, src)
        else:
            return ""
    return ""


class CSharpSpec(Spec):
    MODULE = "csharp-performance"
    QUALITY_MODULE = "csharp-quality"
    FUNCS = FUNCTION_LIKE
    ANON_FUNCS = {"lambda_expression", "anonymous_method_expression"}
    UNIT_PARENTS = {"variable_declarator"}
    NEST = {"if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement",
            "switch_statement", "try_statement"}
    LOOPS = LOOP_TYPES
    CALLS = {"invocation_expression", "object_creation_expression"}

    def unit_name(self, n, src):
        name = n.child_by_field_name("name")
        if name is None and n.type == "accessor_declaration":
            return text(n, src).split("{")[0].strip()[:20] or "<accessor>"
        return text(name, src) if name is not None else "<lambda>"

    def prepare(self, root, src):
        """name -> [(start_byte, type text, literal initializer?, initializer text)] for locals, fields, params."""
        decls: dict[str, list] = {}
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type == "variable_declaration":
                ty = text(n.child_by_field_name("type"), src)
                for d in n.named_children:
                    if d.type != "variable_declarator":
                        continue
                    nm = d.child_by_field_name("name")
                    init = [c for c in d.named_children if nm is None or c.id != nm.id]
                    init = init[-1] if init else None
                    lit = init is not None and (init.type in LITERAL_INIT or any(
                        c.type in {"initializer_expression", "collection_expression"} for c in init.named_children))
                    decls.setdefault(text(nm, src), []).append((d.start_byte, ty, lit, text(init, src)))
            elif n.type in {"parameter", "property_declaration"}:
                nm = n.child_by_field_name("name")
                lit = n.type == "property_declaration" and any(
                    c.type in LITERAL_INIT for c in n.named_children)
                decls.setdefault(text(nm, src), []).append(
                    (n.start_byte, text(n.child_by_field_name("type"), src), lit, ""))
        return {"decls": decls}

    def _decl(self, ctx, name: str, at: int):
        ds = [d for d in ctx["decls"].get(name, []) if d[0] <= at] or ctx["decls"].get(name, [])
        return max(ds, key=lambda d: d[0]) if ds else None

    def decisions(self, n, src):
        t = n.type
        if t in {"if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement",
                 "catch_clause", "conditional_expression"}:
            return 1
        if t == "switch_expression_arm":
            return 0 if table_arm(n) else 1
        if t == "switch_section":
            return 0 if text(n, src).lstrip().startswith("default") or table_arm(n) else 1
        return logic_ops(n)

    def loop_frame(self, n, src):
        body = n.child_by_field_name("body")
        if n.type == "foreach_statement":
            left = n.child_by_field_name("left")
            return Frame(n, norm(text(n.child_by_field_name("right"), src)),
                         identifiers(left, src) if left is not None else set(), True, body)
        if n.type == "for_statement":
            m = COUNT_RE.search(text(n.child_by_field_name("condition"), src))
            init = n.child_by_field_name("initializer")
            vs = identifiers(init, src) if init is not None else set()
            return Frame(n, norm(m.group(1)) if m else None, vs, bool(m), body)
        return Frame(n, body=body)

    @staticmethod
    def _queryable(at, name, src):
        """The receiver is an IQueryable (EF builds SQL from the lambda): typed so, or assigned from a db query."""
        m = at
        while m is not None and m.type not in ("method_declaration", "local_function_statement", "constructor_declaration"):
            m = m.parent
        body = text(m if m is not None else at, src)
        n = re.escape(name)
        if re.search(rf"IQueryable<[^;=]*?>\s+{n}\b", body):
            return True
        return any(DB_ROOT_RE.match(rhs.strip()) or re.search(r"\.AsQueryable\(|\.AsNoTracking\(|\bdb\w*\.\w+", rhs)
                   for rhs in re.findall(rf"\b{n}\s*=\s*([^;]+);", body)
                   if not re.search(r"\.(?:ToList|ToArray|ToHashSet|ToDictionary)(?:Async)?\(", rhs))

    def callback_frame(self, fn, src):
        if fn.type not in self.ANON_FUNCS:
            return None
        p = fn.parent
        if p is None or p.type != "argument" or p.parent is None or p.parent.parent is None:
            return None
        inv = p.parent.parent
        if inv.type != "invocation_expression":
            return None
        recv, name = invocation_name(inv, src)
        if name == "ForEach" and recv and recv != "Parallel":
            return Frame(fn, norm(recv), set(), True, None)
        if name in LINQ_CALLBACKS and recv and re.fullmatch(r"(?:this\.)?\w+", recv) and \
                not DB_ROOT_RE.match(recv.replace("this.", "")) and not self._queryable(inv, recv.replace("this.", ""), src):
            params = fn.child_by_field_name("parameters")
            return Frame(fn, norm(recv), identifiers(params, src) if params is not None else set(), True, None)
        if name in {"ForEach", "ForEachAsync"} and recv in {"Parallel"}:
            args = [a for a in inv.child_by_field_name("arguments").named_children if a.type == "argument"]
            return Frame(fn, norm(text(args[0], src)) if args else None, set(), True, None)
        return None

    def query_sink(self, call, src, ctx):
        if call.type != "invocation_expression":
            return None
        recv, name = invocation_name(call, src)
        root = root_name(call.child_by_field_name("function"), src)
        if name in EF_ASYNC:
            return f"{root or recv}...{name}()"[:70]
        if name in EF_SYNC and DB_ROOT_RE.match(root or "") and "." in recv:
            return f"{root}...{name}()"
        if name in DAPPER_METHODS and CONN_RE.search(root or ""):
            return f"{root}.{name}() (Dapper)"
        if name in ADO:
            return f"{recv}.{name}()"[:70]
        if name in HTTP and HTTP_RE.search(root or ""):
            return f"{root}.{name}()"
        return None

    @staticmethod
    def _pred_uses_item(call, frame, src):
        """True when the predicate lambda reads the enclosing loop / callback variable (or a local derived in it)."""
        names = set()
        hdr = frame.child_by_field_name("left") if frame.type == "foreach_statement" else None
        if hdr is not None:
            for x in [hdr] + list(hdr.named_children):
                if x.type == "identifier":
                    names.add(text(x, src))
        if frame.type in ("lambda_expression", "anonymous_method_expression"):
            ps = frame.child_by_field_name("parameters")
            if ps is not None:
                names.update(re.findall(r"\b[A-Za-z_]\w*\b", text(ps, src)))
            elif frame.named_children and frame.named_children[0].type == "identifier":
                names.add(text(frame.named_children[0], src))
        stack = [frame]
        while stack:  # locals declared in the frame before the call
            n = stack.pop()
            if n.start_byte >= call.start_byte:
                continue
            if n.type in ("variable_declarator", "declaration_expression") or (frame.type == "for_statement" and n.type == "variable_declarator"):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    names.add(text(nm, src))
                elif n.named_children and n.named_children[0].type == "identifier":
                    names.add(text(n.named_children[0], src))
            stack.extend(n.named_children)
        lam = next((a for a in call_arguments(call) if a.type == "lambda_expression"), None)
        if lam is None:
            return True
        body = lam.child_by_field_name("body")
        btxt = text(body if body is not None else lam, src)
        return any(re.search(rf"\b{re.escape(nm)}\b", btxt) for nm in names if nm not in ("var",))

    def _scoped_decl(self, ctx, name, call):
        """The declaration `name` refers to at `call`: a local / parameter of the enclosing method, else a member
        declared outside every method (a same-named local of another method is not it)."""
        m = call.parent
        while m is not None and m.type not in METHOD_TYPES:
            m = m.parent
        ds = ctx["decls"].get(name, [])
        if m is None:
            return self._decl(ctx, name, call.start_byte)
        inside = [d for d in ds if m.start_byte <= d[0] < call.start_byte]
        if inside:
            return max(inside, key=lambda d: d[0])
        root = call
        while root.parent is not None:
            root = root.parent
        outside = []
        for d in ds:
            x = root.descendant_for_byte_range(d[0], d[0])
            while x is not None and x.type not in METHOD_TYPES:
                x = x.parent
            if x is None:
                outside.append(d)
        return max(outside, key=lambda d: d[0]) if outside else None

    def _fixed_coll(self, name, ctx, src, at) -> bool:
        """A collection that cannot grow with data: literal-initialised, a static readonly field, enum values."""
        name = name.strip()
        if re.search(r"Enum\.GetValues|^new\s*(?:\w+\s*)?\[\s*\]\s*\{|^\[", name):
            return True
        if not re.fullmatch(r"(?:this\.)?\w+", name):
            return False
        name = name.replace("this.", "")
        d = self._decl(ctx, name, at)
        if d is not None and d[2]:
            return True
        code = ctx.get("code")
        if code is None:
            code = ctx["code"] = src.decode("utf-8", errors="ignore")
        return bool(re.search(rf"\bstatic\s+readonly\s+[^;=]*?\b{re.escape(name)}\s*=|\bconst\s+[^;=]*?\b{re.escape(name)}\s*=",
                              code))

    def _frame_coll(self, q, src):
        """Text of the collection the frame `q` iterates (foreach right side, or the LINQ receiver of a lambda)."""
        if q.type == "foreach_statement":
            r = q.child_by_field_name("right")
            return text(r, src) if r is not None else None
        if q.type in self.ANON_FUNCS:
            inv = q.parent
            while inv is not None and inv.type != "invocation_expression":
                inv = inv.parent
            if inv is not None:
                recv, _ = invocation_name(inv, src)
                return recv
        return None

    def lookup(self, call, src, ctx):
        if call.type != "invocation_expression":
            return None
        recv, name = invocation_name(call, src)
        if name not in LOOKUPS and not (name in PREDICATE_LOOKUPS and any(
                a.type == "lambda_expression" for a in call_arguments(call))):
            return None
        r = recv[5:] if recv.startswith("this.") else recv
        if not re.fullmatch(r"\w+", r):
            return None
        d = self._scoped_decl(ctx, r, call)
        if d is None or d[2] or capped(call, r, self.FUNCS, src):
            return None
        if name in PREDICATE_LOOKUPS:  # a list built inside the loop body is per-item data, not the shared haystack
            q = call.parent
            while q is not None and q.type not in LOOP_TYPES and q.type not in self.ANON_FUNCS:
                q = q.parent
            if q is not None and q.start_byte <= d[0] <= q.end_byte:
                return None
            if q is None or not self._pred_uses_item(call, q, src):
                return None  # predicate never reads the item: a constant scan, not a per-item join
            if self._fixed_coll(r, ctx, src, call.start_byte):
                return None  # the haystack is a fixed set (literal / static readonly / enum values)
            body_txt = text(q, src)
            if re.fullmatch(r"new\s*(?:List<.+>)?\s*\(\s*\)|\[\s*\]", d[3].strip()) and \
                    re.search(rf"\b{re.escape(r)}\s*\.\s*(?:Add|AddRange|Insert)\s*\(", body_txt):
                return None  # dedupe against the output being built in this loop (`if (!seen.Any(..)) seen.Add(..)`)
        fq = call.parent
        while fq is not None and fq.type not in LOOP_TYPES and fq.type not in self.ANON_FUNCS:
            fq = fq.parent
        outer = self._frame_coll(fq, src) if fq is not None else None
        if outer and self._fixed_coll(outer, ctx, src, fq.start_byte):
            return None  # the loop runs over a small fixed set: O(k*n) with a constant k
        ty, init = d[1], d[3]
        if not (LIST_TYPE_RE.match(ty) or (ty == "var" and LIST_INIT_RE.search(init) and not _ends_as_set(init))):
            return None
        # A Contains inside a lambda handed to an EF query becomes SQL `IN`, not a scan.
        p = call.parent
        while p is not None and p.type not in LOOP_TYPES:
            if p.type in self.ANON_FUNCS:
                q = p.parent
                while q is not None and q.type != "invocation_expression":
                    q = q.parent
                if q is not None and DB_ROOT_RE.match(root_name(q.child_by_field_name("function"), src) or ""):
                    return None
            p = p.parent
        return f"{r}.{name}() on {ty if ty != 'var' else 'a list'}"

    def invariant(self, n, src, ctx, frames):
        t = n.type
        if t == "for_statement":
            cond = n.child_by_field_name("condition")
            if cond is not None and re.search(r"\.\s*Count\s*\(\s*\)", text(cond, src)):
                return ("LINQ .Count() in the for-loop condition", "the sequence is re-enumerated on every iteration")
            return None
        if not frames:
            return None
        if t == "assignment_expression" and any(not c.is_named and c.type == "+=" for c in n.children):
            left = n.child_by_field_name("left")
            if left is None or left.type != "identifier":
                return None
            d = self._decl(ctx, text(left, src), n.start_byte)
            inner = frames[-1].node
            if d is None or d[0] >= inner.start_byte:
                return None  # declared inside the loop: a per-iteration local
            if d[1] in {"string", "String", "string?"} or (d[1] == "var" and STRING_INIT_RE.match(d[3].strip())):
                return (f"string '{text(left, src)}' += inside a loop",
                        "strings are immutable: each += copies the whole string (O(n^2)); use StringBuilder")
            return None
        loop_vars = set().union(*(f.vars for f in frames))
        if t == "object_creation_expression":
            ty = text(n.child_by_field_name("type"), src).split(".")[-1]
            args = n.child_by_field_name("arguments")
            init = next((c for c in n.named_children if c.type == "initializer_expression"), None)
            used = (identifiers(args, src) if args is not None else set()) | (identifiers(init, src) if init is not None else set())
            if ty in INVARIANT_TYPES and ty != "HttpClient" and not (used & loop_vars) and \
                    not (ty == "Random" and args is not None and text(args, src).strip("() ")):
                return (f"new {ty}(...) inside a loop", INVARIANT_TYPES[ty])
        if t == "invocation_expression":
            recv, name = invocation_name(n, src)
            if (recv.split(".")[-1], name) in INVARIANT_FACTORIES:
                args = n.child_by_field_name("arguments")
                if not ((identifiers(args, src) if args is not None else set()) & loop_vars):
                    return (f"{recv.split('.')[-1]}.{name}(...) inside a loop",
                            "the same object is created on every iteration; create it once before the loop")
        if t == "object_creation_expression" and text(n.child_by_field_name("type"), src) in {"Regex", "System.Text.RegularExpressions.Regex"}:
            loop_vars = set().union(*(f.vars for f in frames))
            if not (identifiers(n.child_by_field_name("arguments"), src) & loop_vars) if n.child_by_field_name("arguments") else True:
                return ("new Regex(...) inside a loop", "the pattern is parsed/compiled on every iteration; "
                        "make it a static readonly field or [GeneratedRegex]")
        return None


SPEC = CSharpSpec()


def analyze(root, src: bytes, code: str = "", thresholds: dict | None = None,
            focuses=("quality", "performance"), **_) -> list[dict]:
    """DEEP_NESTING / HIGH_COMPLEXITY for "quality", the loop rules for "performance"."""
    return perf_analyze(SPEC, root, src, thresholds, focuses)
