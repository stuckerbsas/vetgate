"""nodejs-performance: shared performance rules (vetgate/perf.py) with fetch / axios / Prisma / Mongoose / knex / pg knowledge.

String `+=` in a loop is NOT flagged here: V8 builds ropes, so it is not quadratic in practice.
`i < arr.length` in a for condition is fine (a property read) and never flagged.
"""
import re

from ...perf import Frame, capped, Spec, analyze as perf_analyze, identifiers, logic_ops, norm, table_arm, text
from .common import FUNCTION_LIKE, callee
from .security import HTTP_CLIENT_METHODS, MONGO_LIB_RE, MONGO_METHODS

HTTP_FNS = {"fetch", "got", "ky", "superagent", "needle", "axios", "$fetch", "ofetch"}
HTTP_RECV_RE = re.compile(r"^(?:axios|got|ky|superagent|needle|undici|httpClient|this\.http|this\.httpClient|"
                          r"this\.httpService|httpService)$")
PRISMA = {"findMany", "findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "create", "createMany",
          "update", "updateMany", "upsert", "delete", "deleteMany", "count", "aggregate", "groupBy", "$queryRaw",
          "$executeRaw", "$queryRawUnsafe", "$executeRawUnsafe"}
PRISMA_ROOT_RE = re.compile(r"^(?:this\.)?(?:prisma|db|tx|client)\.\w+$|^(?:this\.)?prisma$")
MONGOOSE = MONGO_METHODS | {"findById", "findByIdAndUpdate", "findByIdAndDelete", "insertMany", "aggregate",
                            "exists", "countDocuments", "create"}
JS_BUILTINS = {"Object", "Array", "Promise", "JSON", "Math", "Reflect", "Number", "String", "Date", "Map",
               "Set", "WeakMap", "Buffer", "Symbol", "Intl", "URL", "Error", "Proxy", "BigInt", "Atomics"}
SEQUELIZE = {"findAll", "findByPk", "findAndCountAll", "findOrCreate", "bulkCreate"}
TYPEORM = {"find", "findOne", "findOneBy", "findBy", "findAndCount", "save", "count", "insert", "update",
           "delete", "query", "findOneOrFail"}
SQL_RECV_RE = re.compile(r"(?i)^(?:this\.)?(?:pool|client|db|pg|conn|connection|sql|database|mysql|trx|tx|knex)$")
CALLBACK_METHODS = {"forEach", "map", "flatMap", "filter", "reduce", "reduceRight"}
LOOKUPS = {"includes", "indexOf", "lastIndexOf", "find", "findIndex"}
ARRAY_INIT_RE = re.compile(r"(?:\.(?:map|filter|slice|concat|flat|flatMap|split|sort|reverse|toSorted)\(.*\)|"
                           r"\bArray\.from\(.*\)|\bObject\.(?:keys|values|entries)\(.*\))$", re.S)
ARRAY_TYPE_RE = re.compile(r":\s*(?:readonly\s+)?(?:[\w.<>]+\[\]|Array<.+>|ReadonlyArray<.+>)\s*$", re.S)
COND_CALL_RE = re.compile(r"\b(?:Object\.(?:keys|values|entries)|querySelectorAll|getElementsBy\w+|\.split|"
                          r"\.filter|\.map|\.slice)\s*\(")
LENGTH_RE = re.compile(r"<=?\s*([\w.$\[\]]+?)\.length\b")
LOOP_TYPES = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
# a model class imported from a models / entities module (Mongoose / Sequelize / Objection without the library import)
MODEL_IMPORT_RE = re.compile(r"(?:const|let|var)\s+([A-Z]\w*)\s*=\s*require\(\s*['\"][^'\"]*\b(?:models?|entities|schemas?)\b[^'\"]*['\"]\s*\)")
MODEL_IMPORT2_RE = re.compile(r"import\s+([A-Z]\w*)\s+from\s+['\"][^'\"]*\b(?:models?|entities|schemas?)\b[^'\"]*['\"]")
MODEL_QUERIES = {"find", "findOne", "findById", "findAll", "findByPk", "countDocuments", "count", "aggregate",
                 "findAndCountAll", "exists"}
INVARIANT_CTORS = {"Intl.NumberFormat", "Intl.DateTimeFormat", "Intl.Collator", "Intl.PluralRules",
                   "Intl.RelativeTimeFormat", "Intl.ListFormat", "TextEncoder", "TextDecoder"}
STRING_NAME_RE = re.compile(r"(?i)^(?:text|str|string|name|message|msg|content|body|html|title|description|query|q|path|"
                            r"url|href|address|line|word|label|value|input|key|prefix|suffix|s|email|slug|status)s?$")


def _iter(root):
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


class NodeSpec(Spec):
    MODULE = "nodejs-performance"
    QUALITY_MODULE = "nodejs-quality"
    FUNCS = FUNCTION_LIKE
    ANON_FUNCS = {"arrow_function", "function_expression", "function"}
    UNIT_PARENTS = {"variable_declarator", "pair", "public_field_definition", "field_definition",
                    "assignment_expression", "export_statement"}
    NEST = {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement",
            "switch_statement", "try_statement"}
    LOOPS = LOOP_TYPES
    CALLS = {"call_expression", "new_expression"}

    def unit_name(self, n, src):
        name = n.child_by_field_name("name")
        if name is None and n.parent is not None and n.parent.type in {"variable_declarator", "pair"}:
            name = n.parent.child_by_field_name("name") or n.parent.child_by_field_name("key")
        return text(name, src) if name is not None else "<anonymous>"

    def prepare(self, root, src):
        decls: dict[str, list] = {}
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type == "variable_declarator":
                nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is None or nm.type != "identifier":
                    continue
                ty = n.child_by_field_name("type")
                kind = None
                if val is not None and val.type == "array":
                    elems = [c for c in val.named_children if c.type != "comment"]
                    kind = "array" if (not elems or any(c.type == "spread_element" for c in elems)) else "literal"
                elif ty is not None and ARRAY_TYPE_RE.search(text(ty, src)):
                    kind = "array"
                elif val is not None and ARRAY_INIT_RE.search(text(val, src)):
                    kind = "array"
                decls.setdefault(text(nm, src), []).append(kind)
            elif n.type in {"required_parameter", "optional_parameter"}:
                pat = n.child_by_field_name("pattern")
                ty = n.child_by_field_name("type")
                if pat is not None and pat.type == "identifier":
                    decls.setdefault(text(pat, src), []).append(
                        "array" if ty is not None and ARRAY_TYPE_RE.search(text(ty, src)) else None)
        code = src.decode("utf-8", errors="ignore")
        models = set(MODEL_IMPORT_RE.findall(code)) | set(MODEL_IMPORT2_RE.findall(code))
        params = {}
        for fn in (x for x in _iter(root) if x.type in FUNCTION_LIKE):
            pl = fn.child_by_field_name("parameters")
            for c in (pl.named_children if pl is not None else []):
                if c.type == "identifier":
                    params.setdefault(text(c, src), set()).add(fn.id)
        return {"decls": decls, "mongo": bool(MONGO_LIB_RE.search(code)), "models": models, "params": params}

    def decisions(self, n, src):
        if n.type == "switch_case":
            return 0 if table_arm(n) else 1
        if n.type in {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement",
                      "catch_clause", "ternary_expression"}:
            return 1
        return logic_ops(n)

    def loop_frame(self, n, src):
        body = n.child_by_field_name("body")
        if n.type == "for_in_statement":
            left = n.child_by_field_name("left")
            return Frame(n, norm(text(n.child_by_field_name("right"), src)),
                         identifiers(left, src) if left is not None else set(), True, body)
        if n.type == "for_statement":
            m = LENGTH_RE.search(text(n.child_by_field_name("condition"), src))
            init = n.child_by_field_name("initializer")
            return Frame(n, norm(m.group(1)) if m else None, identifiers(init, src) if init is not None else set(),
                         bool(m), body)
        return Frame(n, body=body)

    def callback_frame(self, fn, src):
        p = fn.parent
        if fn.type not in self.ANON_FUNCS or p is None or p.type != "arguments" or p.parent is None:
            return None
        call = p.parent
        if call.type != "call_expression":
            return None
        recv, name = callee(call, src)
        if name in CALLBACK_METHODS and recv:
            params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
            return Frame(fn, norm(recv), identifiers(params, src) if params is not None else set(), True, None)
        return None

    def query_sink(self, call, src, ctx):
        if call.type != "call_expression":
            return None
        recv, name = callee(call, src)
        if not recv and name in HTTP_FNS:
            return f"{name}()"
        if recv in {"window", "globalThis"} and name == "fetch":
            return "fetch()"
        if HTTP_RECV_RE.match(recv) and name in HTTP_CLIENT_METHODS:
            return f"{recv}.{name}()"
        if name in PRISMA and PRISMA_ROOT_RE.match(recv):
            return f"{recv}.{name}() (Prisma)"
        if ctx["mongo"] and name in MONGOOSE and re.fullmatch(r"[A-Z]\w*", recv) and recv not in JS_BUILTINS:
            return f"{recv}.{name}() (Mongoose)"
        if name in MODEL_QUERIES and recv in ctx.get("models", ()):
            return f"{recv}.{name}() (model)"
        if name in SEQUELIZE and re.fullmatch(r"[A-Z]\w*", recv) and recv not in JS_BUILTINS:
            return f"{recv}.{name}() (Sequelize)"
        if name in TYPEORM and re.fullmatch(r"(?:this\.)?\w*(?:[Rr]epo|[Rr]epository)", recv):
            return f"{recv}.{name}() (TypeORM)"
        if name in {"query", "execute"} and SQL_RECV_RE.match(recv):
            return f"{recv}.{name}()"
        if not recv and name in {"knex", "trx"}:
            return f"{name}(...) query"
        return None

    def lookup(self, call, src, ctx):
        if call.type != "call_expression":
            return None
        recv, name = callee(call, src)
        if name not in LOOKUPS:
            return None
        r = recv[5:] if recv.startswith("this.") else recv
        if not ctx["decls"].get(r) and r in ctx.get("params", {}) and re.fullmatch(r"[\w$]+", r) and \
                not STRING_NAME_RE.match(r) and _uses_loop_item(call, src, r):
            return f"{r}.{name}() on a list parameter"
        kinds = ctx["decls"].get(r)
        if not re.fullmatch(r"[\w$]+", r) or not kinds or any(k != "array" for k in kinds) or capped(call, r, self.FUNCS, src):
            return None
        return f"{r}.{name}() on an array"

    def invariant(self, n, src, ctx, frames):
        if n.type == "for_statement":
            cond = text(n.child_by_field_name("condition"), src)
            m = COND_CALL_RE.search(cond)
            if m:
                return (f"{m.group(0).strip('(. ')}() in the for-loop condition",
                        "re-computed (and re-allocated) on every iteration; hoist it into a variable")
            return None
        if frames and n.type == "new_expression":
            ctor = n.child_by_field_name("constructor")
            if ctor is not None and text(ctor, src) in INVARIANT_CTORS:
                args = n.child_by_field_name("arguments")
                loop_vars = set().union(*(f.vars for f in frames))
                if args is None or not (identifiers(args, src) & loop_vars):
                    return (f"new {text(ctor, src)}(...) inside a loop",
                            "the formatter does not depend on the loop; build it once and reuse it")
            if ctor is not None and text(ctor, src) == "RegExp":
                args = n.child_by_field_name("arguments")
                loop_vars = set().union(*(f.vars for f in frames))
                if args is None or not (identifiers(args, src) & loop_vars):
                    return ("new RegExp(...) inside a loop",
                            "the pattern does not depend on the loop; build it once before the loop")
        return None


def _uses_loop_item(call, src, recv) -> bool:
    """The search key comes from the enclosing loop / callback item and the receiver is another collection."""
    fn = call.parent
    loop = None
    while fn is not None:
        if fn.type in LOOP_TYPES or (fn.type in {"arrow_function", "function_expression"} and fn.parent is not None and
                                     fn.parent.type == "arguments"):
            loop = fn
            break
        fn = fn.parent
    if loop is None:
        return False
    if loop.type == "for_in_statement":
        left = loop.child_by_field_name("left")
        item = identifiers(left, src) if left is not None else set()
        coll = text(loop.child_by_field_name("right"), src)
    elif loop.type in LOOP_TYPES:
        return False
    else:
        params = loop.child_by_field_name("parameters") or loop.child_by_field_name("parameter")
        item = identifiers(params, src) if params is not None else set()
        outer = loop.parent.parent
        coll = text(outer.child_by_field_name("function"), src) if outer is not None else ""
    if not item or coll.split(".")[0] == recv:
        return False
    args = call.child_by_field_name("arguments")
    return bool(args is not None and identifiers(args, src) & item)


SPEC = NodeSpec()


def analyze(root, src: bytes, thresholds: dict | None = None, focuses=("quality", "performance")) -> list[dict]:
    """DEEP_NESTING / HIGH_COMPLEXITY for "quality", the loop rules for "performance"."""
    return perf_analyze(SPEC, root, src, thresholds, focuses)
