"""php-performance: shared performance rules (vetgate/perf.py) with PDO / mysqli / Eloquent / wpdb / curl knowledge.

`.=` in a loop is NOT flagged: PHP appends in place when the string has a single reference (amortized O(1)).
preg_* calls in a loop are NOT flagged: PCRE caches compiled patterns per request.
"""
import re

from ...perf import Frame, Spec, analyze as perf_analyze, identifiers, logic_ops, norm, table_arm, text
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name
from .security import DB_RECV_RE, HTTP_METHODS, HTTP_RECV_RE, SQL_FUNCS

DB_METHODS = {"query", "exec", "multi_query", "real_query", "get_results", "get_var", "get_row",
              "get_col", "executeQuery", "executeStatement", "fetchAllAssociative", "fetchAssociative", "fetchOne"}
WPDB_WRITES = {"insert", "update", "delete", "replace"}
ELOQUENT = {"find", "findOrFail", "findMany", "first", "firstOrFail", "firstWhere", "where", "whereIn", "all",
            "create", "firstOrCreate", "updateOrCreate", "firstOrNew", "count", "exists", "pluck", "value",
            "insert", "destroy", "with", "query", "table", "select", "statement", "get"}
# Eloquent needs positive evidence: the class is imported from a `...\Models\...` namespace.
MODEL_USE_RE = re.compile(r"^\s*use\s+[\w\\]*\\Models\\(?:[\w\\]*\\)?(\w+)(?:\s+as\s+(\w+))?\s*;", re.M)
HTTP_FUNCS = {"curl_exec", "curl_multi_exec", "wp_remote_get", "wp_remote_post", "wp_remote_request",
              "wp_safe_remote_get", "wp_safe_remote_post", "wp_remote_head"}
CALLBACK_FUNCS = {"array_map": 1, "array_filter": 0, "array_walk": 0, "array_reduce": 0, "usort": 0}
COLLECTION_METHODS = {"each", "map", "filter", "reject", "transform", "flatMap", "mapWithKeys"}
COUNT_FUNCS = {"count", "sizeof", "strlen", "mb_strlen", "iterator_count"}
COUNT_RE = re.compile(r"<=?\s*(?:count|sizeof)\(\s*(\$[\w\->\[\]'\"]+)\s*\)")
LOOP_TYPES = {"for_statement", "foreach_statement", "while_statement", "do_statement"}


class PhpSpec(Spec):
    MODULE = "php-performance"
    QUALITY_MODULE = "php-quality"
    FUNCS = FUNCTION_LIKE
    ANON_FUNCS = {"anonymous_function", "arrow_function", "anonymous_function_creation_expression"}
    UNIT_PARENTS = {"assignment_expression"}
    NEST = {"if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement",
            "switch_statement", "try_statement"}
    LOOPS = LOOP_TYPES
    CALLS = CALL_TYPES

    def prepare(self, root, src):
        decls: dict[str, list] = {}
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None or left.type != "variable_name" or right is None:
                    continue
                elems = [c for c in right.named_children if c.type == "array_element_initializer"] \
                    if right.type == "array_creation_expression" else None
                decls.setdefault(text(left, src), []).append(
                    "literal" if elems else "array" if elems is not None else "other")
            elif n.type in {"const_declaration", "property_declaration"}:
                for c in n.named_children:
                    if c.type in {"const_element", "property_element"}:
                        nm = next((x for x in c.named_children if x.type in {"name", "variable_name"}), None)
                        if nm is not None:
                            decls.setdefault(text(nm, src).lstrip("$"), []).append("literal")
        code = src.decode("utf-8", errors="ignore")
        models = {m.group(2) or m.group(1) for m in MODEL_USE_RE.finditer(code)}
        return {"decls": decls, "models": models}

    def decisions(self, n, src):
        if n.type in {"case_statement", "match_conditional_expression"}:
            return 0 if table_arm(n) else 1
        if n.type in {"if_statement", "else_if_clause", "for_statement", "foreach_statement", "while_statement",
                      "do_statement", "catch_clause", "conditional_expression"}:
            return 1
        return logic_ops(n)

    def loop_frame(self, n, src):
        body = n.child_by_field_name("body")
        if n.type == "foreach_statement":
            parts = [c for c in n.named_children if body is None or c.id != body.id]
            coll = norm(text(parts[0], src)) if parts else None
            vs = identifiers(parts[1], src) if len(parts) > 1 else set()
            return Frame(n, coll, {v.lstrip("$") for v in vs} | vs, True, body)
        if n.type == "for_statement":
            m = COUNT_RE.search(text(n.child_by_field_name("condition"), src))
            init = n.child_by_field_name("initialize")
            vs = identifiers(init, src) if init is not None else set()
            return Frame(n, norm(m.group(1)) if m else None, vs, bool(m), body)
        return Frame(n, body=body)

    def callback_frame(self, fn, src):
        if fn.type not in self.ANON_FUNCS:
            return None
        p = fn.parent
        while p is not None and p.type in {"argument", "arguments"}:
            p = p.parent
        if p is None or fn.parent is None or fn.parent.type not in {"argument", "arguments"}:
            return None
        recv, name = call_name(p, src)
        if p.type == "function_call_expression" and name in CALLBACK_FUNCS:
            args = call_args(p)
            i = CALLBACK_FUNCS[name]
            return Frame(fn, norm(text(args[i], src)) if len(args) > i else None, set(), True, None)
        if p.type in {"member_call_expression", "nullsafe_member_call_expression"} and name in COLLECTION_METHODS:
            return Frame(fn, norm(recv), set(), True, None)
        return None

    def query_sink(self, call, src, ctx):
        recv, name = call_name(call, src)
        t = call.type
        if t == "function_call_expression":
            if name in SQL_FUNCS:
                return f"{name}()"
            if name in HTTP_FUNCS:
                return f"{name}()"
            if name == "file_get_contents":
                args = call_args(call)
                if args and re.match(r"""^["']https?://""", text(args[0], src)):
                    return "file_get_contents(<url>)"
            return None
        if t in {"member_call_expression", "nullsafe_member_call_expression"}:
            r = recv.rsplit("->", 1)[-1]
            if name in DB_METHODS and DB_RECV_RE.search(r):
                return f"{recv}->{name}()"
            if name in WPDB_WRITES and r.endswith("wpdb"):
                return f"{recv}->{name}()"
            if name in HTTP_METHODS and HTTP_RECV_RE.search(r):
                return f"{recv}->{name}()"
            return None
        if t == "scoped_call_expression":
            if recv == "Http" and name in HTTP_METHODS:
                return f"Http::{name}()"
            if recv == "DB" and name in {"table", "select", "statement", "insert", "update", "delete"}:
                return f"DB::{name}()"
            if name in ELOQUENT and recv.rsplit("\\", 1)[-1] in ctx["models"]:
                return f"{recv}::{name}() (Eloquent)"
        return None

    def lookup(self, call, src, ctx):
        if call.type != "function_call_expression":
            return None
        _, name = call_name(call, src)
        if name not in {"in_array", "array_search"}:
            return None
        args = call_args(call)
        if len(args) < 2:
            return None
        hay = args[1]
        if hay.type != "variable_name":
            return None  # literal arrays, constants, self::X: small and fixed
        kinds = ctx["decls"].get(text(hay, src))
        if kinds and "literal" in kinds:
            return None
        return f"{name}() over {text(hay, src)}"

    def invariant(self, n, src, ctx, frames):
        if n.type != "for_statement":
            return None
        cond = n.child_by_field_name("condition")
        if cond is None:
            return None
        stack = [cond]
        while stack:
            x = stack.pop()
            if x.type == "function_call_expression" and call_name(x, src)[1] in COUNT_FUNCS:
                return (f"{call_name(x, src)[1]}() in the for-loop condition",
                        "re-evaluated on every iteration; compute it once before the loop")
            stack.extend(x.children)
        return None


SPEC = PhpSpec()


def analyze(root, src: bytes, thresholds: dict | None = None, focuses=("quality", "performance")) -> list[dict]:
    """DEEP_NESTING / HIGH_COMPLEXITY for "quality", the loop rules for "performance"."""
    return perf_analyze(SPEC, root, src, thresholds, focuses)
