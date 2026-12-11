"""Node.js / TypeScript units for the payment rules in vetgate/payments.py (CLIENT_TRUSTED_PRICE,
PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE).

Endpoints: `app/router.post('/route', ...middleware, handler)` (inline handler or a same-file function passed by
name), Next.js route handlers (`export function POST(req)`, pages `handler(req, res)`: route = file path), NestJS
methods with `@Post/@Put/...` decorators, and any function whose first parameter is `req` / `request` / `ctx`.
Request roots: that first parameter (or the `@Body/@Query/@Param/@Req` parameters in NestJS).
"""
import re

from ...payments import Unit, analyze_units, is_money, mask_comments, slice_unit
from .common import FUNCTION_LIKE, NEXT_HANDLER_NAMES, ROUTER_RECEIVER_RE, STRING_NODES, callee, call_args, \
    iter_nodes, node_text

MODULE = "nodejs-security"
ROUTE_VERBS = {"get", "post", "put", "patch", "delete", "del", "all"}
NEST_VERBS = {"Get", "Post", "Put", "Patch", "Delete", "All"}
NEST_SOURCES = {"Body", "Query", "Param", "Req", "Request", "Headers"}
REQ_NAMES = {"req", "request", "ctx"}


def _fn_name(fn, src: bytes) -> str:
    nm = fn.child_by_field_name("name")
    if nm is not None:
        return node_text(nm, src)
    p = fn.parent
    if p is None:
        return ""
    if p.type == "variable_declarator":
        return node_text(p.child_by_field_name("name"), src)
    if p.type == "pair":
        return node_text(p.child_by_field_name("key"), src).strip("'\"")
    if p.type == "assignment_expression":
        return node_text(p.child_by_field_name("left"), src).split(".")[-1]
    return ""


def _param_list(fn):
    ps = fn.child_by_field_name("parameters")
    if ps is None:
        p = fn.child_by_field_name("parameter")
        return [p] if p is not None else []
    return [c for c in ps.children if c.is_named and c.type != "comment"]


def _param_name(p, src: bytes) -> str:
    if p.type == "identifier":
        return node_text(p, src)
    pat = p.child_by_field_name("pattern")
    if pat is not None:
        return node_text(pat, src)
    ids = [c for c in p.children if c.type == "identifier"]
    return node_text(ids[0], src) if ids else node_text(p, src)


def _decorators_before(node, src: bytes) -> list[str]:
    out = []
    s = node.prev_named_sibling
    while s is not None and s.type == "decorator":
        out.append(node_text(s, src))
        s = s.prev_named_sibling
    return out


def _class_context(fn, src: bytes) -> str:
    n = fn.parent
    while n is not None and n.type not in {"class_declaration", "class"}:
        n = n.parent
    if n is None:
        return ""
    name = n.child_by_field_name("name")
    decos = [node_text(c, src) for c in n.children if c.type == "decorator"]
    if n.parent is not None and n.parent.type == "export_statement":
        decos += [node_text(c, src) for c in n.parent.children if c.type == "decorator"]
    return f"{node_text(name, src) if name is not None else ''} {' '.join(decos)}"


def units(root, src: bytes, path=None) -> tuple[list[Unit], str]:
    masked = mask_comments(root, src)
    file_text = masked.decode("utf-8", errors="ignore")
    fpath = f"{path.parent.name}/{path.stem}" if path is not None else ""  # never the absolute path
    routes: dict[int, tuple[str, str]] = {}   # handler node id -> (route, middleware text)
    groups: dict[str, tuple[str, str]] = {}   # handler name -> (route, middleware text)
    for n in iter_nodes(root):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        if name not in ROUTE_VERBS or not ROUTER_RECEIVER_RE.match(recv or ""):
            continue
        args = call_args(n)
        if len(args) < 2 or args[0].type not in STRING_NODES:
            continue
        route = node_text(args[0], src)
        mw = " ".join(node_text(a, src)[:120] for a in args[1:-1])
        last = args[-1]
        if last.type in FUNCTION_LIKE:
            routes[last.id] = (route, mw)
        elif last.type in {"identifier", "member_expression"}:
            groups[node_text(last, src).split(".")[-1]] = (route, mw)
    out: list[Unit] = []
    for fn in iter_nodes(root):
        if fn.type not in FUNCTION_LIKE:
            continue
        name = _fn_name(fn, src)
        params = _param_list(fn)
        pnames = [_param_name(p, src) for p in params]
        roots, money = set(), set()
        context, guard, endpoint, routed = fpath, "", False, False
        if fn.id in routes or name in groups:
            route, mw = routes.get(fn.id) or groups[name]
            context, guard, endpoint, routed = f"{route} {name} {fpath}", mw, True, True
        decos = _decorators_before(fn, src) if fn.type == "method_definition" else []
        if any(re.match(r"@(?:" + "|".join(NEST_VERBS) + r")\b", d) for d in decos):
            endpoint = True
            context = f"{' '.join(decos)} {_class_context(fn, src)} {fpath}"
            guard = " ".join(decos)
            for p in params:
                txt = node_text(p, src)
                m = re.match(r"\s*@(\w+)\s*\(\s*(['\"](\w+)['\"])?", txt)
                if m and m.group(1) in NEST_SOURCES:
                    pn = _param_name(p, src)
                    (money if m.group(3) and is_money(m.group(3)) else roots).add(pn)
        elif endpoint or (pnames and pnames[0] in REQ_NAMES) or (
                name in NEXT_HANDLER_NAMES and fn.type == "function_declaration" and pnames):
            endpoint = True
            if pnames:
                first = pnames[0]
                if first.startswith("{"):
                    roots |= set(re.findall(r"[A-Za-z_]\w*", first.split("}")[0]))
                else:
                    roots.add(first)
            if not routed:
                context = f"{name} {fpath}"
        if not endpoint and not re.search(r"(?i)coupon|voucher|promo|redeem|originalname|originalFilename",
                                          slice_unit(masked, fn)[:20000]):
            continue
        out.append(Unit(name=name, context=context, text=slice_unit(masked, fn), line=fn.start_point[0] + 1,
                        endpoint=endpoint, roots=roots, money=money, guard_text=guard))
    return out, file_text


def analyze(root, src: bytes, path=None) -> list[dict]:
    us, file_text = units(root, src, path)
    from ...web import analyze_units as web_units
    declared = None
    if path is not None and us:
        from pathlib import Path
        from .imports import declared as declared_packages
        dec = declared_packages(Path(path).resolve().parent)
        declared = dec[0] if dec else None
    return analyze_units(us, file_text, MODULE, path) + web_units(us, file_text, "nodejs", MODULE, declared, path)
