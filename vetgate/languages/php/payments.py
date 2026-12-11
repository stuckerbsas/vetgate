"""PHP units for the payment rules in vetgate/payments.py (CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED,
COUPON_REUSE_RACE).

Endpoints: methods of `*Controller` classes or with a `*Request $x` parameter or a `#[Route]` attribute, route
closures (`Route::post('/route', function (Request $request) {...})`, `$app->post(...)`), functions reading
superglobals, and a plain script file (no class) that reads `$_POST` / `$_GET` / `php://input`.
Request roots: `$_POST`, `$_GET`, `$_REQUEST`, `request()`, `Request::`, `$this->request` and `*Request` parameters.
"""
import re

from ...payments import Unit, analyze_units, mask_comments, slice_unit
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, enclosing, iter_nodes, node_text

MODULE = "php-security"
BASE_ROOTS = {"$_POST", "$_GET", "$_REQUEST", "request", "Request", "$this->request"}
ROUTE_VERBS = {"post", "put", "patch", "get", "any", "match", "delete", "map"}
SUPER_RE = re.compile(r"\$_(?:POST|GET|REQUEST|FILES)\b|php://input")


def _params(fn, src: bytes) -> tuple[set, bool]:
    roots, typed = set(), False
    ps = fn.child_by_field_name("parameters")
    for p in ps.named_children if ps is not None else []:
        name = p.child_by_field_name("name")
        typ = p.child_by_field_name("type")
        if name is None:
            continue
        t = node_text(typ, src) if typ is not None else ""
        n = node_text(name, src)
        if re.search(r"Request$|ServerRequestInterface$", t) or n in {"$request", "$req"}:
            roots.add(n)
            typed = True
    return roots, typed


def units(root, src: bytes, path=None) -> tuple[list[Unit], str]:
    masked = mask_comments(root, src)
    file_text = masked.decode("utf-8", errors="ignore")
    fpath = f"{path.parent.name}/{path.stem}" if path is not None else ""  # never the absolute path
    routes: dict[int, str] = {}
    for n in iter_nodes(root):
        if n.type not in CALL_TYPES:
            continue
        recv, name = call_name(n, src)
        if name.lower() not in ROUTE_VERBS or not (recv in {"Route", "Router"} or recv.startswith("$")):
            continue
        args = call_args(n)
        if len(args) < 2 or args[0].type not in {"string", "encapsulated_string"}:
            continue
        for a in args[1:]:
            if a.type in FUNCTION_LIKE:
                routes[a.id] = node_text(args[0], src)
    out: list[Unit] = []
    has_class = False
    for fn in iter_nodes(root):
        if fn.type == "class_declaration":
            has_class = True
        if fn.type not in FUNCTION_LIKE:
            continue
        nm = fn.child_by_field_name("name")
        name = node_text(nm, src) if nm is not None else ""
        text = slice_unit(masked, fn)
        roots, typed = _params(fn, src)
        context, endpoint = fpath, False
        if fn.id in routes:
            context, endpoint = f"{routes[fn.id]} {fpath}", True
        elif fn.type == "method_declaration":
            cls = enclosing(fn, {"class_declaration"})
            cname = node_text(cls.child_by_field_name("name"), src) if cls is not None and \
                cls.child_by_field_name("name") is not None else ""
            attrs = " ".join(node_text(c, src) for c in fn.children if c.type == "attribute_list")
            context = f"{cname} {attrs} {fpath}"
            endpoint = cname.endswith("Controller") or typed or "Route" in attrs
        elif fn.type == "function_definition":
            endpoint = typed or bool(SUPER_RE.search(text))
            context = f"{name} {fpath}"
        elif enclosing(fn, FUNCTION_LIKE) is None:
            endpoint = typed
        out.append(Unit(name=name, context=context, text=text, line=fn.start_point[0] + 1, endpoint=endpoint,
                        roots=roots | BASE_ROOTS if endpoint else roots, guard_text=context))
    if not has_class and SUPER_RE.search(file_text):
        name = path.stem if path is not None else "script"
        out.append(Unit(name=name, context=fpath, text=file_text, line=1, endpoint=True, roots=set(BASE_ROOTS)))
    return out, file_text


def analyze(root, src: bytes, path=None) -> list[dict]:
    us, file_text = units(root, src, path)
    from ...web import analyze_units as web_units
    return analyze_units(us, file_text, MODULE, path) + web_units(us, file_text, "php", MODULE, path=path)
