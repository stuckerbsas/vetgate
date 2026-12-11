"""C# units for the payment rules in vetgate/payments.py (CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED,
COUPON_REUSE_RACE).

Endpoints: `[Http*]` actions (HTTP-trigger `[Function]`s), `app.Map*("/route", lambda)` and methods passed to
`Map*` as a method group. Request roots: `Request`, `HttpContext` and every action / lambda parameter that is not
a service (DbContext, I*Service, ILogger, CancellationToken...). Numeric parameters with a money name
(`decimal amount`) are money values themselves.
"""
import re

from ...payments import Unit, analyze_units, is_money, mask_comments, slice_unit
from .common import (HTTP_ATTR_NAMES, MAP_METHODS, call_arguments, enclosing, extract_attribute_names,
                     invocation_name, iter_nodes, node_text)

MODULE = "csharp-security"
SERVICE_TYPE_RE = re.compile(r"^(?:I[A-Z]\w*|\w*(?:Context|DbContext|Db|Service|Services|Client|Repository|Repo|"
                             r"Logger|Options|Factory|Manager|Provider|Configuration|Mediator|Sender|Store|Cache|"
                             r"Handler|Environment|Accessor)|CancellationToken|FunctionContext|ClaimsPrincipal)"
                             r"(?:<.*>)?\??$")
NUMERIC_RE = re.compile(r"^(?:decimal|double|float|long|int|Decimal|Double|Int32|Int64)\??$")


def _attrs_text(node, src: bytes) -> str:
    return " ".join(node_text(c, src) for c in node.children if c.type == "attribute_list")


def _params(plist, src: bytes) -> tuple[set, set]:
    roots, money = set(), set()
    if plist is None:
        return roots, money
    if plist.type == "identifier":  # x => ...
        roots.add(node_text(plist, src))
        return roots, money
    for p in plist.children:
        if p.type != "parameter":
            continue
        name = p.child_by_field_name("name")
        typ = p.child_by_field_name("type")
        if name is None:
            continue
        n, t = node_text(name, src), node_text(typ, src).strip() if typ is not None else ""
        attrs = _attrs_text(p, src)
        if "FromServices" in attrs or (t and SERVICE_TYPE_RE.match(t.split(".")[-1])):
            continue
        if t and NUMERIC_RE.match(t):
            if is_money(n):
                money.add(n)
            continue
        roots.add(n)
    return roots, money


def units(root, src: bytes, path=None) -> tuple[list[Unit], str]:
    masked = mask_comments(root, src)
    file_text = masked.decode("utf-8", errors="ignore")
    stem = path.stem if path is not None else ""
    groups: dict[str, str] = {}  # method group name -> route passed to Map*
    prefixes = dict(re.findall(r"\b(\w+)\s*=\s*[\w.]+\s*\.\s*MapGroup\s*\(\s*(\"[^\"]*\")", file_text))  # g = app.MapGroup("/admin")
    out: list[Unit] = []
    for n in iter_nodes(root):
        if n.type != "invocation_expression":
            continue
        recv, name = invocation_name(n, src)
        if name not in MAP_METHODS:
            continue
        args = call_arguments(n)
        if not args:
            continue
        route = node_text(args[0], src)
        if prefixes.get((recv or "").strip()):
            route = f"{prefixes[recv.strip()]} {route}"  # group prefix: g.MapGet("/stats") under MapGroup("/admin")
        for a in args[1:]:
            if a.type == "lambda_expression":
                body = a
                roots, money = _params(a.child_by_field_name("parameters"), src)
                lam_body = a.child_by_field_name("body")  # guard = route + lambda signature, not what the body does
                head_end = lam_body.start_byte if lam_body is not None else n.end_byte
                # chained filters on the endpoint: `.AddEndpointFilter<WebhookSignatureFilter>()` after the Map call
                tail = src[n.end_byte:n.end_byte + 400].decode("utf-8", errors="ignore").split(";")[0]
                tail = tail if tail.lstrip().startswith(".") else ""
                out.append(Unit(name=name, context=f"{route} {stem}", text=slice_unit(masked, body),
                                line=body.start_point[0] + 1, endpoint=True, roots=roots | {"Request", "HttpContext"},
                                money=money, guard_text=src[n.start_byte:head_end].decode('utf-8', errors='ignore')[:300]
                                + " " + tail))
            elif a.type in {"identifier", "member_access_expression"}:
                groups[node_text(a, src).split(".")[-1]] = route
    for n in iter_nodes(root):
        if n.type not in {"method_declaration", "local_function_statement"}:
            continue
        nm = n.child_by_field_name("name")
        name = node_text(nm, src) if nm is not None else ""
        attrs = extract_attribute_names(n, src)
        plist = n.child_by_field_name("parameters")
        sig = node_text(plist, src) if plist is not None else ""
        endpoint = bool(attrs & HTTP_ATTR_NAMES) and (
            "HttpTrigger" in sig or not ({"Function", "FunctionAttribute"} & attrs)) or name in groups
        cls = enclosing(n, {"class_declaration"})
        cls_name = node_text(cls.child_by_field_name("name"), src) if cls is not None and \
            cls.child_by_field_name("name") is not None else ""
        cls_attrs = _attrs_text(cls, src) if cls is not None else ""
        attr_txt = _attrs_text(n, src)
        roots, money = _params(plist, src) if endpoint else (set(), set())
        if endpoint:
            roots |= {"Request", "HttpContext"}
        out.append(Unit(name=name, context=f"{attr_txt} {cls_name} {cls_attrs} {groups.get(name, '')} {stem}",
                        text=slice_unit(masked, n), line=n.start_point[0] + 1, endpoint=endpoint, roots=roots,
                        money=money, guard_text=f"{attr_txt} {cls_attrs}"))
    return out, file_text


def _request_helpers(units_in: list[Unit]) -> list[Unit]:
    """A same-file method that an endpoint calls with request data (`_pricing.CreateOrderAsync(userId, command, ct)`)
    handles that request: the parameter at the argument's position becomes a request root of the method, which is
    then checked like the endpoint (with the endpoint's route / class context). Copies: only the payment rules see
    the promoted helpers (the other rules keep the real endpoints)."""
    from dataclasses import replace
    from ...money import _top_args
    out = [replace(u, roots=set(u.roots), money=set(u.money)) for u in units_in]
    eps = [u for u in out if u.endpoint]
    for u in out:
        if u.endpoint or not u.name:
            continue
        head = u.text[:u.text.find("{")] if "{" in u.text else u.text[:300]
        pm = re.search(r"\b" + re.escape(u.name) + r"\s*(?:<[^<>()]*>)?\s*\(", head)
        if not pm:
            continue
        close = head.rfind(")")
        params = _top_args(head[pm.end():close]) if close > pm.end() else []
        for ep in eps:
            for cm in re.finditer(r"(?:\.|\b)" + re.escape(u.name) + r"\s*\(", ep.text):
                k = cm.end() - 1
                depth, j = 0, k
                while j < len(ep.text):
                    depth += ep.text[j] == "("
                    depth -= ep.text[j] == ")"
                    if depth == 0:
                        break
                    j += 1
                args = _top_args(ep.text[k + 1:j])
                for i, a in enumerate(args):
                    first = re.match(r"\s*(\w+)", a)
                    if first and first.group(1) in ep.roots and i < len(params):
                        typ_name = re.findall(r"[A-Za-z_]\w*", params[i].split("=")[0])
                        if typ_name and not SERVICE_TYPE_RE.match(typ_name[0]):
                            u.roots.add(typ_name[-1])
                if u.roots:
                    u.endpoint = True
                    u.context = f"{u.context} {ep.context}"
    return out


def analyze(root, src: bytes, path=None) -> list[dict]:
    us, file_text = units(root, src, path)
    from ...web import analyze_units as web_units
    return analyze_units(_request_helpers(us), file_text, MODULE, path) + web_units(us, file_text, "csharp", MODULE, path=path)
