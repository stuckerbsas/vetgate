"""Payment and pricing rules shared by the C#, Node.js / TypeScript and PHP packs (docs/rules/payments.md).

Each pack turns its functions into `Unit`s (name, route / attribute context, body text with comments masked,
request roots); the rules below run on that text. Scope: one function, flow-insensitive, single file.

CLIENT_TRUSTED_PRICE       high / medium / low  checkout / order / payment handler sends a monetary field read from
                                                the request to a payment provider (high) or persists it (medium,
                                                low without a product reference or for admin / donation flows)
PAYMENT_WEBHOOK_UNVERIFIED high / medium        payment webhook marks an order paid without a signature check and
                                                without fetching the payment from the provider (medium: fetch
                                                exists but the status is written before it / from the body)
COUPON_REUSE_RACE          medium / low         coupon read, checked, then updated in a separate statement with no
                                                transaction / lock / conditional update (low: multi-use coupon
                                                with no per-user check)
"""
import re
from dataclasses import dataclass, field

from .core import make_finding, short


@dataclass
class Unit:
    name: str                 # function / method name
    context: str              # route literal, attributes, class name, file path: keyword gates
    text: str                 # function text, comments masked (same line layout as the source)
    line: int                 # 1-based line of text[0]
    endpoint: bool = False    # inbound HTTP handler
    roots: set = field(default_factory=set)   # names holding request data (req, dto, $request, $_POST...)
    money: set = field(default_factory=set)   # names already known to hold a client monetary value
    guard_text: str = ""      # route middleware / attributes (checked for signature guards)


# ------------------------------------------------------------------ tokens

def tokens(s: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t for t in re.split(r"[^A-Za-z0-9]+", s.lower()) if t]


MONEY_WORDS = {"price", "prices", "amount", "amounts", "total", "totals", "subtotal", "subtotals", "discount",
               "discounts", "cost", "costs", "fee", "fees", "tax", "taxes", "grandtotal", "unitprice", "unitamount", "fare",
               "fares", "cents"}
NOT_MONEY = {"code", "codes", "id", "ids", "count", "qty", "quantity", "currency", "type", "name", "label",
             "description", "desc", "page", "pages", "items", "status", "format", "formatted", "date", "at", "method",
             "mode", "exempt", "included", "enabled", "visible", "show", "display", "key", "url", "text", "str",
             "string", "is", "has", "apply", "applied", "center", "centre", "results", "rows", "records", "hits",
             "users", "machines", "devices", "elapsed", "time", "ms", "seconds", "duration", "size", "bytes",
             "length", "score", "points", "votes", "views", "list", "options", "pct", "class", "style", "precision",
             "scale", "decimals", "region", "zone", "category", "group", "policy", "rule", "level"}


def is_money(name: str) -> bool:
    toks = tokens(name.lstrip("$"))
    return bool(toks) and bool(set(toks) & MONEY_WORDS) and not set(toks) & NOT_MONEY


CHECKOUT_WORDS = {"checkout", "checkouts", "order", "orders", "payment", "payments", "pay", "cart", "carts",
                  "purchase", "purchases", "invoice", "invoices", "subscribe", "preference", "preferences",
                  "charge", "charges", "booking", "bookings", "reservation", "reservations", "enrollment",
                  "enrollments", "enroll", "rental", "rentals", "subscription", "subscriptions"}
ORDER_NOISE = {"by", "sort", "sorting", "display", "sequence", "column", "columns", "ordering", "reorder", "asc",
               "desc", "index", "rank"}
LOW_CONTEXT_RE = re.compile(r"(?i)admin|donat|\btips?\b|top_?up|deposit|refund|manual|adjust|wallet|\bstaff\b|"
                            r"back_?office|Roles\s*=")
WEBHOOK_WORDS = {"webhook", "webhooks", "notification", "notifications", "notify", "ipn", "callback", "callbacks"}
PAYMENT_WORDS = {"payment", "payments", "stripe", "mercadopago", "mercado", "pago", "mp", "paypal", "braintree",
                 "adyen", "razorpay", "mollie", "paddle", "checkout", "charge", "charges", "invoice", "invoices",
                 "billing"}


def _checkout_context(unit: Unit) -> bool:
    toks = tokens(unit.name + " " + unit.context)
    for i, t in enumerate(toks):
        if t not in CHECKOUT_WORDS:
            continue
        if t in {"order", "orders"} and ({toks[i - 1] if i else "", toks[i + 1] if i + 1 < len(toks) else ""}
                                          & ORDER_NOISE):
            continue
        return True
    return False


# ------------------------------------------------------------------ request data / money tracking

ACCESS_NAME = re.compile(r"\s*(?:\?\.|!\.|\.|->|::|\?->)\s*([A-Za-z_]\w*)")
INDEX_STR = re.compile(r"\s*\[\s*(['\"])([^'\"\]\n]*)\1\s*\]")
INDEX_ANY = re.compile(r"\s*\[[^\[\]\n]*\]")
NON_NULL = re.compile(r"\s*!(?![=])")
STR_ARG = re.compile(r"\s*(['\"])([\w.*\-\[\]]+)\1\s*(?:,|$)")
ACCESSOR_CALLS = {"input", "get", "post", "query", "json", "string", "float", "integer", "param", "getPost",
                  "getVar", "getJSON", "getParam", "getParsedBodyParam", "value", "Value", "GetValue", "Get",
                  "TryGetValue", "getpost"}
ITER_CALLS = {"map", "forEach", "flatMap", "reduce", "filter", "some", "every", "find", "Select", "SelectMany",
              "Sum", "ForEach", "Where", "Aggregate", "Any", "All", "First", "FirstOrDefault", "each", "sum",
              "transform"}
LAMBDA_HEAD = re.compile(r"^\s*(?:static\s+)?(?:async\s+)?(?:(?:function|fn)\s*)?\(\s*([^()]*)\)\s*(?::\s*[\w<>\[\]]+\s*)?"
                         r"(?:=>|use\b|\{|:)|^\s*(?:async\s+)?(\$?[A-Za-z_]\w*)\s*=>")


def _balanced(text: str, i: int) -> int:
    """text[i] == '(' -> index just after the matching ')' (or len(text))."""
    depth = 0
    n = len(text)
    j = i
    while j < n:
        c = text[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c in "'\"`":
            k = text.find(c, j + 1)
            j = k if k > 0 else n
        j += 1
    return n


def _lambda_params(args: str) -> list[str]:
    m = LAMBDA_HEAD.match(args)
    if not m:
        return []
    if m.group(2):
        return [m.group(2)]
    raw = m.group(1)
    if "{" in raw:  # destructuring ({ price, quantity }) / ({ price: p })
        inner = raw[raw.find("{") + 1:raw.rfind("}") if "}" in raw else len(raw)]
        out = []
        for part in inner.split(","):
            part = part.split("=")[0].strip()
            if ":" in part:
                field_, local = (x.strip() for x in part.split(":", 1))
                out.append(f"{field_}:{local}")
            elif part:
                out.append(part)
        return out
    out = []
    for part in raw.split(","):
        part = part.split("=")[0]
        if ":" in part:
            part = part.split(":")[0]
        ids = re.findall(r"\$?[A-Za-z_]\w*", part)
        if ids:
            out.append(ids[-1])
    return out


def scan_chain(text: str, pos: int) -> tuple[list[str], int, list[list[str]]]:
    """Member / index / accessor chain after a root ending at `pos`.
    Returns (data segment names, end, lambda params of iteration calls on the chain)."""
    segs: list[str] = []
    lambdas: list[list[str]] = []
    i = pos
    n = len(text)
    while i < n:
        m = NON_NULL.match(text, i)
        if m and m.end() < n and text[m.end()] in ".[":
            i = m.end()
            continue
        m = ACCESS_NAME.match(text, i)
        if m:
            name = m.group(1)
            j = m.end()
            k = j
            while k < n and text[k] in " \t":
                k += 1
            if k < n and text[k] == "(" or (k < n and text[k] == "<" and name[:1].isupper()):
                if text[k] == "<":  # C# generic call: ReadFromJsonAsync<T>(...)
                    gt = text.find(">", k)
                    if gt < 0 or "(" not in text[gt:gt + 2]:
                        segs.append(name)
                        i = j
                        continue
                    k = gt + 1
                end = _balanced(text, k)
                args = text[k + 1:end - 1]
                sm = STR_ARG.match(args)
                if name in ACCESSOR_CALLS and sm:
                    segs.append(re.split(r"[.\[\]*]+", sm.group(2).strip(".*[]"))[-1] or sm.group(2))
                elif name in ITER_CALLS:
                    ps = _lambda_params(args)
                    if ps:
                        lambdas.append(ps)
                i = end
                continue
            segs.append(name)
            i = j
            continue
        m = INDEX_STR.match(text, i)
        if m:
            segs.append(m.group(2))
            i = m.end()
            continue
        m = INDEX_ANY.match(text, i)
        if m:
            i = m.end()
            continue
        break
    return segs, i, lambdas


def _root_re(root: str) -> re.Pattern:
    tail = r"(?![\w])" if root[-1:].isalnum() or root[-1:] == "_" else ""
    return re.compile(r"(?<![\w$.>\\])" + re.escape(root) + tail)


def _name_re(name: str) -> re.Pattern:
    return re.compile(r"(?<![\w$.>\\])" + re.escape(name) + r"\b(?!\s*\()(?!\s*:(?!:))")


class Tracker:
    """Flow-insensitive request / money tracking over one unit's text."""

    def __init__(self, unit: Unit):
        self.text = unit.text
        self.roots = set(unit.roots)
        self._given = set(unit.roots)
        self.money = set(unit.money)
        self.product_ref = False
        self._propagate()

    # ---- queries
    def chains(self, s: str):
        for r in sorted(self.roots, key=len, reverse=True):
            for m in _root_re(r).finditer(s):
                k = m.end()
                while k < len(s) and s[k] in " \t":
                    k += 1
                if k < len(s) and s[k] == "(" and not r.startswith("$") and r[:1].islower() and r != "request":
                    continue  # a call to a function named like the root
                if k < len(s) and s[k] == "(" and r == "request":  # request('price') helper
                    end = _balanced(s, k)
                    sm = STR_ARG.match(s[k + 1:end - 1])
                    head = [sm.group(2).split(".")[-1]] if sm else []
                    segs, e, lam = scan_chain(s, end)
                    yield r, m.start(), head + segs, e, lam
                    continue
                segs, e, lam = scan_chain(s, m.end())
                yield r, m.start(), segs, e, lam

    def money_use(self, s: str) -> str | None:
        """The first client monetary expression in s (request chain ending in a money field or a money local)."""
        for r, start, segs, end, _ in self.chains(s):
            if segs and is_money(segs[-1]):
                return s[start:end].strip()
            if not segs and r in self.money:
                return r
        for v in sorted(self.money, key=len, reverse=True):
            if v in self.roots:
                continue
            m = _name_re(v).search(s)
            if m:
                return v
        return None

    def starts_with_root(self, rhs: str) -> bool:
        s = _strip_prefix(rhs)
        return any(start == 0 for _, start, *_ in self.chains(s))

    # ---- propagation
    def _propagate(self):
        t = self.text
        for _ in range(4):
            before = (len(self.roots), len(self.money))
            for r, start, segs, end, lams in list(self.chains(t)):
                if set(tokens(" ".join(segs))) & {"product", "products", "sku", "skus", "plan", "item", "items",
                                                   "variant", "course", "ticket", "cart", "line", "lines", "offer",
                                                   "package", "productid", "lineitems", "order", "orderid", "booking",
                                                   "reservation", "subscription", "invoice", "trip", "ride", "rental",
                                                   "enrollment", "seat", "room", "shipment", "event"}:
                    self.product_ref = True
                for ps in lams:
                    self.product_ref = True
                    for p in ps:
                        self._bind(p)
            for m in LOOP_RE.finditer(t):
                var, expr = (m.group("v1"), m.group("e1")) if m.group("v1") else \
                    (m.group("v2"), m.group("e2")) if m.group("v2") else (m.group("v3"), m.group("e3"))
                if expr and self.starts_with_root(expr):
                    self.product_ref = True
                    if var.startswith("{"):
                        for p in _lambda_params(f"({var}) =>"):
                            self._bind(p)
                    else:
                        self.roots.add(var)
            for m in PHP_MAP_RE.finditer(t):
                stmt = t[m.start():t.find(";", m.end()) if ";" in t[m.end():] else len(t)]
                if any(True for _ in self.chains(stmt)):
                    for p in _lambda_params(f"({m.group(1) or m.group(2) or ''}) =>"):
                        self.roots.add(p)
            for m in DESTRUCT_RE.finditer(t):
                rhs = _rhs(t, m.end())
                if self.starts_with_root(rhs):
                    for p in _lambda_params(f"({{{m.group(1)}}}) =>"):
                        self._bind(p)
            for m in ASSIGN_RE.finditer(t):
                lhs = m.group("lhs")
                if lhs in KEYWORDS:
                    continue
                rhs = _rhs(t, m.end())
                mu = self.money_use(rhs)
                if mu and lhs not in self.roots:
                    self.money.add(lhs)
                elif mu and lhs not in self._given and re.search(
                        r"[*+/]|\s-\s|(?:\.|->)\s*(?:reduce|sum|Sum|Aggregate)\s*\(", rhs):
                    # bound as a request alias on an earlier pass (`items.reduce(...)` starts with a request root), but
                    # it is arithmetic over request prices: a money value
                    self.roots.discard(lhs)
                    self.money.add(lhs)
                elif self.starts_with_root(rhs) or (DESER_RE.search(rhs) and any(True for _ in self.chains(rhs))):
                    self.roots.add(lhs)
            if (len(self.roots), len(self.money)) == before:
                break

    def _bind(self, p: str):
        if ":" in p:  # destructured field:local
            field_, local = p.split(":", 1)
            (self.money if is_money(field_) else self.roots).add(local)
        elif is_money(p):
            self.money.add(p)
        else:
            self.roots.add(p)


KEYWORDS = {"if", "for", "while", "return", "await", "new", "var", "let", "const", "this", "true", "false", "null"}
# TS annotations may hold object types: `const items: Array<{ id: string; price: number }> = req.body.items`
ASSIGN_RE = re.compile(r"(?<![\w$.>\\])(?P<lhs>\$?[A-Za-z_]\w*)\s*(?::\s*(?:[\w<>\[\]|?.,\t ]|\{[^{}\n]*\})+?\s*)?"
                       r"(?P<op>[+\-*]?=)(?![=>])")
DESTRUCT_RE = re.compile(r"\b(?:const|let|var)\s*\{([^{}]*)\}\s*(?::\s*[^=;]+)?=(?![=>])")
LOOP_RE = re.compile(
    r"\bforeach\s*\(\s*(?:var|[\w<>?,]+)\s+(?P<v1>\w+)\s+in\s+(?P<e1>[^)\n]+(?:\([^)\n]*\)[^)\n]*)*)\)|"
    r"\bfor\s*\(\s*(?:const|let|var)\s+(?P<v2>\w+|\{[^}]*\})\s+of\s+(?P<e2>[^)\n]+(?:\([^)\n]*\)[^)\n]*)*)\)|"
    r"\bforeach\s*\(\s*(?P<e3>[^\n]+?)\s+as\s+(?:\$\w+\s*=>\s*)?&?(?P<v3>\$\w+)\s*\)")
PHP_MAP_RE = re.compile(r"\barray_(?:map|walk|filter|reduce)\(\s*(?:static\s+)?(?:fn|function)\s*\(([^()]*)\)|"
                        r"\bcollect\(.*?\)\s*->\s*(?:map|each|sum|reduce|filter|transform)\(\s*(?:static\s+)?"
                        r"(?:fn|function)\s*\(([^()]*)\)")
DESER_RE = re.compile(r"(?i)Deserialize|ReadFromJson|ReadAsAsync|ReadToEnd|ReadAsStringAsync|JSON\.parse|json_decode|"
                      r"\.json\(\)|formData\(\)|php://input|getContent\(|FromJson|parse\(")
PREFIX_RE = re.compile(r"^\s*(?:await\s+|\((?:decimal|double|float|long|int|number|any|string)\??\)\s*|\(|new\s+|"
                       r"<\w+>\s*|\(\s*)*")


def _strip_prefix(rhs: str) -> str:
    return PREFIX_RE.sub("", rhs, count=1)


def _rhs(text: str, start: int) -> str:
    """Right-hand side from `start`: to ';', or to the end of the line unless the next line continues the
    expression (starts with . ? : + - * && || ) ->)."""
    out_end = len(text)
    semi = text.find(";", start)
    i = start
    while True:
        nl = text.find("\n", i)
        if nl < 0:
            break
        nxt = text[nl + 1:nl + 80].lstrip()
        if not re.match(r"(?:\.|\?|:|\+|-(?!-)|\*|&&|\|\||\)|->|\]|\})", nxt) and not text[i:nl].rstrip().endswith(
                ("(", "{", "[", ",", "=", "+", "?", ":", "=>", "&&", "||")):
            out_end = nl
            break
        i = nl + 1
        if i - start > 600:
            out_end = i
            break
    if 0 <= semi < out_end:
        out_end = semi
    return text[start:out_end][:600]


# ------------------------------------------------------------------ CLIENT_TRUSTED_PRICE

# a real provider SDK / API in the function (not generic words like payment_method or line_items)
PROVIDER_RE = re.compile(r"(?i)stripe|mercado_?pago|\bmp\s*\.|\bnew\s+Payment\s*\(|PaymentClient|Preference(?:Client|"
                         r"Request|Item\w*)\b|\bnew\s+Preference\s*\(|paypal|OrdersCreateRequest|purchase_units|"
                         r"braintree|gateway\s*\.\s*transaction|adyen|razorpay|mollie|paddle|squareup|PaymentIntent|"
                         r"Session(?:Create|LineItem)\w*Options|SessionService|checkout\s*\.\s*sessions")
PROVIDER_KEYS = {"amount", "unit_amount", "unitamount", "unit_price", "unitprice", "transaction_amount",
                 "transactionamount", "value", "amount_money", "total_amount", "totalamount"}
PASSTHROUGH_KEYS = {"items", "line_items", "lineitems", "purchase_units", "purchaseunits"}
KEY_RE = re.compile(r"(?P<pre>^|[^\w$])(?P<q>['\"]?)[:@]?(?P<key>[A-Za-z_]\w*)(?P=q)\s*\]?\s*"
                    r"(?P<op>=>|:(?![:])|=(?![=>]))\s*")
ADD_VALUE_RE = re.compile(r"\bAddWithValue\(\s*['\"]@?(\w+)['\"]\s*,")
SHORTHAND_RE = re.compile(r"[{,]\s*([A-Za-z_]\w*)\s*(?=[,}])")
PERSIST_RE = re.compile(r"(?i)SaveChanges|\.Add(?:Async|Range)?\s*\(|\.create(?:Many)?\s*\(|::create\s*\(|"
                        r"->create\s*\(|\.insert\w*\s*\(|->insert\w*\s*\(|INSERT\s+INTO|->save\s*\(|\.save\s*\(|"
                        r"\.upsert\s*\(|\.build\s*\(|::insert|->update\s*\(|\.update\w*\s*\(|\.Update\s*\(")
LOOKUP_RE = re.compile(
    r"(?i)\b\w*(?:product|catalog|plan|sku|variant|price|offer|course|ticket|package|tier|menu|item)\w*\s*"
    r"(?:\.|->|::|\?\.)\s*(?:Find\w*|First\w*|Single\w*|Where|findUnique\w*|findFirst\w*|findOne\w*|findById|"
    r"findByPk|findMany|findAll|find|where\w*|get\w*|retrieve|list|query|lookup\w*|fetch\w*|whereIn)\s*\(|"
    r"\b(?:get|fetch|load|find|lookup|calculate|calc|compute|resolve|price)\w*(?:product|price|catalog|plan|sku|"
    r"total|amount|cart|quote)\w*\s*\(|"
    r"\bSELECT\b[^;]{0,200}\bFROM\s+[\[\"`]?\w*(?:product|catalog|plan|price|sku|item|variant)|"
    r"\bprices\s*\.\s*retrieve|\bPriceService\b|\bProductService\b")
VALIDATE_RE = re.compile(r"(?i)\b(?:validate|verify|check|ensure|assert)\w*(?:price|total|amount|cart|order|fee|fare|"
                         r"charge|cost|discount)\w*\s*\(")
CMP_OP_RE = re.compile(r"(?<![=<>!+\-*/])(?:[!=]==?|[<>]=?)(?![=>])")
OPERAND_LEFT_RE = re.compile(r"[\w$.\[\]'\"()>\-?!]+\s*$")
OPERAND_RIGHT_RE = re.compile(r"^\s*[\w$.\[\]'\"()>\-?!]+")
# a type check `typeof body.fareCents !== 'number'` compares with a string literal: validation, not a price check
LITERAL_RE = re.compile(r"(?i)^\s*\(*\s*(?:-?\d[\d._]*[mdfl]?|null|undefined|nil|none|true|false|'[^']*'|\"[^\"]*\"|"
                        r"decimal\.zero|0m)\s*\)*\s*$")


def _line_at(unit: Unit, pos: int) -> int:
    return unit.line + unit.text.count("\n", 0, pos)


def _compared(unit: Unit, tr: Tracker) -> bool:
    """The client value is compared with a non-literal (a server price): `if (dto.Total != expected)`.
    Range checks against literals (`amount <= 0`) are validation, not a price check."""
    for ln in unit.text.splitlines():
        if re.search(r"(?i)\babs\s*\(", ln) and tr.money_use(ln):
            return True
        if not re.search(r"\bif\b|\?|&&|\|\||\bwhile\b|\bunless\b|\bthrow\b", ln):
            continue
        s = ln.replace("=>", "  ")
        for m in CMP_OP_RE.finditer(s):
            lm = OPERAND_LEFT_RE.search(s[:m.start()])
            rm = OPERAND_RIGHT_RE.match(s[m.end():])
            left = lm.group(0).lstrip("(!") if lm else ""
            right = rm.group(0).rstrip(")") if rm else ""
            if not left or not right:
                continue
            if tr.money_use(left) and not LITERAL_RE.match(right) or \
                    tr.money_use(right) and not LITERAL_RE.match(left):
                return True
    return False


def _catalog_lookup(text: str, tr: Tracker) -> bool:
    """A product / price lookup whose receiver is not the request itself (req.Items.Where(...) is not one)."""
    for m in LOOKUP_RE.finditer(text):
        k = m.start()
        while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_$.>-?![]'\""):
            k -= 1
        head = re.match(r"[$\w]+(?:->\w+)?", text[k:m.end()])
        if head and (head.group(0) in tr.roots or head.group(0).split("->")[0] in tr.roots):
            continue
        return True
    return False


def _charge_calls(text: str) -> list[tuple[int, int, str]]:
    """Calls to a payment gateway's charge / capture method (`_paymentClient.CaptureChargeAsync(...)`,
    `paymentService.captureFee({...})`, `$this->billingGateway->capture(...)`): (args start, args end, name)."""
    from .money import CALL_RE, CHARGE_METH_RE, CHARGE_RECV_RE, _call_args
    out = []
    for mm in CALL_RE.finditer(text):
        recv, meth = mm.group("recv"), mm.group("meth")
        if CHARGE_METH_RE.match(meth) and CHARGE_RECV_RE.search(recv + meth) and                 not re.search(r"(?i)refund|void|cancel|tip|donat", meth):
            out.append((mm.end(), _call_args(text, mm.end() - 1) - 1, meth))
    return out


TIP_WORDS = {"tip", "tips", "gratuity", "donation", "donations", "contribution"}


def _shadow_lambdas(text: str, tr: "Tracker") -> str:
    """Same text, with the parameters of iteration lambdas over a server value blanked (same length) when they reuse
    the name of a request-bound lambda parameter: in `request.Lines.Any(l => ...)` then
    `order.Lines.Sum(l => l.UnitPrice * l.Quantity)`, the second `l` is the server order line."""
    names = tr.roots | tr.money
    out = text
    for m in re.finditer(r"(?:\?\.|\.|->)\s*(?:" + "|".join(sorted(ITER_CALLS)) + r")\s*\(", text):
        k = m.start()
        while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_$.?!>-"):
            k -= 1
        recv = text[k:m.start()]
        if not recv or any(True for _ in tr.chains(recv)):
            continue
        open_p = m.end() - 1
        close = _balanced(text, open_p)
        args = text[open_p + 1:close - 1]
        ps = [p.split(":")[-1] for p in _lambda_params(args)]
        hit = [p for p in ps if p in names]
        if not hit:
            continue
        seg = out[open_p:close]
        for p in hit:
            seg = re.sub(r"(?<![\w$])" + re.escape(p) + r"(?![\w])", "_" * len(p), seg)
        out = out[:open_p] + seg + out[close:]
    return out


def _refund_bounded(text: str) -> bool:
    from .money import REFUND_CMP_RE
    plain = text.replace("=>", "  ").replace("->", "  ")
    return any(not re.search(r"(?:<|>)=?\s*0\b", c.group(0)) for c in REFUND_CMP_RE.finditer(plain))


def _bounded_tips(text: str) -> set[str]:
    """Tip / donation fields the handler bounds (`request.TipAmount < 0m` rejected): an amount the payer chooses on
    purpose, not a price taken from the client."""
    out = set()
    for m in re.finditer(r"[A-Za-z_$][\w$]*", text):
        name = m.group(0)
        if set(tokens(name)) & TIP_WORDS and is_money(name) and re.search(
                rf"(?<![\w$]){re.escape(name)}\s*(?:<|<=|>=?)\s*0|\b0m?\s*(?:>|>=|<=?)\s*[\w$.\->]*{re.escape(name)}\b|"
                rf"Math\.Max\s*\(\s*0[^,]*,\s*[\w$.\->]*{re.escape(name)}|max\s*\(\s*0\s*,\s*[\w$.\->]*{re.escape(name)}",
                text):
            out.add(name)
    return out


PRICED_ENTITY_RE = re.compile(r"\b(?:class|record|interface|model|type|table|CREATE\s+TABLE)\s+[\[\"`]?\w*(?:Product|Catalog|"
                              r"Sku|PriceList|PricePlan|Plan|MenuItem|Course|Ticket|Offer|Variant|products|plans|"
                              r"catalog|prices)\w*", re.I)


def _project_priced(path) -> bool:
    """Some project file declares a priced entity (product, catalog, SKU, plan, price list...)."""
    from .projectdefs import sources
    for _p, _lang, t in (sources(path) or []):
        if PRICED_ENTITY_RE.search(t):
            return True
    return False


def client_trusted_price(unit: Unit, module: str, path=None) -> list[dict]:
    if not unit.endpoint:
        return []
    # a refund amount is typed by staff on purpose: once the handler bounds it by what was captured
    # (`WHERE refunded_cents + $1 <= captured_cents`, `amount > captured - refunded`) it is not a price
    if set(tokens(unit.name + " " + unit.context)) & {"refund", "refunds", "refunded"} and _refund_bounded(unit.text):
        return []
    charges = _charge_calls(unit.text)
    if not charges and not _checkout_context(unit):
        return []
    tips = _bounded_tips(unit.text)
    if tips:  # the bounded tip is not a client price: a total that only adds it stays server-side
        unit = Unit(name=unit.name, context=unit.context, text=re.sub(
            r"(?<![\w$])(?:" + "|".join(map(re.escape, sorted(tips))) + r")\b",
            lambda x: "Tip" + "_" * (len(x.group(0)) - 3), unit.text), line=unit.line, endpoint=unit.endpoint,
            roots=unit.roots, money=unit.money - tips, guard_text=unit.guard_text)
    tr = Tracker(unit)
    if not tr.money and not tr.roots:
        return []
    shadowed = _shadow_lambdas(unit.text, tr)
    if shadowed != unit.text:
        unit = Unit(name=unit.name, context=unit.context, text=shadowed, line=unit.line, endpoint=unit.endpoint,
                    roots=unit.roots, money=unit.money, guard_text=unit.guard_text)
        tr = Tracker(unit)
    text = unit.text
    if VALIDATE_RE.search(text) or _compared(unit, tr):
        return []
    # The catalog is loaded but the client's price can still be the one used (`unitPriceCents: item.unitPriceCents`
    # next to `product.name`): report it, at low, instead of trusting the lookup.
    catalog = _catalog_lookup(text, tr)
    provider = bool(PROVIDER_RE.search(text))
    persist = bool(PERSIST_RE.search(text))
    if not provider and not persist and not charges:
        return []
    locals_ = {m.group(1) for m in re.finditer(r"\b(?:var|let|const|decimal|double|float|long|int|number)\s+(\w+)",
                                               text)}
    low_ctx = bool(LOW_CONTEXT_RE.search(unit.name + " " + unit.context + " " + unit.guard_text))
    rank = {"provider": 0, "passthrough": 1, "charge": 2, "persist": 3}
    best: dict = {}

    def emit(pos, key, expr, kind):
        line = _line_at(unit, pos)
        if line in best and rank[best[line][0]] <= rank[kind]:
            return
        best[line] = (kind, key, expr)

    def build(line, kind, key, expr):
        if kind == "provider":
            sev, sink = "high", f"payment provider field {key}"
        elif kind == "passthrough":
            sev, sink = "high", f"payment provider field {key} (client line items, prices included)"
        elif kind == "charge":
            sev, sink = "medium", f"payment gateway call {key}(...)"
        else:
            sev = "medium" if tr.product_ref else "low"
            sink = f"persisted order field {key}"
        if low_ctx or catalog:
            sev = "low"
        f = make_finding(
            "CLIENT_TRUSTED_PRICE", line, severity=sev, confidence=0.75 if kind != "persist" else 0.6,
            source=f"request value {short(expr, 60)} in {unit.name or 'handler'}",
            guard="price not reloaded from the product / catalog in the DB and not compared against it",
            sink=sink,
            reason="The client controls the amount: a tampered request (DevTools, proxy) buys at any price. "
                   "Send only product ids and quantities, and load the unit price from the DB / catalog (or a "
                   "provider Price id) on the server." + (" Admin / donation-style flow: lowered to low."
                                                          if low_ctx else "") +
                   (" The catalog is loaded in this handler, but this value still comes from the request."
                    if catalog else ""))
        f["module"] = module
        return f

    for m in KEY_RE.finditer(text):
        key, op, pre = m.group("key"), m.group("op"), m.group("pre")
        before = text[:m.start("key")].rstrip(" \t'\"@:")
        if pre == "$" or re.search(r"\b(?:var|let|const|decimal|double|float|long|int|number|string|auto)\s*$", before):
            continue  # local declaration: propagation, not a sink
        if op == ":" and not re.search(r"(?:[{,(\[]|^|\n)\s*$", before[-40:] if before else "") :
            continue  # ternary / type annotation
        rhs = _rhs(text, m.end())
        kl = key.lower()
        if set(tokens(key)) & {"refund", "refunded", "refunds"}:
            continue  # a refund amount is chosen by staff on purpose (bounded by REFUND_UNBOUNDED), not a price
        if provider and kl in PROVIDER_KEYS:
            expr = tr.money_use(rhs)
            if expr:
                emit(m.start("key"), key, expr, "provider")
                continue
        if provider and kl in PASSTHROUGH_KEYS and tr.starts_with_root(rhs) and not re.match(
                r"\s*\S+?\s*\.\s*(?:map|Select)\s*\(", _strip_prefix(rhs)):
            first = _strip_prefix(rhs)[:60]
            if not re.search(r"(?i)\bid\b|ids?\)", first):
                emit(m.start("key"), key, first.split("\n")[0], "passthrough")
                continue
        if persist and is_money(key) and not (key in locals_ and pre not in ".>") and \
                not re.match(r"\s*(?:\{|\[|new\b)", rhs):
            expr = tr.money_use(rhs)
            if expr:
                emit(m.start("key"), key, expr, "persist")
    if persist:
        for m in ADD_VALUE_RE.finditer(text):
            if is_money(m.group(1)):
                expr = tr.money_use(_rhs(text, m.end()))
                if expr:
                    emit(m.start(), m.group(1), expr, "persist")
    for a, b, meth in charges:
        args = text[a:b]
        expr = tr.money_use(args)
        if not expr:
            continue
        k = args.find(expr)
        emit(a + max(k, 0), meth, expr, "charge")
        if expr in tr.money:  # also where the client value was taken: `var total = request.FareAmount + ...`
            for am in ASSIGN_RE.finditer(text):
                if am.group("lhs") == expr and tr.money_use(_rhs(text, am.end())):
                    emit(am.start(), meth, expr, "charge")
                    break
    for m in SHORTHAND_RE.finditer(text):
        v = m.group(1)
        if v in tr.money and v not in tr.roots and (provider and v.lower() in PROVIDER_KEYS or persist and is_money(v)):
            emit(m.start(1), v, v, "provider" if provider and v.lower() in PROVIDER_KEYS else "persist")
    # a client money local stored / sent: also where it was taken from the request (`$fee = (int) $data['fee']`),
    # the line the fix goes on
    # (only for a low finding: the medium / high ones keep their single line)
    # nothing priced (no product / item / plan / order reference in the request, no catalog lookup, no line items,
    # no priced entity in the project): the amount is the operation's own parameter ("charge this account this
    # amount"), not a price the server should own; only a payment-provider field keeps it
    if not tr.product_ref and not catalog and not _project_priced(path):
        best = {ln: v for ln, v in best.items() if v[0] in ("provider", "passthrough")}
    for line, (kind, key, expr) in list(best.items()):
        low = catalog or low_ctx or (kind == "persist" and not tr.product_ref)
        if low and kind in ("provider", "persist") and expr in tr.money and expr not in tr.roots:
            for am in ASSIGN_RE.finditer(text):
                if am.group("lhs") == expr and am.group("op") == "=":
                    rhs = _rhs(text, am.end())
                    if any(True for _ in tr.chains(rhs)) and tr.money_use(rhs) and tr.money_use(rhs) != expr:
                        emit(am.start(), key, expr, kind)
                    break
    return [build(line, *best[line]) for line in sorted(best)]


# ------------------------------------------------------------------ CLIENT_TRUSTED_PRICE: price attributes (K3)

# what gives an amount its value: the same number in another currency, billing interval or minor-unit exponent is
# another price
PRICE_ATTR_TOKENS = {"currency", "currencies", "interval", "period", "exponent", "denomination", "cadence",
                     "frequency"}
ATTR_NOT = {"id", "ids", "count", "start", "end", "days", "format", "display", "symbol", "name", "preferred",
            "locale", "trial"}
LOOKUP_VERBS = {"get", "find", "load", "fetch", "lookup", "resolve", "select", "where", "first", "single", "query",
                "search", "retrieve", "quote", "convert", "price", "prices", "calculate", "compute", "any"}
PAY_VERBS = {"charge", "capture", "pay", "subscribe", "checkout", "bill", "authorize", "authorise"}
WRITE_VERBS = {"create", "update", "change", "start", "upgrade", "downgrade", "renew", "process", "place", "add"}
PAY_NOUNS = {"subscription", "subscriptions", "payment", "payments", "invoice", "order", "charge", "intent", "session",
             "checkout", "plan", "billing"}
SUB_CALL_TOKENS = {"subscription", "subscriptions", "subscribe", "charge", "payment", "pay", "invoice", "checkout",
                   "capture", "price", "billing", "plan"}


def _attr_name(name: str) -> bool:
    toks = set(tokens(name.lstrip("$")))
    return bool(toks & PRICE_ATTR_TOKENS) and not toks & ATTR_NOT


def _attr_use(tr: "Tracker", s: str) -> str | None:
    for r, start, segs, end, _ in tr.chains(s):
        if segs and _attr_name(segs[-1]) or not segs and _attr_name(r):
            return s[start:end].strip()
    return None


def client_price_attribute(unit: Unit, module: str) -> list[dict]:
    """A request field that changes what an amount is worth (currency, billing interval / period, minor-unit
    exponent) lands next to a server price in a provider call, a charge / subscription call or a persisted order.
    Quiet when the handler compares that field with a server value or uses it to select the price
    (`p.Currency == dto.Currency` inside the price lookup)."""
    if not unit.endpoint:
        return []
    ctx = tokens(unit.name + " " + unit.context)
    if set(ctx) & {"refund", "refunds", "refunded", "admin"}:
        return []
    charges = _charge_calls(unit.text)
    if not charges and not _checkout_context(unit) and not set(ctx) & {"billing", "plan", "plans", "pricing"}:
        return []
    tr = Tracker(unit)
    if not tr.roots:
        return []
    text = unit.text
    provider = bool(PROVIDER_RE.search(text))
    persist = bool(PERSIST_RE.search(text))
    # guard: the field is compared with a non-literal (a server value) or selects the price
    for ln in text.splitlines():
        u = _attr_use(tr, ln)
        if not u:
            continue
        k = ln.find(u)
        call = _enclosing_call(ln, k) if k >= 0 else None
        if call and set(tokens(call)) & LOOKUP_VERBS:
            return []  # the price is selected by it: `GetPriceAsync(dto.ProductId, dto.Currency)`
        if re.search(r"\bEquals\s*\(|==|!=|===|!==|\bstrcasecmp|\bstrcmp|\blocaleCompare", ln):
            rest = ln.replace(u, " ")
            if not re.search(r"(?:==|!=)=?\s*(?:['\"][^'\"]*['\"]|null|undefined)\s*(?:\)|&&|\|\||;|$)", rest) or \
                    re.search(r"\bEquals\s*\(", ln):
                return []
    hits = []
    for m in KEY_RE.finditer(text):
        key, op = m.group("key"), m.group("op")
        if not _attr_name(key):
            continue
        before = text[:m.start("key")].rstrip(" \t'\"@:")
        if m.group("pre") == "$" or re.search(r"\b(?:var|let|const|string|auto)\s*$", before):
            continue
        if op == ":" and not re.search(r"(?:[{,(\[]|^|\n)\s*$", before[-40:] if before else ""):
            continue
        rhs = _rhs(text, m.end())
        u = _attr_use(tr, rhs)
        if u and (provider or persist):
            hits.append((m.start("key"), key, u, "provider" if provider else "persist"))
    for cm in re.finditer(r"([A-Za-z_]\w*)\s*\(", text):
        ct = set(tokens(cm.group(1)))
        if cm.start() < text.find("{") or ct & LOOKUP_VERBS or not (ct & PAY_VERBS or (
                ct & WRITE_VERBS and ct & PAY_NOUNS)):
            continue
        end = _balanced(text, cm.end() - 1)
        u = _attr_use(tr, text[cm.end():end - 1])
        if u:
            hits.append((cm.start(), cm.group(1), u, "charge"))
    out, seen = [], set()
    for pos, key, u, kind in sorted(hits):
        line = _line_at(unit, pos)
        if line in seen:
            continue
        seen.add(line)
        sev = "low" if kind == "persist" or LOW_CONTEXT_RE.search(unit.name + " " + unit.context) else "medium"
        f = make_finding(
            "CLIENT_TRUSTED_PRICE", line, severity=sev, confidence=0.6,
            source=f"request value {short(u, 60)} in {unit.name or 'handler'}",
            guard="currency / interval from the request, not from the record that holds the price",
            sink=(f"payment provider field {key}" if kind == "provider" else
                  f"payment call {key}(...)" if kind == "charge" else f"persisted order field {key}"),
            reason="The amount is the server's, but its unit is the client's: the same number in a weaker currency "
                   "(or a yearly plan billed at the monthly price) is a large discount. Load amount and currency / "
                   "interval together from the product / plan / price record, or reject a client value that differs.")
        f["module"] = module
        out.append(f)
    return out


# ------------------------------------------------------------------ PAYMENT_WEBHOOK_UNVERIFIED

PAID_VALUES = r"(?:paid|approved|completed|complete|succeeded|success|successful|settled|captured|confirmed|accredited)"
MARK_PAID_RE = re.compile(
    r"(?i)(?<![\w$])['\"]?(?:\w*_)?(?:status|state)\w*['\"]?\s*\]?\s*(?:=>|:(?!:)|=(?![=>]))\s*(?:['\"]" + PAID_VALUES +
    r"['\"]|[A-Za-z_][\w.]*(?:\.|::)" + PAID_VALUES + r"\b)|"
    r"(?<![\w$])['\"]?(?:is_?paid|paid|is_?approved|paid_?at|paid_?on|paid_?date|PaidUtc|paid_?until|paid_?through)"
    r"['\"]?\s*\]?\s*"
    r"(?:=>|:(?!:)|=(?![=>]))\s*(?:true\b|1\b|now\b|now\(|DateTime|new\s+Date|Date\.now|time\(|Carbon|DateTimeOffset|"
    r"date\()|"
    r"\b(?:mark\w*(?:paid|approved|complete\w*)(?:Async)?|fulfill\w*order\w*|complete\w*order\w*|approve\w*order\w*|"
    r"confirm\w*order\w*)\s*\(|"
    r"\bSET\s+\[?\w*status\w*\]?\s*=\s*'" + PAID_VALUES + "'")
# what else a forged "payment succeeded" buys: a subscription / account activated, goods fulfilled, credits added
ACT_VALUES = r"(?:active|activated|fulfilled|provisioned)"
ACT_RE = re.compile(
    r"(?i)(?<![\w$])['\"]?(?:is_?)?(?:active|activated|fulfilled|provisioned)['\"]?\s*\]?\s*"
    r"(?:=>|:(?!:)|=(?![=>]))\s*(?:true\b|1\b)|"
    r"(?<![\w$])['\"]?(?:\w*_)?(?:status|state)\w*['\"]?\s*\]?\s*(?:=>|:(?!:)|=(?![=>]))\s*(?:['\"]" + ACT_VALUES +
    r"['\"]|[A-Za-z_][\w.]*(?:\.|::)" + ACT_VALUES + r"\b)|"
    r"(?<![\w$])\w*(?:credits?|balance|wallet)\w*['\"]?\s*(?:\+=|=\s*[\w$.>\-]*(?:credits?|balance)\w*\s*\+)|"
    r"increment\s*\(\s*['\"]\w*(?:credit|balance|wallet)")
# a verb call: `_subscriptions.ActivateAsync(`, `fulfillOrder(`, `creditWallet(` (case kept: `shipping(` is not `ship`)
ACT_CALL_RE = re.compile(r"(?:(?<=[.>])|(?<![\w$]))(?:[Aa]ctivate|[Ff]ulfil{1,2}|[Pp]rovision|[Uu]nlock|[Gg]rant|"
                         r"[Cc]redit|[Dd]eliver|[Ss]hip)(?:[A-Z_]\w*)?\s*\(")
DECL_BEFORE_RE = re.compile(r"(?:\bfunction|\bdef|\bpublic|\bprivate|\bprotected|\binternal|\bstatic|\bvoid|\bTask(?:<[^>]*>)?|"
                            r"\basync)\s+$")
STATUS_KEY_RE = re.compile(r"(?i)(?<![\w$])['\"]?(?:\w*_)?(?:status|state)\w*['\"]?\s*\]?\s*(?:=>|:(?!:)|=(?![=>]))\s*")
READ_CONTEXT_RE = re.compile(r"(?i)\bwhere\b|\.where|find\w*\s*\(|filter|count\w*\s*\(|select|==|!=|\bif\b|\bcase\b")
# a response body / log line, not a write: res.json({ status: 'success' }), return Ok(new { status = "ok" })
RESPONSE_RE = re.compile(r"(?i)\bres\s*\.\s*(?:json|send|status)|\breply\s*\.|\bOk\s*\(|\bJson\s*\(|\bresponse\s*\(|"
                         r"Response\s*\.\s*json|JsonResponse|Results\s*\.|\breturn\s+(?:new\s*)?[{\[]|\bjson_encode\s*\(|"
                         r"NextResponse|new\s+Response\s*\(|\blog\w*\s*\.|\blogger\b|console\.")
LOCAL_DECL_RE = re.compile(r"(?i)\b(?:var|let|const|string|auto|dynamic)\s+$")
SIGNATURE_RE = re.compile(
    r"(?i)construct_?event|verify\w*signature|validate\w*signature|check\w*signature|signature\w*(?:valid|verif)|"
    r"is_?valid_?signature|createHmac|hash_hmac|HMACSHA(?:1|256|512)|new\s+HMAC|HmacSha256|timingSafeEqual|"
    r"hash_equals|FixedTimeEquals|verify-webhook-signature|WebhookSignature|"
    r"validateRequest|verifyNotification|verify_?webhook|"
    r"VerifyWebhook|IsValidNotification|validateWebhook")
FETCH_RE = re.compile(
    r"(?i)/v1/payments|api\.mercadopago\.com|api\.stripe\.com|api(?:-m)?\.(?:sandbox\.)?paypal\.com|"
    r"/v2/checkout/orders|paymentIntents\s*\.\s*retrieve|checkout\s*\.\s*sessions\s*\.\s*retrieve|"
    r"charges\s*\.\s*retrieve|events\s*\.\s*retrieve|invoices\s*\.\s*retrieve|PaymentIntent::retrieve|"
    r"Session::retrieve|Event::retrieve|Charge::retrieve|->(?:paymentIntents|checkout->sessions|events|charges)->"
    r"retrieve|PaymentIntentService|SessionService|ChargeService|EventService|InvoiceService|PaymentClient|"
    r"\bpayment\s*\.\s*(?:get|findById|find_by_id)\s*\(|Payment::find_by_id|->payment->get|"
    r"mercadopago\.payment|\bPayment\s*\([^()]*\)\s*\.\s*(?:get|search)\s*\(|OrdersGetRequest|transaction\s*\.\s*find\s*\(|Transaction::find|"
    r"\b(?:get|fetch|retrieve|load)\w*Payment\w*(?:FromProvider|FromApi|Async)?\s*\(|\bverifyPayment\w*\s*\(")


PARSE_EVENT_RE = re.compile(r"(?i)\bEventUtility\s*\.\s*ParseEvent\s*\(|\bEvent::constructFrom\s*\(|"
                            r"\bstripe\.Event\.construct_from\s*\(|\bJSON\.parse\s*\(\s*(?:req|request)\b[^)]*\)|"
                            r"\bjson_decode\s*\(\s*(?:file_get_contents\s*\(\s*['\"]php://input|\$request->getContent|"
                            r"\$\w*(?:raw|body|payload|input|content)\w*\b)|"
                            r"JsonSerializer\.Deserialize\w*\s*<\s*\w*Event\w*\s*>\s*\(|"
                            r"\b(?:const|let|var)\s+\w*(?:event|payload|notification)\w*\s*=\s*req\s*\.\s*body\s*"
                            r"(?:as\s+[\w<>\[\]]+\s*)?;")
# a verifier mounted on the webhook route itself (`router.post('/paddle', verifyPaddle, handler)`,
# `[ServiceFilter(typeof(ValidateStripeSignature))]`): the provider cannot log in, so a verify* / validate* step on a
# payment webhook route is the signature / HMAC check. Only the Node middleware slot counts (the other packs keep the
# unit's own name / context there), never the body.
VERIFIER_MW_RE = re.compile(r"(?<![\w$.])(?:verify|validate|authenticate)(?!(?:Jwt|Token|User|Session|Login|Admin|Role|"
                            r"Body|Schema|Input|Request|Dto|Params|Query|Csrf)\b)[A-Z]\w*|"
                            r"(?<![\w$.])(?:verify|validate)_\w+")
SECRET_NAME_RE = re.compile(r"(?i)\b\w*(?:webhook|signing|endpoint)_?secret\w*\b")


def _secret_used(text: str) -> bool:
    """A webhook / signing secret passed to a call. Declaring or exporting it verifies nothing:
    `const endpointSecret = process.env.X` with no `constructEvent(body, sig, endpointSecret)` is not a check."""
    for m in SECRET_NAME_RE.finditer(text):
        ls = text.rfind("\n", 0, m.start()) + 1
        head = text[ls:m.start()]
        if re.search(r"[\w\]>)]\s*\((?:[^()]|\([^()]*\))*$", head):
            return True  # inside a call's argument list on the same line
    return False


# a signature header passed to something that checks it (a verifier call, an HMAC compare), not only tested for presence
SIG_HEADER_RE = re.compile(r"(?i)['\"](?:x-)?[\w-]*signature[\w-]*['\"]")
PRESENCE_CALL_RE = re.compile(r"(?i)(?:ContainsKey|IsNullOrEmpty|IsNullOrWhiteSpace|isset|empty|has|hasHeader|exists|"
                              r"includes|log\w*|Log\w*|info|warn|debug|error|Any)\s*\($")
STRONG_VERIFY_RE = re.compile(
    r"(?i)construct_?event|createHmac|hash_hmac|HMACSHA(?:1|256|512)|new\s+HMAC|HmacSha256|HMAC\w*\.HashData|"
    r"timingSafeEqual|hash_equals|FixedTimeEquals|verify-webhook-signature|verify\w*signature|validate\w*signature|"
    r"verifyHeader|verify_?webhook|VerifyWebhook|validateWebhook|IsValidNotification|verifyNotification|"
    r"Signature\w*\s*\.\s*Verify\w*\s*\(")


KEYWORD_HEAD_RE = re.compile(r"(?:if|while|for|foreach|switch|return|await|typeof|unless|elseif|catch|when|not|and|or|"
                             r"Boolean|String|Number|bool|string)\s*\($")


def _enclosing_call(line: str, pos: int) -> str | None:
    """Name of the innermost call whose argument list holds line[pos] ('' for a bare parenthesis), None: no call."""
    depth = 0
    for k in range(pos - 1, -1, -1):
        c = line[k]
        if c == ")":
            depth += 1
        elif c == "(":
            if depth == 0:
                head = re.search(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?\s*$", line[:k])
                return line[:k + 1][head.start(1):] if head else ""
            depth -= 1
    return None


def _sig_header_checked(text: str) -> bool:
    """The signature header (or a local holding it) is an argument of a call that is not a presence / log check."""
    names = set()
    for m in SIG_HEADER_RE.finditer(text):
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line = text[ls:le if le >= 0 else len(text)]
        call = _enclosing_call(line, m.start() - ls)
        outer = call
        if call is not None and re.match(r"(?i)(?:get|header|Get|headers?)\($", call.split(".")[-1].split("->")[-1]):
            outer = _enclosing_call(line, line.find(call) if call in line else 0)
        if outer and not PRESENCE_CALL_RE.search(outer) and not KEYWORD_HEAD_RE.match(outer) and \
                not re.match(r"(?i)(?:get|header|headers?)\($", outer.split(".")[-1].split("->")[-1]):
            return True
        am = re.search(r"(?:\b(?:var|let|const|string|StringValues)\s+|(?<![\w$.>]))(\$?[A-Za-z_]\w*)\s*(?::\s*\w+\s*)?="
                       r"(?![=>])[^;\n]*$", line[:m.start() - ls])
        if am:
            names.add(am.group(1))
        om = re.search(r"\bout\s+(?:var\s+|\w+\s+)?(\w+)", line[m.end() - ls:])
        if om:
            names.add(om.group(1))
    for v in names:
        for um in re.finditer(r"(?<![\w$.>])" + re.escape(v) + r"\b(?!\s*=[^=>])", text):
            ls = text.rfind("\n", 0, um.start()) + 1
            le = text.find("\n", um.end())
            line = text[ls:le if le >= 0 else len(text)]
            lm = re.search(r"([\w$.\]\)'\"]+)\s*(?:[!=]==?)\s*$", line[:um.start() - ls])
            rm = re.match(r"\s*(?:[!=]==?)\s*([\w$.\[('\"]+)", line[um.end() - ls:])
            other = (lm.group(1) if lm else "") or (rm.group(1) if rm else "")
            if other and not re.fullmatch(r"(?i)null|undefined|nil|none|''|\"\"|0|false|true|string\.Empty|"
                                          r"['\"][^'\"]*['\"]?", other):
                return True  # compared with a computed value
            call = _enclosing_call(line, um.start() - ls)
            if call and not PRESENCE_CALL_RE.search(call) and not KEYWORD_HEAD_RE.match(call):
                return True
    return False


FRAMEWORK_ATTRS = {"HttpPost", "HttpGet", "HttpPut", "HttpPatch", "HttpDelete", "Route", "ApiController", "FromBody",
                   "FromHeader", "FromQuery", "FromRoute", "AllowAnonymous", "Authorize", "ServiceFilter", "TypeFilter",
                   "Consumes", "Produces", "ProducesResponseType", "IgnoreAntiforgeryToken", "EnableCors",
                   "DisableRequestSizeLimit", "RequestSizeLimit", "Function", "HttpTrigger", "AddEndpointFilter",
                   "express", "json", "raw", "text", "urlencoded", "bodyParser", "ApiExplorerSettings", "typeof",
                   "AuthorizationLevel", "EnableRateLimiting", "Tags", "WithName", "WithTags", "Produces",
                   "ValidateAntiForgeryToken", "Area", "Name"}


def _verifier_name(name: str) -> bool:
    toks = set(tokens(name))
    if toks & {"signature", "signatures", "signed", "hmac"}:
        return True
    return bool(toks & {"verify", "verifier", "verification", "validate", "validator"}) and bool(
        toks & {"webhook", "webhooks", "stripe", "paypal", "provider", "payment", "payments", "mp", "mercadopago",
                "paddle", "adyen", "braintree", "notification", "ipn", "event", "events", "callback", "origin"})


def _decl_bodies(path, lang: str, name: str, file_text: str) -> list[str]:
    """Bodies of the class / function / const named `name` (also `nameAttribute`) in this file and the project."""
    from .projectdefs import sources
    pat = re.compile(r"\b(?:class|record|struct)\s+" + re.escape(name) + r"(?:Attribute)?\b|"
                     r"\bfunction\s+" + re.escape(name) + r"\s*\(|"
                     r"(?:\bconst|\blet|\bvar|exports|module\.exports)\s*\.?\s*" + re.escape(name) + r"\s*=")
    texts = [file_text]
    for _p, plang, t in (sources(path) or []):
        if plang == lang and name in t:
            texts.append(t)
    out = []
    for t in texts:
        for m in pat.finditer(t):
            b = t.find("{", m.end())
            if b < 0:
                continue
            depth, j = 0, b
            while j < len(t):
                if t[j] == "{":
                    depth += 1
                elif t[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append(t[m.start():j + 1])
    return out


def _wrapper_verifies(name: str, path, lang: str, file_text: str) -> bool:
    if _verifier_name(name):
        return True
    return any(STRONG_VERIFY_RE.search(b) for b in _decl_bodies(path, lang, name, file_text))


def _route_literals(unit: Unit) -> list[str]:
    lits = [x.strip("/").lower() for x in re.findall(r"['\"`]([^'\"`\s]*)['\"`]", unit.context + " " + unit.guard_text)]
    lits = [x for x in lits if x and not x.startswith(("{", "application"))]
    out = list(lits)
    for a in lits:
        for b in lits:
            if a != b:
                out.append(f"{a}/{b}")
    return out


def _prefix_covers(prefix: str, routes: list[str]) -> bool:
    p = prefix.strip("/").lower()
    return bool(p) and any(r == p or r.startswith(p + "/") for r in routes)


def _mounted_verifier(unit: Unit, path, lang: str, file_text: str) -> bool:
    """A verifier mounted around the handler outside its own body: an attribute / filter on the action or controller,
    an endpoint filter, Node middleware in the route slot or on the router (`router.use(verify)`), and, through the
    project walk, `app.use('/prefix', ..., verify, router)` mounting this file's router or ASP.NET Core
    `UseMiddleware<T>` scoped to a path prefix of the route. The wrapper counts when its name says so or its
    declaration verifies a signature (HMAC + constant-time compare, constructEvent...)."""
    names = [n for n in re.findall(r"[A-Za-z_$][\w$]*", unit.guard_text) if n not in FRAMEWORK_ATTRS and len(n) > 3]
    for n in dict.fromkeys(names):
        if _wrapper_verifies(n, path, lang, file_text):
            return True
    if lang == "nodejs":
        for m in re.finditer(r"\b\w+\s*\.\s*use\s*\(([^;]*?)\)\s*;?\s*$", file_text, re.M):
            args = m.group(1)
            if re.match(r"\s*['\"`]", args) and not _prefix_covers(re.match(r"\s*['\"`]([^'\"`]*)", args).group(1),
                                                                  _route_literals(unit) + [""]):
                continue
            for n in re.findall(r"(?<![\w$.'\"])([A-Za-z_$][\w$]*)\s*(?=,|$)", args):
                if n not in FRAMEWORK_ATTRS and _wrapper_verifies(n, path, lang, file_text):
                    return True
    from .projectdefs import sources
    srcs = sources(path)
    if not srcs or path is None:
        return False
    from pathlib import Path
    stem = Path(str(path)).stem.lower()
    routes = _route_literals(unit)
    for p, plang, t in srcs:
        if plang != lang:
            continue
        if lang == "nodejs" and ".use" in t:
            binds, alias = {}, {}
            for am in re.finditer(r"([\w$]+)\s+as\s+([\w$]+)|([\w$]+)\s*:\s*([\w$]+)(?=\s*[,}])", t):
                alias[am.group(2) or am.group(4)] = am.group(1) or am.group(3)
            for bm in re.finditer(r"(?:\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]|"
                                  r"\bimport\s+(\{[^}]*\}|[\w$]+)\s+from\s+['\"]([^'\"]+)['\"])", t):
                var, mod = (bm.group(1), bm.group(2)) if bm.group(1) else (bm.group(3), bm.group(4))
                for v in re.findall(r"[\w$]+(?=\s*[,}]|$)", var.split(":")[-1] if "{" not in var else
                                    ",".join(x.split(" as ")[-1].split(":")[-1] for x in var.strip("{} ").split(","))):
                    binds[v.strip()] = Path(mod).stem.lower()
            uses = []
            for m in re.finditer(r"\b\w+\s*\.\s*use\s*\(([^;]*?)\)\s*;?\s*$", t, re.M):
                args = m.group(1)
                pm = re.match(r"\s*['\"`]([^'\"`]*)['\"`]\s*,?", args)
                prefix = pm.group(1) if pm else None
                rest = args[pm.end():] if pm else args
                uses.append((prefix, [x.strip() for x in rest.split(",") if x.strip()]))
            mounts = [pre for pre, ids in uses if ids and binds.get(ids[-1]) == stem]
            if not mounts:
                continue
            for pre, ids in uses:
                if pre is not None and not any(mp is not None and (mp.strip("/") + "/").startswith(pre.strip("/") + "/")
                                               for mp in mounts):
                    continue
                for n in ids:
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", n) and n not in FRAMEWORK_ATTRS and binds.get(n) != stem and \
                            (_wrapper_verifies(n, path, lang, t) or (n in alias and
                                                                     _wrapper_verifies(alias[n], path, lang, t))):
                        return True
        if lang == "csharp" and "UseMiddleware" in t:
            for m in re.finditer(r"UseMiddleware\s*<\s*(\w+)\s*>", t):
                mw = m.group(1)
                if not _wrapper_verifies(mw, path, lang, t):
                    continue
                head = t[max(0, m.start() - 400):m.start()]
                scope = re.findall(r"(?:StartsWithSegments|StartsWith)\s*\(\s*\"([^\"]+)\"", head)
                bodies = _decl_bodies(path, lang, mw, t)
                scope += [x for b in bodies for x in re.findall(r"(?:StartsWithSegments|StartsWith)\s*\(\s*\"([^\"]+)\"", b)]
                if any(_prefix_covers(s, routes) for s in scope):
                    return True
    return False


def payment_webhook_unverified(unit: Unit, file_text: str, module: str, path=None) -> list[dict]:
    if not unit.endpoint:
        return []
    name_toks = set(tokens(unit.name + " " + unit.context))
    if not name_toks & WEBHOOK_WORDS:
        return []
    if not (name_toks | set(tokens(unit.text))) & PAYMENT_WORDS:
        return []
    text = unit.text
    sinks = []
    for m in MARK_PAID_RE.finditer(text):
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line_txt = text[ls:le if le >= 0 else len(text)]
        if READ_CONTEXT_RE.search(line_txt) and not re.search(r"(?i)\bSET\b|update", line_txt):
            continue
        if RESPONSE_RE.search(line_txt) or LOCAL_DECL_RE.search(text[ls:m.start()]):
            continue
        sinks.append((m.start(), m.group(0)))
    # activation / fulfilment / credit writes: only on a route / handler / class that names the payment itself
    act_ok = bool(name_toks & PAYMENT_WORDS)
    for m in (ACT_RE.finditer(text) if act_ok else ()):
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line_txt = text[ls:le if le >= 0 else len(text)]
        if READ_CONTEXT_RE.search(line_txt) and not re.search(r"(?i)\bSET\b|update", line_txt):
            continue
        if RESPONSE_RE.search(line_txt) or LOCAL_DECL_RE.search(text[ls:m.start()]):
            continue
        sinks.append((m.start(), m.group(0)))
    first_nl = text.find("\n")
    for m in (ACT_CALL_RE.finditer(text) if act_ok else ()):
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line_txt = text[ls:le if le >= 0 else len(text)]
        if m.start() < first_nl or DECL_BEFORE_RE.search(text[ls:m.start()]) or RESPONSE_RE.search(line_txt):
            continue
        sinks.append((m.start(), m.group(0)))
    sinks.sort()
    tr = None
    body_status = []
    for m in STATUS_KEY_RE.finditer(text):
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line_txt = text[ls:le if le >= 0 else len(text)]
        if RESPONSE_RE.search(line_txt) or LOCAL_DECL_RE.search(text[ls:m.start()]) or \
                READ_CONTEXT_RE.search(line_txt):
            continue
        tr = tr or Tracker(unit)
        rhs = _rhs(text, m.end())
        if tr.starts_with_root(rhs):
            body_status.append((m.start(), m.group(0) + rhs.strip()[:40]))
    if not sinks and not body_status:
        return []
    if SIGNATURE_RE.search(text) or SIGNATURE_RE.search(unit.guard_text) or SIGNATURE_RE.search(file_text) or \
            (module.startswith("nodejs") and VERIFIER_MW_RE.search(unit.guard_text)) or \
            _secret_used(text + "\n" + unit.guard_text + "\n" + file_text) or _sig_header_checked(text) or \
            _mounted_verifier(unit, path, module.split("-")[0], file_text):
        return []
    fetch = FETCH_RE.search(text)
    if fetch:
        late = [s for s in sinks if s[0] < fetch.start()]
        hits = [(p, w, "status written before the provider fetch") for p, w in late] + \
               [(p, w, "status copied from the request body") for p, w in body_status]
        sev = "medium"
    else:
        hits = [(p, w, "no signature check and no provider fetch") for p, w in sinks + body_status]
        sev = "high"
    # also report where the unverified payload becomes an event: that is the line the fix goes on
    parse = PARSE_EVENT_RE.search(text)
    if parse and hits and parse.start() < min(p for p, _, _ in hits):
        hits.append((parse.start(), parse.group(0), hits[0][2]))
    out, seen = [], set()
    for pos, what, why in sorted(hits):
        line = _line_at(unit, pos)
        if line in seen:
            continue
        seen.add(line)
        f = make_finding(
            "PAYMENT_WEBHOOK_UNVERIFIED", line, severity=sev, confidence=0.75 if sev == "high" else 0.6,
            source=f"payment webhook {unit.name or 'handler'} (request body)",
            guard=f"{why}: no Stripe constructEvent / MercadoPago x-signature HMAC / PayPal verify-webhook-signature",
            sink=f"order marked paid: {short(what, 60)}",
            reason="Anyone can POST a fake 'payment approved' notification to this URL and get the order for free. "
                   "Verify the provider signature with the webhook secret, then fetch the payment from the provider "
                   "API by id and use its status and amount, never the body's.")
        f["module"] = module
        out.append(f)
    return out


# ------------------------------------------------------------------ COUPON_REUSE_RACE

COUPON_RE = re.compile(r"(?i)coupon|voucher|promo|discount_?code|gift_?card|redeem|redemption")
# A lookup that names a coupon. Bare "redeem" is not enough there: `GetRewardPointsHistoryEntryByIdAsync(
# order.RedeemedRewardPointsEntryId)` loads a loyalty-points entry, not a single-use coupon.
COUPON_RHS_RE = re.compile(r"(?i)coupon|voucher|promo|discount_?code|gift_?card")
COUPON_TOKENS = {"coupon", "coupons", "voucher", "vouchers", "promo", "promos", "promocode", "promotion",
                 "giftcard", "gift"}
USAGE_TOKENS = {"used", "uses", "usage", "usages", "redeemed", "redemptions", "redemption", "consumed", "claimed",
                "usedcount", "timesused", "usagecount"}
COUNTER_TOKENS = {"uses", "count", "usage", "usages", "times", "redemptions", "usedcount", "timesused", "usagecount"}
LOOKUP_CALL_RE = re.compile(r"(?i)find|first|single|where|get|query|select|fetch|load|lookup|retrieve|search")
RACE_GUARD_RE = re.compile(
    r"(?i)transaction\s*\(|TransactionScope|BeginTransaction|\$transaction\b|startTransaction|withTransaction|"
    r"transaction\s*:\s*\w|FOR\s+UPDATE|UPDLOCK|HOLDLOCK|ROWLOCK|lockForUpdate|sharedLock|LOCK\.UPDATE|lock\s*:\s*true|"
    r"Serializable|RowVersion|ConcurrencyCheck|IsConcurrencyToken|ConcurrencyToken|DbUpdateConcurrencyException|"
    r"advisory_?x?_?lock|sp_getapplock|GET_LOCK\(|FOR\s+SHARE|P2002|23505|ER_DUP_ENTRY|UniqueConstraint|"
    r"DuplicateKey|unique_?violation|E11000|IntegrityError|Redlock|\bsetnx\b|acquire_?lock|AcquireLock|"
    r"distributed_?lock|\bxmin\b|optimistic|PESSIMISTIC_(?:WRITE|READ)")
LOCK_GUARD_RE = re.compile(
    r"(?i)FOR\s+UPDATE|UPDLOCK|HOLDLOCK|ROWLOCK|lockForUpdate|sharedLock|LOCK\.UPDATE|lock\s*:\s*true|"
    r"Serializable|RepeatableRead|REPEATABLE\s+READ|RowVersion|ConcurrencyCheck|IsConcurrencyToken|ConcurrencyToken|"
    r"DbUpdateConcurrencyException|advisory_?x?_?lock|sp_getapplock|GET_LOCK\(|FOR\s+SHARE|P2002|23505|ER_DUP_ENTRY|"
    r"UniqueConstraint|DuplicateKey|unique_?violation|E11000|IntegrityError|Redlock|\bsetnx\b|acquire_?lock|"
    r"AcquireLock|distributed_?lock|\bxmin\b|optimistic|isolation|PESSIMISTIC_(?:WRITE|READ)")
USER_RE = re.compile(r"(?i)user_?id|customer_?id|account_?id|member_?id|\buser\b|\$user\b|auth\(\)|current_?user|"
                     r"per_?(?:customer|user|account)|"
                     r"User\.(?:Identity|FindFirst|Claims)|GetUserId|claims|session\s*(?:\.|\[|->)\s*['\"]?user")
COND_RE = re.compile(r"\bif\b|\?|&&|\|\||\bthrow\b|\breturn\b|\bunless\b|abort|\bwhen\b|!")
UPDATE_CALL_RE = re.compile(r"(?i)\b(?:update\w*|increment\w*|decrement|findByIdAndUpdate|findOneAndUpdate|save|"
                            r"ExecuteUpdate\w*|Update)\s*\(|\bUPDATE\s+[\[\"`]?\w*(?:coupon|voucher|promo)\w*")


def _field_accesses(cv: str, s: str):
    pat = re.compile(r"(?<![\w$>.])" + re.escape(cv) + r"\s*(?:\?\.|!\.|\.|->|\?->)\s*(\w+)|(?<![\w$>.])" +
                     re.escape(cv) + r"\s*\[\s*['\"](\w+)['\"]\s*\]")
    for m in pat.finditer(s):
        yield m, m.group(1) or m.group(2)


def _usage(name: str) -> bool:
    toks = set(tokens(name))
    return bool(toks & USAGE_TOKENS) and not toks & {"max", "limit", "allowed", "per"}


def _conditional(stmt: str) -> bool:
    """Does the update statement carry its own usage condition (atomic UPDATE ... WHERE used = false)?"""
    parts = []
    for m in re.finditer(r"(?i)\bwhere(?:Column|Raw|Not|In)?\b", stmt):
        k = m.end()
        b = re.match(r"\s*:?\s*([({])", stmt[k:k + 40])
        if b:
            start = k + b.start(1)
            parts.append(stmt[start:_balanced(stmt, start)])
            if b.group(1) == "(":  # Laravel / EF chains: ->where(...)->where(...)
                continue
        else:  # SQL: to the end of the string / statement
            parts.append(re.split(r"[\"'`;]", stmt[k:k + 400])[0])
    mf = re.search(r"(?i)\b(?:findOneAndUpdate|updateOne|updateMany|update_one|find_one_and_update)\s*\(\s*(\{)", stmt)
    if mf and not parts:  # Mongo: the first argument is the filter
        parts.append(stmt[mf.start(1):_balanced(stmt, mf.start(1))])
    parts += re.findall(r"\$lte?\b[^}]*|\blte?\s*:[^}]*", stmt)
    return any(_usage(t) for p in parts for t in re.findall(r"[A-Za-z_]\w*", p))


def coupon_reuse_race(unit: Unit, file_text: str, module: str) -> list[dict]:
    text = unit.text
    if not COUPON_RE.search(text):
        return []
    lines = text.split("\n")
    offs, o = [], 0
    for ln in lines:
        offs.append(o)
        o += len(ln) + 1
    cvars = set()
    for m in ASSIGN_RE.finditer(text):
        lhs = m.group("lhs")
        rhs = _rhs(text, m.end())
        toks = set(tokens(lhs))
        if (toks & COUPON_TOKENS and "(" in rhs and LOOKUP_CALL_RE.search(rhs)) or \
                (COUPON_RHS_RE.search(rhs) and LOOKUP_CALL_RE.search(rhs) and "(" in rhs and not toks & {"code", "result"}
                 and not re.match(r"\s*['\"]", rhs)):
            if lhs not in KEYWORDS:
                cvars.add(lhs)
    # raw-SQL drivers: `const { rows } = await pool.query('SELECT .. FROM coupons ..')` holds the rows, and
    # `const c = rows[0]` (or result.rows[0] / rows.first()) is the coupon the checks and writes talk about
    for m in DESTRUCT_RE.finditer(text):
        rhs = _rhs(text, m.end())
        if COUPON_RHS_RE.search(rhs) and LOOKUP_CALL_RE.search(rhs) and "(" in rhs:
            for part in m.group(1).split(","):
                name = part.split(":")[-1].split("=")[0].strip()
                if re.fullmatch(r"[A-Za-z_]\w*", name):
                    cvars.add(name)
    for _ in range(2):
        for m in ASSIGN_RE.finditer(text):
            lhs = m.group("lhs")
            rhs = _rhs(text, m.end()).strip()
            if lhs in KEYWORDS or lhs in cvars or m.group("op") != "=":
                continue
            if any(re.fullmatch(rf"(?:await\s+)?{re.escape(cv)}(?:\.rows)?(?:\?\.|\.)?(?:\[\s*0\s*\]|first\(\)|at\(\s*0\s*\))\s*(?:\?\?.*|\|\|.*)?",
                               rhs) for cv in list(cvars)):
                cvars.add(lhs)
    out = []
    guarded = bool(RACE_GUARD_RE.search(text) or RACE_GUARD_RE.search(file_text))
    # a plain transaction (default isolation, no row lock / token / unique key) does not stop two requests from
    # both reading "not used yet": still reported, at low
    tx_only = guarded and not (LOCK_GUARD_RE.search(text) or LOCK_GUARD_RE.search(file_text))
    per_user = bool(USER_RE.search(text))
    for cv in sorted(cvars):
        check_line = write = None
        counter = False
        for i, ln in enumerate(lines):
            acc = [(m, f) for m, f in _field_accesses(cv, ln) if _usage(f)]
            if check_line is None:
                after = ln[acc[0][0].end():acc[0][0].end() + 4] if acc else ""
                if acc and COND_RE.search(ln) and not re.match(r"\s*(?:\+\+|--|[+\-]?=(?![=>]))", after):
                    check_line = i
                continue
            wrote = False
            for m, f in acc:
                after = ln[m.end():m.end() + 6]
                before = ln[max(0, m.start() - 3):m.start()]
                # `$voucher->setRedeemedAt(now)` / `coupon.SetUsed(true)` is the same write through a setter
                setter = f[:3].lower() == "set" and f[3:4].isupper() and re.match(r"\s*\(", after)
                if setter or re.match(r"\s*(?:\+\+|--|[+\-]?=(?![=>]))", after) or \
                        re.search(r"(?:\+\+|--)\s*$", before):
                    wrote = True
                    counter = counter or bool(set(tokens(f)) & COUNTER_TOKENS) or "++" in after or "+=" in after
            if not wrote and UPDATE_CALL_RE.search(ln) and (cv.lstrip("$") in ln or COUPON_RE.search(ln)):
                stmt = "\n".join(lines[i:i + 6])
                stmt = stmt[:stmt.find(";") + 1] if ";" in stmt else stmt
                if any(_usage(t) for t in re.findall(r"[A-Za-z_]\w*", stmt)) or re.search(r"(?i)increment", stmt):
                    wrote = True
                    counter = counter or bool(re.search(r"(?i)increment|\$inc|\+\s*1|uses|count", stmt))
                    if _conditional(stmt):
                        wrote = False  # atomic conditional update
                        check_line = None
                        break
            if wrote:
                write = i
                break
        if write is None:
            continue
        line = unit.line + write
        what = lines[write].strip()
        if not guarded or tx_only:
            f = make_finding(
                "COUPON_REUSE_RACE", line, severity="low" if tx_only else "medium", confidence=0.5 if tx_only else 0.6,
                source=f"{cv} read and checked on line {unit.line + check_line}",
                guard=("only a plain transaction: no row lock, isolation level, conditional UPDATE or unique key"
                       if tx_only else
                       "no transaction, row lock (FOR UPDATE / UPDLOCK / lockForUpdate), conditional UPDATE ... "
                       "WHERE used = false or unique constraint"),
                sink=f"coupon usage update: {short(what, 60)}",
                reason="Check-then-update race: parallel requests all pass the 'not used yet' check before any of "
                       "them writes, so a single-use coupon is redeemed many times. Use one atomic UPDATE ... WHERE "
                       "id = ? AND used = false (or uses < max_uses) and check the affected rows, or lock the row.")
            f["module"] = module
            out.append(f)
        # a counter whose redemption is locked: what is left is a business policy (how many uses one account may
        # take), not a race; reported only next to an unguarded write
        if counter and not per_user and (not guarded or tx_only):
            f = make_finding(
                "COUPON_REUSE_RACE", line, severity="low", confidence=0.5,
                source=f"multi-use {cv} redeemed in {unit.name or 'function'}",
                guard="no per-user redemption check (user id / customer id) in the redemption flow",
                sink=f"coupon usage counter: {short(what, 60)}",
                reason="Only the global use count is checked, so one account can consume every use of the coupon. "
                       "Record redemptions per user (unique coupon_id + user_id) and check it before applying.")
            f["module"] = module
            out.append(f)
    return out


# ------------------------------------------------------------------ entry point

HINT_RE = re.compile(r"(?i)price|amount|total|discount|cost|fee|tax|coupon|voucher|promo|redeem|paid|approved|"
                     r"completed|succeeded|captured|webhook|notif|ipn|callback")


def analyze_units(units: list[Unit], file_text: str, module: str, path=None) -> list[dict]:
    if not HINT_RE.search(file_text):
        return []
    out = []
    for u in units:
        try:
            out += client_trusted_price(u, module, path)
            out += client_price_attribute(u, module)
            out += payment_webhook_unverified(u, file_text, module, path)
            out += coupon_reuse_race(u, file_text, module)
        except RecursionError:  # pragma: no cover - pathological input
            continue
    best: dict = {}
    for f in out:
        k = (f["line"], f["rule"], f["severity"])
        best.setdefault(k, f)
    return list(best.values())


def mask_comments(root, src: bytes) -> bytes:
    """Source bytes with every tree-sitter comment node blanked (newlines kept, offsets unchanged)."""
    buf = bytearray(src)
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "comment":
            for i in range(n.start_byte, n.end_byte):
                if buf[i] not in (10, 13):
                    buf[i] = 32
            continue
        stack.extend(n.children)
    return bytes(buf)


def slice_unit(masked_bytes: bytes, node) -> str:
    return masked_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")
