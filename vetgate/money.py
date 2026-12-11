"""Money and paid-resource rules shared by the C#, Node.js / TypeScript and PHP packs (docs/rules/payments.md).

Text heuristics on one file, function by function (a function = the outermost `{...}` block whose header has a
parameter list). Strings and comments are blanked before any structural match, so a `{` in a route template or a
keyword in a comment changes nothing. All findings are `low` (focus practices): they report, never block.

Syntax tree (roadmap 6.20 v1, vetgate/money_ast.py): the packs pass the tree-sitter tree they already built. With it,
function bodies, member calls (receiver + method: CHARGE_NO_IDEMPOTENCY, PAID_CALL_*), `* 100` (CURRENCY_MINOR_UNITS)
and `(1 - discount)` / `discount / 100` (CLIENT_DISCOUNT_UNBOUNDED) come from the tree: only real code, C# `100M` /
`1m` read as numbers, generic calls seen, declarations not taken as calls; paid receivers match by name token
(`enrollmentService` is not an `llm`). The rest of the rules (and every rule when there is no tree, the tree has parse
errors or the bytes are not clean UTF-8) still run on the masked text below.

MONEY_FLOAT                low  a money value typed / cast / computed as binary floating point (C# double/float,
                                PHP float, JS dollars from cents or times a fractional rate, not rounded)
CHARGE_NO_IDEMPOTENCY      low  a payment-gateway charge / capture call with no idempotency key (or an explicit null);
                                an app's own wrapper only when its declaration offers a key the call leaves out, or
                                when the call is retried (retry loop / policy, queued / scheduled job)
PAID_CALL_UNCAPPED         low  a paid call (SMS, LLM, geocoding, e-mail / PDF provider) inside a loop or a .map /
                                array_map callback, with no cap, cache, quota or rate limit in the function
PAID_CALL_NO_CACHE         low  a geocoding / places / distance lookup on a request path with no cache in the file
BALANCE_LOST_UPDATE        low  `UPDATE ... SET balance = @value` (a value computed in code after a SELECT) with no
                                transaction / row lock and no condition on the balance: concurrent requests overwrite
                                each other (double spend)
CLIENT_DISCOUNT_UNBOUNDED  low  a discount percentage applied as `(1 - discount)` / `discount / 100` with no bound
                                check (min / max / clamp / range) on it in the function
"""
import re
import threading
from pathlib import Path

from .core import make_finding, short
from .money_ast import OPERAND_TYPES

# ------------------------------------------------------------------ masking and functions


def mask(code: str, lang: str, strings: bool = True) -> str:
    """Same length and line layout; comments (and, with strings=True, string contents) become spaces."""
    out = list(code)
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/" or (lang == "php" and c == "#" and nxt != "["):
            j = code.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if c == "/" and nxt == "*":
            j = code.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if c in "'\"`":
            verbatim = lang == "csharp" and i > 0 and code[i - 1] == "@" and c == '"'
            j = i + 1
            while j < n:
                if code[j] == "\\" and not verbatim:
                    j += 2
                    continue
                if code[j] == c:
                    if verbatim and j + 1 < n and code[j + 1] == '"':
                        j += 2
                        continue
                    break
                if code[j] == "\n" and c != "`" and not verbatim and lang != "php":
                    break  # unterminated: stop at the line end
                j += 1
            if strings:
                for k in range(i + 1, min(j, n)):
                    if out[k] != "\n":
                        out[k] = " "
            i = j + 1
            continue
        i += 1
    return "".join(out)


def _match_brace(m: str, i: int) -> int:
    depth = 0
    for j in range(i, len(m)):
        if m[j] == "{":
            depth += 1
        elif m[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(m) - 1


# `(?<![.$>])`: `router.get(...)` / `$app->get(...)` are calls, not C# property accessors
NOT_FN_HEAD = re.compile(r"(?<![.$>])\b(?:class|interface|namespace|struct|record|trait|enum|switch|if|else|try|catch|finally|"
                         r"do|for|foreach|while|using|lock|unsafe|fixed|checked|get|set|init)\b\s*[^;{}]*$")


def functions(m: str) -> list[tuple[int, int]]:
    """(start, end) of the outermost function-like blocks: `{` preceded by a header that closes a parameter list
    (`)` or `) =>` or `): T`), and not a control statement / type declaration. With a tree: the function bodies
    tree-sitter found (money_ast.Ast.functions), same header rule for the start."""
    if _ast() is not None:
        return _ast().functions(m)
    out = []
    i = 0
    n = len(m)
    while i < n:
        if m[i] != "{":
            i += 1
            continue
        head_start = max(m.rfind(";", 0, i), m.rfind("}", 0, i), m.rfind("{", 0, i)) + 1
        head = m[head_start:i]
        flat = " ".join(head.split())
        if re.search(r"\)\s*(?:=>|:\s*[\w?<>\[\]|\\ ,]+|use\s*\([^()]*\)|where\b[^{]*|:\s*base\([^()]*\)|"
                     r":\s*this\([^()]*\))?\s*$", flat) and not NOT_FN_HEAD.search(flat.split("(")[0] + " ") \
                and not re.search(r"\b(?:if|for|foreach|while|switch|catch|using|lock|fixed)\s*\(", flat):
            end = _match_brace(m, i)
            out.append((head_start, end + 1))
            i = end + 1
            continue
        i += 1
    return out


def line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _call_args(m: str, open_paren: int) -> int:
    """index just after the ')' matching m[open_paren] == '('."""
    depth = 0
    for j in range(open_paren, len(m)):
        if m[j] in "([{":
            depth += 1
        elif m[j] in ")]}":
            depth -= 1
            if depth == 0:
                return j + 1
    return len(m)


# a call: receiver chain + method name + "("
CALL_RE = re.compile(r"(?P<recv>(?:\$?[A-Za-z_][\w]*(?:\(\))?\s*(?:\?\.|\.|->|::|\?->)\s*)+)(?P<meth>[A-Za-z_]\w*)\s*\(")

# the syntax tree of the file being analyzed (money_ast.Ast), or None: regex path (no tree, parse errors, bad UTF-8);
# per thread, so two files analyzed at once never share a tree
_STATE = threading.local()


def _ast():
    return getattr(_STATE, "ast", None)


def _calls(m: str, a: int = 0, b: int | None = None) -> list:
    """Member calls starting in m[a:b]: from the tree when there is one, else CALL_RE (same match surface)."""
    b = len(m) if b is None else b
    if _ast() is not None:
        return _ast().calls_in(a, b)
    return list(CALL_RE.finditer(m, a, b))


def _f(rule: str, line: int, lang: str, source: str, guard: str, sink: str, reason: str, conf: float = 0.5) -> dict:
    f = make_finding(rule, line, severity="low", confidence=conf, source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = f"{lang}-practices"
    return f


def _tokens(s: str) -> set[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return {t for t in re.split(r"[^A-Za-z0-9]+", s.lower()) if t}


# ------------------------------------------------------------------ MONEY_FLOAT

MONEY_TOKENS = {"price", "prices", "amount", "amounts", "total", "totals", "subtotal", "discount", "cost", "costs",
                "fee", "fees", "tax", "taxes", "dollars", "dollar", "cents", "credit", "credits", "charge", "charges",
                "due", "balance", "refund", "payout", "payment", "salary", "wage", "wages", "fare", "invoice",
                "premium", "commission", "tip", "revenue", "money", "net", "gross"}
NOT_MONEY_TOKENS = {"rate", "ratio", "pct", "percent", "percentage", "fraction", "factor", "count", "id", "ids",
                    "qty", "quantity", "days", "hours", "minutes", "lat", "lng", "km", "distance", "weight", "score",
                    "index", "is", "has", "code", "type", "name", "status", "date", "at", "ms", "seconds", "version",
                    "page", "pages", "limit", "max", "min", "threshold", "multiplier", "precision", "gb", "mb", "kb",
                    "tb", "bytes", "files", "users", "devices", "items", "size", "storage", "memory", "cpu", "seats"}


def is_money_name(name: str) -> bool:
    t = _tokens(name.lstrip("$"))
    if "rate" in t and t & {"hourly", "daily", "nightly", "monthly", "pay", "billing", "billable"}:
        return True  # `HourlyRate` is an amount of money per hour, not a ratio
    return bool(t & MONEY_TOKENS) and not t & NOT_MONEY_TOKENS


CS_FLOAT_DECL = re.compile(r"\b(?:double|float|Double|Single)\??\s+(?P<name>[A-Za-z_]\w*)\s*(?=[=;,){]|=>)")
PHP_FLOAT_DECL = re.compile(r"\bfloat\s+(?P<name>\$\w+)|(?P<name2>\$\w+)\s*=\s*\(float\)")
PHP_FLOAT_FN = re.compile(r"function\s+(?P<name>\w+)\s*\([^()]*\)\s*:\s*\??float\b")
JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?=(?![=>])(?P<rhs>[^;\n]+)")
ROUNDED_RE = re.compile(r"(?i)Math\.(?:round|floor|ceil|trunc)|toFixed|Number\.parseFloat\(\s*\w+\.toFixed|"
                        r"\bBig\(|Decimal|dinero|currency\(|Money|bankers|roundHalf|round\w*\(")
# not `amount / 100` alone: on a real JS codebase that was always cents -> display units for formatting
FRACTION_RE = re.compile(r"\*\s*\(\s*1\s*[+-]|\*\s*\w*(?:[Rr]ate|[Pp]ct|[Pp]ercent\w*|[Rr]atio|[Ff]raction|"
                         r"[Ff]actor)\b|\*\s*0?\.\d+")


def money_float(code: str, m: str, lang: str) -> list[dict]:
    out, seen = [], set()

    def add(pos, name, how):
        line = line_at(code, pos)
        if line in seen:
            return
        seen.add(line)
        out.append(_f("MONEY_FLOAT", line, lang, source=f"money value {name} {how}",
                      guard="binary floating point: 0.1 + 0.2 != 0.3, sums drift by cents",
                      sink="amounts charged / invoiced",
                      reason="Keep money in decimal (C# decimal, PHP bcmath / brick/money) or integer cents, and round "
                             "once with an explicit rule. Floats make totals, tax and refunds disagree by a cent."))

    if lang == "csharp":
        for mm in CS_FLOAT_DECL.finditer(m):
            if is_money_name(mm.group("name")):
                add(mm.start(), mm.group("name"), "declared double / float")
    elif lang == "php":
        for mm in PHP_FLOAT_DECL.finditer(m):
            name = mm.group("name") or mm.group("name2")
            if is_money_name(name):
                add(mm.start(), name, "typed / cast float")
        for mm in PHP_FLOAT_FN.finditer(m):
            if is_money_name(mm.group("name")):
                add(mm.start(), mm.group("name") + "()", "returns float")
    else:
        # file constants holding a fraction (`const TAX_RATE = 0.0825`, `const VAT = 0.21`) are rates too
        consts = {c.group(1) for c in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?="
                                                   r"\s*0?\.\d+\s*[;\n]", m)}
        const_re = re.compile(r"[*]\s*(?:" + "|".join(map(re.escape, sorted(consts))) + r")\b|[*]\s*[A-Z_]*(?:RATE|PCT|"
                              r"PERCENT\w*|RATIO|FACTOR)\b") if consts else re.compile(r"[*]\s*[A-Z_]*(?:RATE|PCT|"
                                                                                       r"PERCENT\w*|RATIO|FACTOR)\b")
        for mm in JS_ASSIGN.finditer(m):
            name, rhs = mm.group("name"), mm.group("rhs")
            if not is_money_name(name) or ROUNDED_RE.search(rhs):
                continue
            if FRACTION_RE.search(rhs) or const_re.search(rhs) or ("dollars" in _tokens(name) and re.search(r"[*/+-]", rhs)):
                add(mm.start(), name, "computed in floating point with a fractional factor and not rounded")
    return out


# ------------------------------------------------------------------ CHARGE_NO_IDEMPOTENCY

CHARGE_METH_RE = re.compile(r"(?i)^(?:charge|capture|authori[sz]e|pay|debit|createCharge|chargeCard|"
                            r"charge\w*|capture\w*|create\w*Charge\w*|create\w*Payment\w*|process\w*Payment\w*)"
                            r"(?:Async)?$")
CHARGE_RECV_RE = re.compile(r"(?i)gateway|payment|billing|stripe|charge|paymentIntents|processor|psp|acquirer|"
                            r"braintree|adyen|square|checkout|card")
CHARGE_URL_RE = re.compile(r"""(?i)['"`][^'"`]*/(?:v\d+/)?(?:charges|payments|captures|payment_intents|"""
                           r"""checkout/orders)\b""")
# SDK create on a charge-like resource: `stripe.charges.create`, `_paymentIntents.CreateAsync` (a PaymentIntent
# charges only when confirmed in the same call: Confirm = true / confirm: true / off_session)
SDK_CHARGE_RECV_RE = re.compile(r"(?i)(?:charges|paymentIntents?(?:Service)?)\W*$")
SDK_CONFIRM_RE = re.compile(r"(?i)\bconfirm\w*['\"]?\s*(?:[:=]|=>)\s*true|off_?session")
IDEMP_RE = re.compile(r"(?i)idempot|PayPal-Request-Id")
IDEMP_NULL_RE = re.compile(r"(?i)idempot\w*['\"]?\s*(?:[:=]|=>)\s*(?:null|undefined|None|\"\"|''|string\.Empty)\b")
BARE_CHARGE_RE = re.compile(r"(?<![\w$.>:])(?<!function )(?<!function\* )\b(createCharge|chargeCard|chargeCustomer|capturePayment|"
                            r"createPayment(?:Intent)?|chargePaymentMethod)\s*\(")
ROUTE_RECV_RE = re.compile(r"(?i)(?:^|[^\w$.])(?:app|router|\w*Router|server|fastify|Route|\$app|\$router)\s*$")
HTTP_POST_RE = re.compile(r"(?i)(?:\.|->)\s*(?:post|send|request|fetch)\s*\(|\bfetch\s*\(|PostAsync|PostAsJsonAsync")


SDK_BRAND_RE = re.compile(r"(?i)stripe|braintree|adyen|square|paypal|mollie|razorpay|mercadopago|checkout\.com|"
                          r"paymentIntents|charges\b")
# the charge is re-run on failure: a retry loop / policy, or a queued / scheduled job (redelivered after a crash)
RETRY_FN_RE = re.compile(r"(?i)retr(?:y|ies|ied)|\battempts?\b|attempt\s*(?:<|\+\+|=)|backoff|\bPolly\b|Resilience|"
                         r"WaitAndRetry|\$tries\b|\btries\b")
RETRY_FILE_RE = re.compile(r"(?i)\bShouldQueue\b|\$tries\b|\bIJob\b|\bBackgroundService\b|\bIHostedService\b|"
                           r"AutomaticRetry|Hangfire|bullmq|\bnew\s+Worker\s*\(|@Processor\b|@Process\s*\(|"
                           r"\bQueueTrigger\b|\bTimerTrigger\b|\bIConsumer\b|ServiceBusProcessor|\bcron\b|"
                           r"\bschedule\s*\(|RetryStrategy|retryPolicy|maxAttempts|\battempts\s*:")
RETRY_NAME_RE = re.compile(r"(?i)(?:^|[^a-z])(?:jobs?|workers?|consumers?|queues?|cron|scheduled?|scheduler|"
                           r"recurring|batch|retry|retries|renewals?)(?:[^a-z]|$)|[a-z](?:Job|Worker|Consumer|Queue|"
                           r"Scheduler|Renewal)s?(?:[^a-z]|$)")


def _top_args(args: str) -> list[str]:
    """Top-level comma-separated pieces of an argument / parameter list (without the outer parentheses)."""
    out, depth, cur = [], 0, []
    for ch in args:
        if ch in "([{<" and not (ch == "<" and cur and cur[-1] == " "):
            depth += 1
        elif ch in ")]}>" and depth > 0 and not (ch == ">" and cur and cur[-1] in "=-"):
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return out


def _key_param(params: str, body: str) -> int | None:
    """Index of the idempotency-key parameter of a declaration; -1 when the key travels inside a parameter object
    (`input.idempotencyKey` read in the body, or an inline object type that declares it); None: no key parameter."""
    parts = _top_args(params)
    for i, p in enumerate(parts):
        if IDEMP_RE.search(p):
            return -1 if re.search(r"[{]", p) else i
    for p in parts:
        nm = re.findall(r"\$?[A-Za-z_]\w*", p.split("=")[0].split(":")[0])
        if nm and re.search(rf"(?<![\w$]){re.escape(nm[-1])}\s*(?:\?\.|\.|->|\[)\s*['\"]?idempot", body, re.I):
            return -1
    return None


def _wrapper_verdict(call_seg: str, meth: str, lang: str, file_m: str, fn_m: str) -> bool:
    """An app's own gateway wrapper (`_billing.ChargeAsync(...)`, `$this->gateway->charge(...)`, `createCharge({...})`)
    called with no key in the function. True: report. The key is the wrapper's business when its declaration takes
    none; the call is reported when a declaration offers a key and the call leaves it out, or when the charge runs
    in a retried context (retry loop / policy, queued or scheduled job) and no declaration sets a key itself."""
    from .projectdefs import find_declarations
    decls = find_declarations(getattr(_STATE, "path", None), lang, meth, file_m)
    open_p = call_seg.find("(")
    args = call_seg[open_p + 1:call_seg.rfind(")")] if open_p >= 0 else ""
    nargs = len(_top_args(args))
    offers = False
    for params, body in decls:
        k = _key_param(params, body)
        if k is None:
            if IDEMP_RE.search(body):
                return False  # the wrapper sets its own key
            continue
        offers = True
        if k >= 0 and nargs > k and not re.fullmatch(r"\s*(?:null|undefined|None|''|\"\")\s*", _top_args(args)[k]):
            return False  # passed by position
    if offers:
        return True
    path = getattr(_STATE, "path", None) or ""
    # fn_m has its strings blanked: "Payment attempt failed" in a log line is not a retry
    return bool(RETRY_FN_RE.search(fn_m) or RETRY_FILE_RE.search(file_m) or
                RETRY_NAME_RE.search(Path(str(path)).stem) or RETRY_NAME_RE.search(Path(str(path)).parent.name))


def _fn_name(m: str, a: int) -> str:
    """Name of the function whose header starts at m[a]: the identifier before the parameter list that precedes the
    body (`[HttpPost("charge")] public async Task<X> Charge(...) {` -> Charge, not HttpPost)."""
    brace = m.find("{", a)
    head = m[a:brace if brace >= 0 else a + 600]
    head = head.split("=>")[0] if "=>" in head else head
    close = head.rfind(")")
    if close < 0:
        return ""
    depth = 0
    for k in range(close, -1, -1):
        depth += head[k] == ")"
        depth -= head[k] == "("
        if depth == 0:
            nm = re.search(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?\s*$", head[:k])
            name = nm.group(1) if nm else ""
            return "" if name in {"function", "async", "post", "get", "put", "patch", "all", "use"} else name
    return ""


BARE_VERB_CHARGE_RE = re.compile(r"(?<![\w$.>:])(?<!function )(?<!function\* )((?:charge|capture|pay)[A-Z]\w*)\s*\(")
REQ_PREFIX_RE = re.compile(r"^\s*(?:\(\w+\)\s*)?(?:Number\(|parseInt\(|parseFloat\(|\(int\)|\(float\))?\s*"
                           r"(?:req|request|body|dto|input|cmd|command|payload|\$request|\$data|\$input|\$_POST)\b")
INSTRUMENT_RE = re.compile(r"(?i)token|card|source|nonce|payment_?method|instrument|\bpan\b|vault")


def _request_charge(seg: str, fn_m: str) -> bool:
    """A local charge / capture wrapper handed both a request amount and a payment instrument (card token, nonce,
    payment method) from the request: a direct charge endpoint. With no key anywhere in the function (checked by
    the caller), a retry or double submit charges twice."""
    open_p = seg.find("(")
    args = seg[open_p + 1:seg.rfind(")")] if open_p >= 0 else ""
    from_req = set()
    for dm in re.finditer(r"\{([^{}]*)\}\s*(?::\s*[^=;]+)?=\s*(?:await\s+)?(?:req|request|ctx\.request)\s*\.\s*(?:body|query)\b",
                          fn_m):
        from_req |= set(re.findall(r"([A-Za-z_$][\w$]*)\s*(?:=[^,}]*)?(?=,|$)", dm.group(1).replace("\n", " ")))
    for am in re.finditer(r"(?<![\w$.])(\$?[A-Za-z_]\w*)\s*=(?![=>])([^;\n]+)", fn_m):
        if FROM_REQ_RE.search(am.group(2)):
            from_req.add(am.group(1))
    amount = instrument = False
    pieces = []
    for a in _top_args(args):
        a = a.strip()
        if a.startswith("{"):
            pieces += [x.strip() for x in _top_args(a.strip("{} \n"))]
        else:
            pieces.append(a)
    for a in pieces:
        val = a.split(":", 1)[-1].strip() if re.match(r"^[\w$]+\s*:", a) else a
        leaf = (re.findall(r"[A-Za-z_]\w*", val) or [""])[-1]
        req = bool(REQ_PREFIX_RE.match(val)) or val.lstrip("$") in from_req or val in from_req
        if not req:
            continue
        if INSTRUMENT_RE.search(leaf):
            instrument = True
        elif is_money_name(leaf):
            amount = True
    return amount and instrument


def _caller_requires_key(m: str, code: str, a: int, b: int, lang: str) -> bool:
    """The charge runs in a helper / service whose caller handles the idempotency key at the endpoint (reads it, stores
    it under a unique constraint, replays the stored result): a function of this file, or a project file, that calls
    the helper by name and carries an idempotency key before the call."""
    name = _fn_name(m, a)
    if len(name) < 4:
        return False
    call = re.compile(r"(?<![\w$])" + re.escape(name) + r"\s*\(")
    for a2, b2 in functions(m):
        if (a2, b2) != (a, b) and call.search(m, a2, b2) and IDEMP_RE.search(code[a2:b2]):
            return True
    from .projectdefs import sources
    me = str(getattr(_STATE, "path", "") or "")
    for p, plang, t in (sources(getattr(_STATE, "path", None)) or []):
        if plang != lang or name not in t or Path(p).resolve() == Path(me).resolve():
            continue
        for cm in re.finditer(r"(?:\.|->)\s*" + re.escape(name) + r"\s*\(", t):
            if IDEMP_RE.search(t[max(0, cm.start() - 3000):cm.start()]):
                return True
    return False


def charge_no_idempotency(code: str, m: str, lang: str, fns) -> list[dict]:
    code = mask(code, lang, strings=False)  # comments out, strings kept (an `Idempotency-Key` header is a string)
    out, seen = [], set()
    for a, b in fns:
        body_m, body_c = m[a:b], code[a:b]
        hits = []
        for mm in _calls(m, a, b):
            recv, meth = mm.group("recv"), mm.group("meth")
            s, paren = mm.start() - a, mm.end() - 1 - a
            if re.search(r"(?i)refund|void|cancel", meth):
                continue
            if CHARGE_METH_RE.match(meth) and CHARGE_RECV_RE.search(recv + meth):
                end = _call_args(body_m, paren)
                hits.append((s, body_c[s:end], f"{recv.strip()}{meth}",
                             None if SDK_BRAND_RE.search(recv) else meth))
            elif re.match(r"(?i)(?:create|confirm)(?:Async)?$", meth) and SDK_CHARGE_RECV_RE.search(recv):
                if "intent" not in recv.lower() or meth.lower().startswith("confirm") or SDK_CONFIRM_RE.search(body_m):
                    end = _call_args(body_m, paren)
                    hits.append((s, body_c[s:end], f"{recv.strip()}{meth}", None))
            elif re.match(r"(?i)(?:create|confirm)(?:Async)?$", meth):
                # Stripe .NET through any field name (`_intents.CreateAsync(new PaymentIntentCreateOptions {...})`):
                # the options type is the SDK marker; a PaymentIntent charges only when confirmed in the same call
                end = _call_args(body_m, paren)
                seg = body_m[s:end]
                if re.search(r"\bnew\s+(?:ChargeCreateOptions|PaymentIntentConfirmOptions)\b", seg) or (
                        re.search(r"\bnew\s+PaymentIntentCreateOptions\b", seg) and SDK_CONFIRM_RE.search(seg)):
                    hits.append((s, body_c[s:end], f"{recv.strip()}{meth}", None))
        # an app's own helper called without a receiver: `await createCharge({ amountCents, ... })`
        for mm in BARE_CHARGE_RE.finditer(body_m):
            end = _call_args(body_m, mm.end() - 1)
            hits.append((mm.start(), body_c[mm.start():end], mm.group(1), mm.group(1)))
        for mm in BARE_VERB_CHARGE_RE.finditer(body_m):
            if BARE_CHARGE_RE.match(body_m, mm.start()):
                continue
            end = _call_args(body_m, mm.end() - 1)
            hits.append((mm.start(), body_c[mm.start():end], mm.group(1), mm.group(1)))
        for mm in HTTP_POST_RE.finditer(body_m):
            if ROUTE_RECV_RE.search(body_m[max(0, mm.start() - 40):mm.start()]):
                continue  # `router.post('/webhooks/payments', ...)` registers a route, it sends nothing
            end = _call_args(body_m, body_m.find("(", mm.start()))
            seg = body_c[mm.start():end]
            if CHARGE_URL_RE.search(seg):
                hits.append((mm.start(), seg, "POST " + CHARGE_URL_RE.search(seg).group(0).strip("'\"`")[:40], None))
        if not hits:
            continue
        # `?string $idempotencyKey = null` in the signature is an optional parameter, not a key set to null
        body_start = body_m.find("{")
        null_m = next((x for x in IDEMP_NULL_RE.finditer(body_c) if x.start() > body_start), None)
        has_key = bool(IDEMP_RE.search(body_c)) and not null_m or (not null_m and _caller_requires_key(m, code, a, b, lang))
        for pos, seg, what, wrapper in hits:
            if has_key:
                continue
            if wrapper and not (null_m and abs(line_at(body_c, null_m.start()) - line_at(body_c, pos)) <= 6) and \
                    not _wrapper_verdict(seg, wrapper, lang, code, body_m) and not _request_charge(seg, body_m):
                continue
            pos_abs = a + (null_m.start() if null_m and abs(line_at(body_c, null_m.start()) - line_at(body_c, pos)) <= 6
                           else pos)
            line = line_at(code, pos_abs)
            if line in seen:
                continue
            seen.add(line)
            out.append(_f("CHARGE_NO_IDEMPOTENCY", line, lang, source=f"charge call {short(what, 60)}",
                          guard="no idempotency key" + (" (explicitly null)" if null_m else ""),
                          sink="customer card / account",
                          reason="A timeout, retry or double submit charges twice. Send a stable idempotency key "
                                 "(order id + attempt purpose) so the gateway returns the first result.", conf=0.55))
    return out


# ------------------------------------------------------------------ PAID_CALL_UNCAPPED / PAID_CALL_NO_CACHE

# Plain transactional e-mail (one message per user from a mail service) is not counted: on a real .NET codebase
# every `_mailService.SendXEmailAsync` in a loop over members was flagged and none was a cost problem. E-mail counts
# only with a paid render step (PDF / receipt) or an SMS / LLM / maps provider.
PAID_RECV_RE = re.compile(r"(?i)sms|twilio|vonage|nexmo|plivo|messagebird|llm|openai|anthropic|claude|gpt|gemini|"
                          r"mistral|cohere|completion|\bai\b|aiclient|maps|geocod|places|pdf|translat|speech|transcri|"
                          r"vision|whatsapp")
PAID_METH_RE = re.compile(r"(?i)sms|text(?:message)?$|send|mail|complet|chat|create|generate|render|geocod|"
                          r"lookup|search|translat|transcri|embed|dispatch|notify|deliver|messages|distance|directions|"
                          r"elevation|route|places")
STRONG_METH_RE = re.compile(r"(?i)sms|geocod|completion|^complete(?:chat)?(?:async)?$|chat\w*completion|"
                            r"generatePdf|renderAndEmail|send\w*receipt\w*")
CACHE_USE = r"\w*[Cc]ache\w*\s*(?:\?\.|\.|->|::|\[)|\bIMemoryCache\b|\bIDistributedCache\b|remember\(|GetOrCreate|" \
            r"\bmemo\w*\(|\blru\b|\bLRU"
CAP_RE = re.compile(r"(?i:\btake\s*\(|slice\s*\(\s*0|array_slice|array_chunk|\.chunk\s*\(|\bchunk\s*\(|\blimit\b|"
                    # a concurrency limit (p-limit, a semaphore) bounds parallel calls, not how many are billed
                    r"quota|throttl|rate.?limit|ratelimiter|cooldown|cool_down|debounce|bottleneck|"
                    r"\bbreak\b|budget|alreadySent|already_sent|dedup|lastSent|last_sent|sent\w*\s*(?:\.|->)\s*"
                    r"(?:has|contains|includes)|in_array\(|isset\(\s*\$sent)|\bMAX_\w+|"
                    r"\b[mM]ax(?:Per|Items|Batch|Count|Calls|Requests|Run|Recipients|Messages|Sends|Alerts|Daily)\w*|"
                    + CACHE_USE)
GEO_RE = re.compile(r"(?i)geocod|reverseGeocode|placeDetails|place_details|findPlace|autocomplete|distanceMatrix|"
                    r"distance_matrix|computeRoutes")
LOOP_HEAD_RE = re.compile(r"\b(?:for|foreach|while)\s*\(|\bdo\s*\{|(?:\.|->)\s*(?:map|forEach|flatMap|ForEach|Select|"
                          r"SelectMany|each|transform)\s*\(|\barray_(?:map|walk)\s*\(|Parallel\.ForEach\w*\s*\(|"
                          r"Promise\.all\s*\(")


def _loop_spans(m: str, a: int, b: int) -> list[tuple[int, int, int]]:
    """(loop start, body start, body end) of loops / iteration callbacks inside m[a:b]."""
    spans = []
    for mm in LOOP_HEAD_RE.finditer(m, a, b):
        if m[mm.end() - 1] == "(":
            close = _call_args(m, mm.end() - 1)
            if mm.group(0).lstrip().startswith(("for", "foreach", "while")):
                k = close
                while k < b and m[k] in " \t\r\n":
                    k += 1
                if k < b and m[k] == "{":
                    spans.append((mm.start(), k, _match_brace(m, k) + 1))
                else:  # single statement body
                    e = m.find(";", k)
                    spans.append((mm.start(), k, e + 1 if e > 0 else b))
            else:
                spans.append((mm.start(), mm.end(), close))
        else:  # do {
            k = m.find("{", mm.start())
            spans.append((mm.start(), k, _match_brace(m, k) + 1))
    return spans


# tree path: provider words match at the start of a name token, so `enrollmentService` is not an LLM (`llm`),
# `provisioner` not a vision API, `heatmaps` not maps; brand names still match anywhere in a name
PAID_BRAND_RE = re.compile(r"(?i)twilio|vonage|nexmo|plivo|messagebird|openai|anthropic|whatsapp|geocod|gmaps|googlemaps|chatgpt")
PAID_TOKEN_RE = re.compile(r"sms|llm|claude|gpt|gemini|mistral|cohere|completion|aiclient|maps|places|pdf|translat|"
                           r"speech|transcri|vision")


def _paid_recv(recv: str) -> bool:
    if _ast() is None:
        return bool(PAID_RECV_RE.search(recv))
    if PAID_BRAND_RE.search(recv):
        return True
    toks = _tokens(recv)
    return "ai" in toks or any(PAID_TOKEN_RE.match(t) for t in toks)


def _paid_call(recv: str, meth: str) -> bool:
    if STRONG_METH_RE.search(meth):
        return True
    return _paid_recv(recv) and bool(PAID_METH_RE.search(meth)) and \
        not re.search(r"(?i)^(?:get|set|has|is|add|remove|log\w*|map|filter|push|format|build\w*|to\w+|parse)$", meth)


def paid_calls(code: str, m: str, lang: str, fns) -> list[dict]:
    out, seen = [], set()
    file_cached = bool(re.search(CACHE_USE, m))
    # the client itself is a capped / cached wrapper: `private readonly CappedDispatchClient $dispatchClient`
    # (a type, not a function named alertCapped): `CappedDispatchClient $x`, `x: ThrottledSms`, `new CachedGeocoder(`
    wrap = r"(?:[A-Z]\w*)?(?:Capped|Throttled|RateLimited|Quota|Cached|Limited|Deduplicat)\w*"
    wrapped_cap = bool(re.search(rf"\b{wrap}(?=\s+\$?[a-z_]\w*\s*[,;)=])|:\s*{wrap}|\bnew\s+{wrap}", m))
    for a, b in fns:
        fn_m = m[a:b]
        # `const limit = pLimit(5)` is a concurrency limit: its name must not read as a cap
        conc = re.findall(r"(\w+)\s*=\s*(?:pLimit|plimit|new\s+Semaphore\w*)\s*\(", fn_m)
        if conc:
            fn_m = re.sub(r"\b(?:%s)\b" % "|".join(map(re.escape, conc)), "_", fn_m)
        capped = bool(CAP_RE.search(fn_m)) or wrapped_cap
        loops = _loop_spans(m, a, b)
        for mm in _calls(m, a, b):
            recv, meth = mm.group("recv"), mm.group("meth")
            if not _paid_call(recv, meth):
                continue
            pos = mm.start("meth")
            line = line_at(code, pos)
            in_loop = [s for s in loops if s[1] <= pos < s[2]]
            what = f"{' '.join(recv.split())}{meth}"
            if in_loop and not capped:
                if line in seen:
                    continue
                seen.add(line)
                out.append(_f("PAID_CALL_UNCAPPED", line, lang, source=f"paid call {short(what, 60)} inside a loop",
                              guard="no cap on the items, no cache, quota, cooldown or rate limit in the function",
                              sink="per-call billing (SMS / LLM tokens / geocoding / e-mail provider)",
                              reason="Each iteration is billed, and the list size is not bounded: a large batch or a "
                                     "replay runs up the invoice. Cap the batch, dedupe / cache, or add a per-recipient "
                                     "cooldown or a rate limiter."))
            elif not in_loop and GEO_RE.search(meth) and not file_cached:
                if line in seen:
                    continue
                seen.add(line)
                out.append(_f("PAID_CALL_NO_CACHE", line, lang, source=f"paid lookup {short(what, 60)}",
                              guard="no cache for repeated inputs (same address / place) in the file",
                              sink="per-call billing (geocoding / places API)",
                              reason="Addresses repeat: cache the result by normalized input (memory / Redis / DB) "
                                     "so each one is billed once.", conf=0.45))
    return out


# ------------------------------------------------------------------ BALANCE_LOST_UPDATE

BAL_COL = r"\w*(?:balance|credit|credits|remaining|stock|inventory|points|available|wallet|qty|quantity)\w*"
UPDATE_SET_RE = re.compile(r"(?is)\bUPDATE\s+[\[\"`]?(?P<table>\w+)[\]\"`]?\s+SET\s+(?P<sets>.+?)\s+WHERE\s+(?P<where>.*)")
# A plain transaction is not a guard: at the default isolation (read committed) two requests still read the same
# balance and both write their own result. A row lock, a stricter isolation level or a version check is.
RACE_GUARD_RE = re.compile(
    r"(?i)isolation|RepeatableRead|REPEATABLE\s+READ|FOR\s+UPDATE|UPDLOCK|HOLDLOCK|lockForUpdate|sharedLock|"
    r"LOCK\.UPDATE|lock\s*:\s*true|Serializable|RowVersion|ConcurrencyCheck|ConcurrencyToken|\bxmin\b|optimistic|"
    r"advisory_?x?_?lock|sp_getapplock|GET_LOCK\(|\bversion\s*=|Redlock|acquire_?lock|AcquireLock|"
    r"PESSIMISTIC_(?:WRITE|READ)|LockMode\b")
STRING_RE = re.compile(r"""@?"(?:[^"\\]|\\.|"")*"|'(?:[^'\\]|\\.)*'|`[^`]*`""", re.S)


def balance_lost_update(code: str, lang: str) -> list[dict]:
    if RACE_GUARD_RE.search(code):
        return []
    out = []
    for sm in STRING_RE.finditer(code):
        s = sm.group(0)
        um = UPDATE_SET_RE.search(s)
        if not um:
            continue
        where = um.group("where")
        for part in re.split(r",(?![^()]*\))", um.group("sets")):
            pm = re.match(r"\s*[\[\"`]?(?P<col>" + BAL_COL + r")[\]\"`]?\s*=\s*(?P<val>.+?)\s*$", part, re.I | re.S)
            if not pm:
                continue
            col, val = pm.group("col"), pm.group("val")
            if not re.fullmatch(r"(?:@|:|\$|\?)\w*|\{\d+\}|\{\$?\w+\}|\$\{\w+\}", val.strip()):
                continue  # `balance = balance - @x` / a literal: computed in SQL, not a lost update
            if re.search(r"(?i)\b" + re.escape(col) + r"\b", where):
                continue  # `WHERE id = @id AND balance = @expected`: optimistic check
            lines = [line_at(code, sm.start() + um.start())]
            sel = re.search(r"(?is)\bSELECT\b[^;]{0,200}?\b" + re.escape(col) + r"\b[^;]{0,200}?\bFROM\s+[\[\"`]?" +
                            re.escape(um.group("table")), code)
            if sel:
                lines.insert(0, line_at(code, sel.start()))
            for ln in dict.fromkeys(lines):
                out.append(_f("BALANCE_LOST_UPDATE", ln, lang,
                              source=f"{col} read, changed in code, written back as a value",
                              guard="no transaction / row lock and no condition on the old value in the UPDATE",
                              sink=f"UPDATE {um.group('table')} SET {col} = {short(val.strip(), 20)}",
                              reason="Two concurrent requests read the same balance and both write their own result: "
                                     "one deduction is lost (double spend). Update atomically (SET col = col - @x "
                                     "WHERE col >= @x) and check the affected rows, or lock the row (FOR UPDATE).",
                              conf=0.55))
            break
    return out


# ------------------------------------------------------------------ CLIENT_DISCOUNT_UNBOUNDED

DISC_USE_RE = re.compile(r"(?i)\(\s*1(?:\.0)?m?\s*-\s*(?P<a>[\w$.\->\[\]'\"]*discount[\w.\->\[\]'\"]*)|"
                         r"(?P<b>[\w$.\->\[\]'\"]*discount[\w.\->\[\]'\"]*)\s*/\s*100(?:\.0+)?[mMdDfF]?\b")
BOUND_RE = re.compile(r"(?i)\b(?:Math\.(?:Min|Max|Clamp|min|max)|min|max|clamp|Clamp|between|Range)\s*\(|"
                      r"\b(?:validate|assert|ensure|guard)\w*\s*\(|\[Range\(|@Max|@Min|'max:|'min:|\|max:|between:")


DISC_OPERAND_RE = re.compile(r"(?i)^[\w$.\->\[\]'\"?]*discount[\w$.\->\[\]'\"?]*$")


def _discount_uses(code: str, a: int, b: int) -> list[tuple[int, str]]:
    """(offset in the function, discount expression) of `(1 - discount)` / `discount / 100`, in text order."""
    if _ast() is None:
        return [(dm.start(), (dm.group("a") or dm.group("b")).strip()) for dm in DISC_USE_RE.finditer(code[a:b])]
    uses = []
    for n in _ast().binaries("-", a, b):  # `(1 - discount)`, `(1m - discount)`, `(1.0 - $discount)`
        right = _ast().leftmost(n.child_by_field_name("right"))
        s = _ast().c(n.start_byte)
        k = s - 1
        while k >= 0 and code[k] in " \t\r\n":
            k -= 1
        if _ast().num(n.child_by_field_name("left")) != 1 or k < 0 or code[k] != "(" or right is None \
                or right.type not in OPERAND_TYPES:
            continue
        expr = "".join(_ast().text(right).split())
        if DISC_OPERAND_RE.match(expr):
            uses.append((k - a, expr))
    for n in _ast().binaries("/", a, b):  # `discount / 100`, `discount / 100M`
        left = _ast().rightmost(n.child_by_field_name("left"))
        if _ast().num(n.child_by_field_name("right")) != 100 or left is None or left.type not in OPERAND_TYPES:
            continue
        expr = "".join(_ast().text(left).split())
        if DISC_OPERAND_RE.match(expr):
            uses.append((_ast().c(left.start_byte) - a, expr))
    return sorted(uses)


def client_discount_unbounded(code: str, m: str, lang: str, fns) -> list[dict]:
    out = []
    for a, b in fns:
        fn_c = code[a:b]
        for pos, expr in _discount_uses(code, a, b):
            leaf = re.split(r"\.|->|\[|'|\"", expr.strip("$"))[-1] or expr
            leaf = leaf.strip("'\"]") or expr
            names = {expr, leaf, expr.split(".")[-1], expr.split("->")[-1]}
            bounded = False
            for ln in fn_c.splitlines():
                if not any(nm and nm in ln for nm in names):
                    continue
                if BOUND_RE.search(ln) or re.search(r"[<>]=?\s*(?:0|1|100)(?:\.0)?m?\b|(?:0|1|100)(?:\.0)?m?\s*[<>]=?",
                                                    ln):
                    bounded = True
                    break
            if bounded:
                continue
            out.append(_f("CLIENT_DISCOUNT_UNBOUNDED", line_at(code, a + pos), lang,
                          source=f"discount {short(expr, 40)} applied to the amount",
                          guard="no bound check (0..100 / min / max / clamp) on the discount in the function",
                          sink="invoice / order total",
                          reason="A discount above 100% or below 0 makes the total negative or inflated. Validate the "
                                 "range (or take the discount from the server's promotion table).", conf=0.45))
            break
    return out


# ------------------------------------------------------------------ PAYMENT_CHECK_STUB

STUB_VERBS = {"verify", "verifies", "confirm", "confirms", "check", "checks", "validate", "is", "has", "ensure",
              "was", "assert"}
STUB_NOUNS = {"payment", "payments", "paid", "settlement", "settlements", "settled", "transfer", "transfers", "approval",
              "approved", "charge", "charged", "deposit", "funds", "funded", "receipt", "captured", "capture"}
STUB_NOT = {"required", "require", "enabled", "supported", "needed", "allowed", "configured", "available", "pending",
            "method", "methods", "form", "page", "label", "format"}
STUB_FILE_RE = re.compile(r"(?i)fake|mock|stub|dummy|sandbox|noop|test|spec|demo|example|seed")
OK_KEY = r"(?:success|succeeded|ok|approved|verified|paid|settled|valid|is_?paid|is_?valid|is_?verified|confirmed|captured)"
STUB_CONST_RE = re.compile(
    r"(?is)^(?:await\s+)?(?:true|(?:Task|ValueTask)\s*\.\s*FromResult\s*(?:<\s*\w+\s*>)?\s*\(\s*true\s*\)|"
    r"Promise\s*\.\s*resolve\s*\(\s*true\s*\)|"
    r"\w*(?:Status|State|Result)\w*\s*(?:\.|::)\s*(?:Approved|Verified|Paid|Settled|Confirmed|Succeeded|Success|Ok)|"
    r"['\"](?:approved|verified|paid|settled|confirmed|succeeded|success|ok)['\"]|"
    r"(?:new\s+[\w<>.]*\s*(?:\([^()]*\))?\s*)?\{(?P<obj>[^{}]*)\}|"
    r"\[(?P<arr>[^\[\]]*)\]|"
    r"(?:Task|ValueTask)\s*\.\s*FromResult\s*(?:<[^<>]*>)?\s*\(\s*(?:new\s+[\w<>.]*\s*(?:\([^()]*\))?\s*)?"
    r"\{(?P<obj2>[^{}]*)\}\s*\))\s*;?$")
NOISE_STMT_RE = re.compile(r"(?m)^\s*(?:await\s+Task\s*\.\s*(?:CompletedTask|Delay\s*\([^;]*\))\s*;|"
                           r"(?:_?\w*(?:log|Log|logger|Logger)\w*|console|Log|\$this\s*->\s*logger)\s*(?:\.|->|::)\s*\w+"
                           r"\s*\([^;]*\)\s*;|"
                           r"(?:void|_)\s*\w+\s*;|\w+\s*;)\s*$")


def _stub_value_ok(mm) -> bool:
    obj = mm.group("obj") or mm.group("obj2") or mm.group("arr")
    if obj is None:
        return True
    # an object / array whose success flag is the literal true, every other value a literal or a bare name
    if not re.search(rf"(?i)['\"]?{OK_KEY}['\"]?\s*(?::|=>|=)\s*true\b", obj):
        return False
    for part in _top_args(obj):
        val = re.split(r"=>|:|=", part, maxsplit=1)[-1].strip()
        if val and not re.fullmatch(r"(?i)true|false|null|-?\d[\d._]*\w?|'[^']*'|\"[^\"]*\"|\$?[A-Za-z_]\w*|"
                                    r"DateTime(?:Offset)?\.\w+|new\s+Date\(\)|now\(\)", val):
            return False
    return True


def payment_check_stub(code: str, m: str, lang: str, fns) -> list[dict]:
    """A payment / settlement verifier whose body is a constant success: `return Task.FromResult(true)` under a TODO,
    `return { success: true }`, `return true` in `isPaid()`. Every caller that gates fulfilment on it ships unpaid
    orders. Test doubles (fake / mock / stub / sandbox files and classes) are not judged."""
    path = getattr(_STATE, "path", None)
    stem = Path(str(path)).stem if path else ""
    if stem and STUB_FILE_RE.search(stem):
        return []
    cs = mask(code, lang, strings=False)
    out = []
    spans = [(a, b, None) for a, b in fns]
    if lang == "csharp":  # expression-bodied members: `public bool IsPaid(Guid id) => true;`
        for em in re.finditer(r"\b([A-Z]\w*)\s*(?:<[^<>()]*>)?\s*\([^()]*\)\s*=>\s*([^;{}]+;)", m):
            spans.append((em.start(), em.end(), em))
    for a, b, em in spans:
        if em is not None:
            name, body_c, ret_pos = em.group(1), cs[em.start(2):em.end(2)], em.start(2)
            stmt = body_c.strip()
        else:
            name = _fn_name(m, a)
            k = m.find("{", a)
            if not name or k < 0 or k >= b:
                continue
            body_c = cs[k + 1:b - 1]
            ret_pos = None
            stmt = NOISE_STMT_RE.sub("", body_c).strip()
            rm = re.fullmatch(r"(?s)return\s+(.*)", stmt)
            if not rm:
                continue
            stmt = rm.group(1).strip()
            ret_pos = k + 1 + body_c.find("return")
        toks = _tokens(name)
        ctx = toks | _tokens(stem)
        head = cs[max(0, a - 400):a]
        cls = re.findall(r"\b(?:class|object)\s+(\w+)", head)
        if cls:
            if STUB_FILE_RE.search(cls[-1]):
                continue
            ctx |= _tokens(cls[-1])
        if not toks & STUB_VERBS or not (toks | ctx) & STUB_NOUNS or toks & STUB_NOT:
            continue
        if not toks & STUB_NOUNS and not ctx & {"verifier", "verification", "payment", "payments", "settlement"}:
            continue
        vm = STUB_CONST_RE.match(stmt)
        if not vm or not _stub_value_ok(vm):
            continue
        line = line_at(code, ret_pos)
        f = _f("PAYMENT_CHECK_STUB", line, lang, source=f"payment verifier {name}()",
               guard="no gateway, bank or database call: the result is a constant success",
               sink="every caller gating fulfilment / confirmation on it",
               reason="This check always says the money arrived, so every order ships or every transfer is confirmed "
                      "unpaid. Implement it against the provider / bank (fetch the payment by id, compare status and "
                      "amount), or fail closed until it is.", conf=0.6)
        out.append(f)
    return out


# ------------------------------------------------------------------ CLIENT_DISCOUNT_UNBOUNDED: coupon conditions (K5)

COUPON_VAR_RE = re.compile(r"(?i)(?<![\w$.>])(\$?[A-Za-z_]\w*(?:coupon|voucher|promo|promotion|discount_?code)\w*|"
                           r"\$?(?:coupon|voucher|promo|promotion)\w*)\s*(?::\s*[\w<>?|\[\] ]+)?=(?![=>])")
COUPON_LOOKUP_RE = re.compile(r"(?i)\b(?:find\w*|first\w*|where\w*|get\w*|single\w*|query|lookup\w*|search\w*|"
                              r"fetch\w*|load\w*|select)\s*\(")
COUPON_VALUE_RE = re.compile(r"(?i)percent|value|amount|discount|off|rate|cents|reduction")
# evidence that the promotion's own conditions are read: the validity window, an active / status flag, or a model
# method / scope / validator that checks them
COUPON_WINDOW_RE = re.compile(r"(?i)expir|valid_?(?:until|to|from|through|thru)|(?:starts?|ends?|begins?)_?(?:at|on|date|"
                              r"s_?at)|(?:start|end)_?(?:date|time)|not_?(?:before|after)|until|date_?(?:from|to)|"
                              r"is_?valid\w*\s*\(|isRedeemable|redeemable\w*\s*\(|canBeUsed|can_?be_?used|"
                              r"canApply|can_?apply|isApplicable|applicable\w*\s*\(|is_?usable|isExpired|is_?expired|"
                              r"->(?:valid|active|current|available|usable)\s*\(|\.(?:valid|active|current|available|"
                              r"usable)\s*\(\s*\)|(?:validate|check|ensure|assert|verify)\w*(?:coupon|voucher|promo|promotion|discount|code)\w*\s*\(|"
                              r"(?:coupon|voucher|promo|promotion)\w*\s*(?:\.|->)\s*(?:validate|check|ensure|assert)\w*\s*\(|"
                              r"assert\w*(?:valid|usable|redeemable)\w*\s*\(|"
                              r"ensure\w*(?:valid|usable|redeemable)\w*\s*\(")


def coupon_unchecked(code: str, m: str, lang: str, fns) -> list[dict]:
    """A coupon / voucher / promotion looked up by its code and its value applied to an amount, in a function that
    never reads the promotion's validity window (expiry / start date) nor calls a validity method / scope on it:
    expired or not-yet-started codes keep discounting. A coupon handed in as a parameter (loaded and checked by the
    caller) is not judged."""
    cs = mask(code, lang, strings=False)  # strings kept: `where('expires_at', '>', now())`
    out = []
    for a, b in fns:
        fn_m, fn_c = m[a:b], cs[a:b]
        for vm in COUPON_VAR_RE.finditer(fn_m):
            cv = vm.group(1)
            rhs = fn_c[vm.end():fn_c.find(";", vm.end()) if ";" in fn_c[vm.end():] else len(fn_c)][:400]
            if not COUPON_LOOKUP_RE.search(rhs) or not re.search(r"(?i)code", rhs):
                continue
            if "(" not in rhs or re.match(r"\s*['\"]", rhs):
                continue
            applied = None
            acc = re.compile(r"(?<![\w$])" + re.escape(cv) + r"\s*(?:\?\.|!\.|\.|->|\?->)\s*(\w+)|(?<![\w$])" +
                             re.escape(cv) + r"\s*\[\s*['\"](\w+)['\"]\s*\]")
            for am in acc.finditer(fn_m, vm.end()):
                fld = am.group(1) or am.group(2)
                if not COUPON_VALUE_RE.search(fld) or re.search(r"(?i)min|max|limit|code|id$|type", fld):
                    continue
                ls = fn_m.rfind("\n", 0, am.start()) + 1
                le = fn_m.find("\n", am.end())
                line = fn_m[ls:le if le >= 0 else len(fn_m)]
                if re.search(r"[*/]|[^=!<>]-|\+(?!\+)|\bmin\s*\(|Math\.|round|=\s*$", line) or \
                        re.search(r"(?i)discount\w*['\"]?\s*(?:=>|:|=(?![=>]))", line) or "?" in line:
                    applied = am
                    break
            if applied is None:
                continue
            if COUPON_WINDOW_RE.search(fn_c):
                continue
            out.append(_f("CLIENT_DISCOUNT_UNBOUNDED", line_at(code, a + applied.start()), lang,
                          source=f"{cv} looked up by the code from the request",
                          guard="promotion validity (expiry / start date, active, minimum, eligibility) never checked",
                          sink="discount applied to the order / cart total",
                          reason="Expired, disabled or ineligible codes keep giving money away, and a leaked code "
                                 "cannot be revoked. Check active, starts_at <= now < expires_at, usage limit, minimum "
                                 "subtotal and eligibility (in the query or a model method) before computing the "
                                 "discount.", conf=0.45))
            break
    return out


# ------------------------------------------------------------------ entry point

# ------------------------------------------------------------------ BALANCE_LOST_UPDATE (ORM / object form)

ORM_BAL = r"\w*(?:[Bb]alance|[Cc]redits?|[Pp]oints|[Ww]allet|[Ss]tock|[Rr]emaining)\w*"
ORM_WRITE_RES = [
    # prisma / sequelize data object: `balanceCents: card.balanceCents - amountCents`
    re.compile(r"(?P<f>" + ORM_BAL + r")\s*:\s*(?P<o>[A-Za-z_$][\w$]*(?:\.[\w$]+)*)\.(?P=f)\s*[-+]"),
    # assignment: `card.Balance -= x`, `$card->balance = $card->balance - $x`
    re.compile(r"(?P<o>\$?[A-Za-z_][\w$]*(?:(?:\.|->)\w+)*?)(?:\.|->)(?P<f>" + ORM_BAL + r")\s*(?:-=|\+=|="
               r"(?![=>])\s*\$?[\w$]+(?:(?:\.|->)\w+)*?(?:\.|->)(?P=f)\s*[-+])"),
    # setter: `$card->setBalance($card->getBalance() - $x)`
    re.compile(r"(?P<o>\$?[A-Za-z_]\w*)\s*->\s*set(?P<f>" + ORM_BAL + r")\s*\(\s*\$?\w+\s*->\s*get(?P=f)\s*\(\s*\)"
               r"\s*[-+]"),
]


def balance_object_update(code: str, m: str, lang: str, fns) -> list[dict]:
    """Read, check, write back on an object field: `if (card.balance < x) throw; card.balance = card.balance - x`."""
    if RACE_GUARD_RE.search(code):
        return []
    out = []
    for a, b in fns:
        fn = m[a:b]
        for rx in ORM_WRITE_RES:
            for mm in rx.finditer(fn):
                obj, field = mm.group("o").split("->")[-1].split(".")[-1], mm.group("f")
                getter = rf"(?:\.|->)\s*(?:get)?{re.escape(field)}\b(?:\s*\(\s*\))?"
                check = re.search(rf"\$?{re.escape(obj)}{getter}\s*(?:<|>|<=|>=)(?!=)|(?:<|>|<=|>=)\s*\$?"
                                  rf"{re.escape(obj)}{getter}", fn[:mm.start()])
                atomic = rf"(?i){re.escape(field)}['\"]?\s*:\s*\{{\s*(?:de|in)crement|(?:de|in)crement\w*\s*\(\s*['\"]" \
                         rf"{re.escape(field)}"
                if not check or re.search(atomic, code[a:b]):
                    continue
                # the entity carries a concurrency token in its own file (`[Timestamp] RowVersion` on CreditAccount):
                # the second writer fails instead of overwriting
                from .projectdefs import field_has_token
                if field_has_token(getattr(_STATE, "path", None), field, obj):
                    continue
                line = line_at(code, a + mm.start())
                out.append(_f("BALANCE_LOST_UPDATE", line, lang,
                              source=f"{obj}.{field} read and checked, then written back as a value",
                              guard="no transaction / row lock, no atomic decrement, no condition on the old value",
                              sink=f"{obj}.{field} overwritten",
                              reason="Two concurrent requests pass the same check and both write their own result: "
                                     "the balance is spent twice. Decrement atomically with the check in the WHERE "
                                     "(updateMany where balance >= x, decrement) or lock the row in a transaction.",
                              conf=0.5))
                return out
    return out


# ------------------------------------------------------------------ PAID_CALL_UNCAPPED (per request)

PAID_SDK_FILE_RE = re.compile(r"(?i)openai|anthropic|@google/(?:genai|generative-ai)|mistral|cohere|groq|twilio|"
                              r"vonage|nexmo|plivo|messagebird|sinch")
PAID_SDK_CALL_RE = re.compile(r"(?:\.|->)\s*(?:chat\s*(?:\.|->)\s*)?(?:completions|messages|responses)\s*(?:\.|->)\s*"
                              r"create\w*\s*\(|(?:\.|->)\s*generateContent\w*\s*\(|(?:\.|->)\s*CompleteChat\w*\s*\(|"
                              r"(?:\.|->)\s*CreateChatCompletion\w*\s*\(|(?:\.|->)\s*sendSms\w*\s*\(|\bMessageResource\s*\.\s*Create\w*\s*\(|"
                              r"(?:\.|->)\s*SendMessage\w*\s*\(")
REQUEST_RE = re.compile(r"(?i)\$_(?:POST|GET|REQUEST)\b|php://input|\breq\s*\.\s*(?:body|query|params)|"
                        r"@(?:Post|Get|Put|Body)\s*\(|\[Http(?:Post|Get|Put)|\bMap(?:Post|Get)\s*\(|"
                        r"\bRequest\s+\$request|\bexport\s+(?:async\s+)?function\s+(?:POST|GET|PUT)\b|"
                        r"\b(?:router|app)\s*\.\s*(?:post|get|put)\s*\(")
FILE_LIMIT_RE = re.compile(r"(?i)rate.?limit|throttl|quota|captcha|turnstile|recaptcha|hcaptcha|cooldown|budget|"
                           r"usage\w*\s*(?:\.|->)\s*(?:check|assert|consume|record|increment|track|charge)|"
                           r"RateLimiter|EnableRateLimiting|limiter")


# an app's own wrapper of a paid LLM / SMS provider: `_llm.CompleteAsync(`, `llm.complete(`, `$this->sms->send(`
# case-sensitive inside words: `enrollment` contains "llm" (a real-repo `EnrollmentCodes` false positive)
WRAP_RECV_RE = re.compile(r"(?:^|[.>$\s_])(?:(?i:openai|anthropic|gpt|twilio|textMessages?)|"
                          r"\w*(?:(?<![a-z])(?i:llm|sms)|Llm|Sms|LLM|SMS)(?![a-z])\w*)\s*(?:\?\.|\.|->)\s*$")
WRAP_METH_RE = re.compile(r"(?i)^(?:complete\w*|chat\w*|generate\w*|send\w*|summari[sz]e\w*|ask\w*)$")


def _wrapper_call(m: str):
    for mm in _calls(m):
        if WRAP_RECV_RE.search(mm.group("recv")) and WRAP_METH_RE.match(mm.group("meth")):
            return mm
    return None


def _stored_result_reused(m: str, call_start: int) -> bool:
    """The paid result is saved on a record and an earlier branch returns the saved one:
    `if (ticket.Summary is not null && ...) return ...; var c = await _llm.CompleteAsync(...); ticket.Summary = c.Text`."""
    vm = re.search(r"(?:var|const|let|\$)\s*(\w+)\s*=\s*(?:await\s+)?[^;=]*$", m[m.rfind("\n", 0, call_start) + 1:call_start])
    if not vm:
        return False
    var = vm.group(1)
    for am in re.finditer(rf"(\$?\w+(?:\.|->)\w+)\s*=(?![=>])[^;\n]*\$?\b{re.escape(var)}\b", m[call_start:]):
        target = am.group(1)
        before = m[:call_start]
        if re.search(rf"\bif\b[^\n]*{re.escape(target)}[^\n]*(?:\n[^\n]*){{0,2}}\breturn\b", before):
            return True
    return False


def paid_per_request(code: str, m: str, lang: str) -> list[dict]:
    if not REQUEST_RE.search(code) or FILE_LIMIT_RE.search(m):
        return []
    mm = PAID_SDK_CALL_RE.search(m) if PAID_SDK_FILE_RE.search(code) else None
    if not mm:
        mm = _wrapper_call(m)
        if not mm or re.search(CACHE_USE, m) or _stored_result_reused(m, mm.start()):
            return []
    return [_f("PAID_CALL_UNCAPPED", line_at(code, mm.start()), lang,
               source=f"paid SDK call {short(' '.join(mm.group(0).split()), 50)} on every request",
               guard="no rate limit, quota, budget or captcha in the file",
               sink="per-call billing (LLM tokens / SMS)",
               reason="Every request is billed and nothing bounds how many a caller can make: a script runs up the "
                      "invoice. Add a per-user / per-IP rate limit or a usage quota before the call.", conf=0.45)]


# ------------------------------------------------------------------ MONEY_FLOAT (parse / truncate)

PARSE_FLOAT_RE = re.compile(r"\b(?:parseFloat|Number\.parseFloat|floatval|double\.Parse|Convert\.ToDouble|"
                            r"double\.TryParse)\s*\(\s*(?P<arg>[^(),]+)")
FLOOR_CENTS_RE = re.compile(r"\b(?:Math\.(?:floor|trunc)|floor|intdiv|\(int\))\s*\(\s*(?P<arg>[^()]+?)\s*\*\s*100\b|"
                            r"\(int\)\s*\(?\s*(?P<arg2>\$[\w>\-\[\]']+)\s*\*\s*100\b")


def money_parse_float(code: str, m: str, lang: str) -> list[dict]:
    out, seen = [], set()
    for rx, how in ((PARSE_FLOAT_RE, "parsed as a float"), (FLOOR_CENTS_RE, "truncated to cents (x100 then floor)")):
        for mm in rx.finditer(m):
            arg = mm.group("arg") or mm.groupdict().get("arg2") or ""
            last = re.findall(r"[A-Za-z_]\w*", arg)
            if not last or not is_money_name(last[-1]):
                continue
            line = line_at(code, mm.start())
            if line in seen:
                continue
            seen.add(line)
            out.append(_f("MONEY_FLOAT", line, lang, source=f"money value {short(arg.strip(), 40)} {how}",
                          guard="binary floating point: 19.99 * 100 = 1998.9999..., floor drops a cent",
                          sink="amounts charged / invoiced",
                          reason="Keep money in integer cents or a decimal type end to end; convert a decimal "
                                 "string with a decimal library or Math.round, never parseFloat + floor."))
    return out


# ------------------------------------------------------------------ REFUND_UNBOUNDED

# any method naming the refund (`RefundAsync`, `IssueRefundAsync`, `processRefund`, `refunds.create`), not a read
REFUND_CALL_RE = re.compile(r"(?:\.|->|::)\s*(?P<meth>(?!(?i:get|find|list|load|fetch|count|sum|calc|compute|can|is|has|"
                            r"show|format|map|to)[A-Z_]|(?i:refundable))\w*[Rr]efund\w*|refunds\s*(?:\.|->)\s*create\w*)\s*\(")
FROM_REQ_RE = re.compile(r"(?i)\$request\b|\$_(?:POST|GET|REQUEST)|\breq\s*\.\s*(?:body|query)|\bbody\s*[.\[]|"
                         r"\$data\s*\[|\$payload\s*\[|->(?:input|get|request->get|toArray)\s*\(|\bjson\s*\(|"
                         r"\[FromBody\]|\bdto\b|\binput\s*\.|\bparsed\w*\s*\.\s*data")


def _bounded_in_helper(m: str, lang: str, before: str, v: str) -> bool:
    """The amount is handed, before the refund, to a function of the same file that compares the matching parameter
    (`$refund = $this->reserveRefund($id, $amountCents)` where reserveRefund checks `$amountCents > captured -
    refunded` under a lock)."""
    from .projectdefs import declarations
    if "." in v:
        return False
    for cm in re.finditer(r"(?<![\w$])([A-Za-z_]\w*)\s*\(", before):
        name = cm.group(1)
        if name in ("if", "for", "foreach", "while", "switch", "catch", "function", "fn", "return", "await"):
            continue
        close = _call_args(before, cm.end() - 1)
        args = [x.strip().lstrip("$") for x in _top_args(before[cm.end():close - 1])]
        if v.lstrip("$") not in args:
            continue
        idx = args.index(v.lstrip("$"))
        for params, body in declarations(m, lang, name):
            ps = _top_args(params)
            if idx >= len(ps) or not body:
                continue
            pn = re.findall(r"\$?[A-Za-z_]\w*", ps[idx].split("=")[0].split(":")[0])
            if not pn:
                continue
            pv = re.escape(pn[-1])
            if re.search(rf"(?<![\w$]){pv}\s*(?:>|>=|<|<=)(?!=)|(?:>|>=|<|<=)\s*{pv}\b|"
                         rf"\b(?:min|Math\.min|Math\.Min)\s*\([^;]*{pv}", body):
                return True
    return False


REFUND_STATE_TOKENS = {"refunded", "refunds", "remaining", "refundable", "available", "balance", "left", "net",
                       "outstanding", "remainder"}


def _captured_only_bound(fn: str, vr: str) -> str:
    """Every upper bound on the refund amount reads the payment's total alone (`amount > charge.Amount`) while the
    function records the refund (a refunded accumulator / refund row): repeated partial refunds drain past the total.
    A lower bound (`amount <= 0`) alone is no bound either."""
    plain = fn.replace("=>", "  ").replace("->", "..")
    uppers = []
    for um in re.finditer(rf"{vr}\s*(>=?)(?!=)\s*([^;)|&\n]+)|([\w$.\[\]()]+(?:\s*-\s*[\w$.\[\]()]+)?)\s*(<=?)\s*{vr}\b", plain):
        other = um.group(2) if um.group(1) else um.group(3)
        if other and not re.fullmatch(r"\s*-?\d[\d._]*[mMdDfFlL]?\s*", other):
            uppers.append(other)
    if re.search(rf"\b(?:min|Math\.min|Math\.Min|clamp)\s*\([^;]*{vr}|\bmax\s*:|'max:|\.max\s*\(|refundable\w*\s*(?:<|>)|"
                 rf"LessThanOrEqual", plain):
        return ""
    if not uppers:
        return "lower" if re.search(rf"{vr}\s*(?:<=?|>=?)(?!=)\s*0|\b0m?\s*(?:<=?|>=?)\s*{vr}", plain) else ""
    resolved = []
    for o in uppers:  # one hop: `var maxRefund = p.Amount - p.RefundedAmount; if (amount > maxRefund)`
        o = o.strip().rstrip(")")
        am = re.search(rf"(?<![\w$.]){re.escape(o)}\s*=(?![=>])\s*([^;\n]+)", plain) if re.fullmatch(r"\$?\w+", o) else None
        resolved.append(o + " " + (am.group(1) if am else ""))
    if any("-" in o or _tokens(o) & REFUND_STATE_TOKENS for o in resolved):
        return ""
    return "captured" if (re.search(r"(?i)refunded\w*\s*(?:\+=|=)|Refunds?\s*\.\s*(?:Add|create|insert)|refunds?\s*(?:\.|->)\s*"
                          r"(?:add|create|insert)|refund_?records?|RefundRecord", fn)) else ""


def _param_bounded(body: str, p: str) -> bool:
    """`p` gets an upper bound by the remaining balance in `body`: compared with an expression that subtracts or names
    refunded / remaining / refundable state (one hop through a local), or clamped with min()."""
    plain = body.replace("=>", "  ").replace("->", "..")
    pr = re.escape(p)
    if re.search(rf"\b(?:min|Math\.min|Math\.Min)\s*\([^;]*(?<![\w$]){pr}\b", plain):
        return True
    for um in re.finditer(rf"(?<![\w$.]){pr}\s*(>=?)(?!=)\s*([^;)|&\n]+)|([\w$.\[\]()]+(?:\s*-\s*[\w$.\[\]()]+)?)\s*(<=?)\s*"
                          rf"(?<![\w$.]){pr}\b", plain):
        o = (um.group(2) if um.group(1) else um.group(3) or "").strip().rstrip(")")
        if not o or re.fullmatch(r"-?\d[\d._]*[mMdDfFlL]?", o):
            continue
        am = re.search(rf"(?<![\w$.]){re.escape(o)}\s*=(?![=>])\s*([^;\n]+)", plain) \
            if re.fullmatch(r"\$?\w+", o) else None
        o2 = o + " " + (am.group(1) if am else "")
        if "-" in o2 or _tokens(o2) & REFUND_STATE_TOKENS:
            return True
    return False


def _receiver_files(recv: str, lang: str, m: str):
    """Project files that can hold the receiver's implementation: the C# / PHP declared type of the field / parameter
    (the class itself or a class implementing that interface), or the Node module the receiver was required /
    imported from. None: the receiver's type is not visible."""
    from .projectdefs import sources
    srcs = sources(getattr(_STATE, "path", None))
    if not srcs:
        return None
    r = re.findall(r"\$?[A-Za-z_]\w*", recv)
    r = r[-1].lstrip("$") if r else ""
    if not r or r in {"this", "self"}:
        return None
    if lang == "nodejs":
        mm = re.search(rf"\b{re.escape(r)}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]|import\s+\*?\s*(?:as\s+)?{re.escape(r)}\s+"
                       rf"from\s+['\"]([^'\"]+)['\"]", m)
        if not mm:
            return None
        stem = Path(mm.group(1) or mm.group(2)).stem.lower()
        return [t for p, plang, t in srcs if plang == lang and Path(p).stem.lower() == stem]
    tm = re.search(rf"([A-Z][\w\\]*)(?:<[^<>]*>)?\??\s+\$?{re.escape(r)}\b\s*[;=,)]", m)
    if not tm:
        return None
    typ = tm.group(1).split("\\")[-1]
    impl = re.compile(rf"\b(?:class|interface)\s+{re.escape(typ)}\b|\bclass\s+\w+[^{{;]*(?::|implements)[^{{;]*\b"
                      rf"{re.escape(typ)}\b")
    return [t for p, plang, t in srcs if plang == lang and impl.search(t)]


def _callee_verdict(meth: str, args: str, v: str, lang: str, m: str, recv: str = "", cs: str = ""):
    """The refund method's own declaration (this file or, through the project walk, the implementing class in another
    file): True when the body that receives the request amount bounds it by the refundable balance, False when every
    body found takes it without such a bound, None when no body is visible (judge the call site alone)."""
    from .projectdefs import declarations
    name = meth.split(".")[-1].split("->")[-1].strip()
    if not re.fullmatch(r"\w+", name):
        return None
    parts = [x.strip() for x in _top_args(args[1:-1] if args.startswith("(") else args)]
    try:
        idx = next(i for i, x in enumerate(parts) if re.sub(r"^\(\w+\)\s*", "", x) == v or x.endswith(v))
    except StopIteration:
        return None
    seen = False
    # same-file declarations only clear the call (a bound found there); a verdict of "unbounded" needs the receiver's
    # own implementation, resolved through its declared type / module
    decls = [(pp, bb, False) for pp, bb in declarations(m, lang, name)]
    files = _receiver_files(recv, lang, cs or m) if recv else None
    for t in files or []:
        decls += [(pp, bb, True) for pp, bb in declarations(t, lang, name)]
    for params, body, resolved in decls:
        if not body:
            continue  # interface member
        ps = _top_args(params)
        if idx >= len(ps):
            continue
        pn = re.findall(r"\$?[A-Za-z_]\w*", ps[idx].split("=")[0].split(":")[0])
        if not pn:
            continue
        if _param_bounded(body, pn[-1]):
            return True
        seen = seen or resolved
    return False if seen else None


def refund_unbounded(code: str, m: str, lang: str, fns) -> list[dict]:
    from .projectdefs import declarations
    out = []
    kept = mask(code, lang, strings=False)  # module paths of require / import are strings
    for a, b in fns:
        fn = m[a:b]
        for mm in REFUND_CALL_RE.finditer(fn):
            args = fn[mm.end() - 1:_call_args(fn, mm.end() - 1)]
            # a local (`$amountCents = (int) $request->...`) or a request member passed straight in (`request.Amount`)
            for v in dict.fromkeys(re.findall(r"(?:\b(?:request|req\.body|body|dto|input|cmd|command)\s*\.\s*)?"
                                              r"\$?[A-Za-z_]\w*", args)):
                leaf = re.split(r"\.\s*", v)[-1]
                if not re.search(r"(?i)amount|cents|sum|value", leaf) or not is_money_name(leaf):
                    continue
                vr = re.escape(v)
                if "." not in v:
                    src = re.search(rf"(?m)^.*{vr}\s*=(?![=>]).*$", fn[:mm.start()])
                    if not src or not FROM_REQ_RE.search(src.group(0)):
                        continue
                bounded = re.search(rf"{vr}\s*(?:>|>=|<|<=)(?!=)|(?:>|>=|<|<=)\s*{vr}\b|\b(?:min|max|Math\.min|"
                                    rf"Math\.Min|clamp)\s*\([^;]*{vr}|\bmax\s*:|'max:|\.max\s*\(|"
                                    rf"refundable\w*\s*(?:<|>)|LessThanOrEqual", fn)
                k = mm.start()
                while k > 0 and (fn[k - 1].isalnum() or fn[k - 1] in "_$.>-?"):
                    k -= 1
                callee = _callee_verdict(mm.group("meth"), args, v, lang, m, fn[k:mm.start()], kept)
                if callee is True:
                    continue  # the service it calls bounds that parameter by the refundable balance
                if callee is None and mm.group("meth") != "refund" and not mm.group("meth").startswith("refunds") \
                        and any(bb for _, bb in declarations(m, lang, mm.group("meth"))):
                    continue  # a same-file helper (`reserveRefund`, `recordRefund`): judged at its own refund call
                captured_only = bounded and _captured_only_bound(fn, vr)
                if callee is None and ((bounded and not captured_only) or
                                       _bounded_in_helper(m, lang, fn[:mm.start()], v)):
                    continue
                if callee is False:
                    out.append(_f("REFUND_UNBOUNDED", line_at(code, a + mm.start()), lang,
                                  source=f"refund amount {v} from the request, passed to {mm.group('meth')}",
                                  guard=f"{mm.group('meth')} does not compare it with captured - already refunded",
                                  sink="refund call to the gateway / ledger",
                                  reason="The request amount reaches the refund unchecked: the method it is handed to "
                                         "records it without bounding it by the remaining refundable balance. Check "
                                         "0 < amount <= captured - refunded in that method, under the same lock.",
                                  conf=0.5))
                    break
                if captured_only:
                    out.append(_f("REFUND_UNBOUNDED", line_at(code, a + mm.start()), lang,
                                  source=f"refund amount {v} from the request",
                                  guard="bounded by the captured amount only: earlier refunds not subtracted"
                                        if captured_only == "captured" else
                                        "only checked to be positive: no bound by captured - already refunded",
                                  sink="refund call to the gateway / ledger",
                                  reason="Each partial refund passes the check on its own, so repeated refunds pay out "
                                         "more than was captured. Compare with captured - already refunded, inside the "
                                         "same lock / transaction as the refund record.", conf=0.45))
                    break
                out.append(_f("REFUND_UNBOUNDED", line_at(code, a + mm.start()), lang,
                              source=f"refund amount {v} from the request",
                              guard="not compared with the captured amount minus earlier refunds",
                              sink="refund call to the gateway / ledger",
                              reason="A refund larger than what was captured (or repeated partial refunds) pays out "
                                     "money that never came in. Check amount <= captured - already refunded, inside "
                                     "the same lock / transaction as the refund record.", conf=0.5))
                break
    return out


# ------------------------------------------------------------------ CLIENT_BILLING_TERM

BILLING_TERM_RE = re.compile(r"(?i)['\"]?(?P<name>\$?\w*(?:trial_?(?:days|period\w*|months|length|end\w*)|"
                             r"tax_?rate\w*|vat_?rate\w*|tax_?bps|tax_?percent\w*|free_?(?:days|months))\w*)['\"]?")


def client_billing_term(code: str, m: str, lang: str, fns) -> list[dict]:
    out, seen = [], set()
    for a, b in fns:
        fn_c = code[a:b]
        off = 0
        for stmt in re.split(r"(?<=;)", fn_c):  # a statement may span lines (`$x = cond\n ? 0\n : $data['t']`)
            st_off, off = off, off + len(stmt)
            if not FROM_REQ_RE.search(stmt) or not re.search(r"=(?![=>])|(?:const|let|var)\s*\{", stmt):
                continue
            for mm in BILLING_TERM_RE.finditer(stmt):
                ln_s = stmt.rfind("\n", 0, mm.start()) + 1
                ln_e = stmt.find("\n", mm.end())
                if not FROM_REQ_RE.search(stmt[ln_s:ln_e if ln_e >= 0 else len(stmt)]):
                    continue
                name = mm.group("name")
                if re.fullmatch(r"(?i)\$?(?:request|data|body|payload)", name):
                    continue
                # read straight from the request (`$data['trial_days']`, `req.body.taxRate`, `{ taxRateBps } =
                # parsed.data`), not a server table indexed by a request key (`$plans[$data['plan']]['trial_days']`,
                # `TAX_BPS[input.region]`)
                bare = re.escape(name.strip("$'\""))
                direct = re.search(rf"(?i)(?:\$(?:data|payload|validated|input)|\$request(?:->(?:input|get|query|post|"
                                   rf"json))?|\breq\s*\.\s*(?:body|query)|\bbody|\bdto|\binput|\bparsed\w*\s*\.\s*data)"
                                   rf"\s*(?:\[\s*['\"]|\.|\(\s*['\"]|->)\s*{bare}\b", stmt) or \
                    re.search(rf"\{{[^{{}}]*\b{bare}\b[^{{}}]*\}}\s*=\s*[^;]*?(?:parsed\w*\s*\.\s*data|req\s*\.\s*body|"
                              rf"\bbody\b|json\s*\(|\$request)", stmt)
                if not direct:
                    continue
                trial = "trial" in name.lower() or "free" in name.lower()
                if trial and re.search(rf"(?is){re.escape(name.strip('$'))}['\"]?\s*=>\s*\[[^\]]*max:|"
                                       rf"{re.escape(name.strip('$'))}\w*\s*:\s*z\.[^,\n]*\.max\(|"
                                       rf"min\s*\([^;]*{re.escape(name)}|{re.escape(name)}\s*<=?\s*\d|"
                                       rf"\d\s*>=?\s*{re.escape(name)}|"
                                       # rejected above a limit: `TrialDays is < 1 or > 365`, `$t > 90`
                                       rf"{re.escape(name.strip('$'))}\s*(?:is\s+[^;{{]*?)?>=?\s*[1-9]\d*", code):
                    continue
                line = line_at(code, a + st_off + mm.start())
                if line in seen:
                    continue
                seen.add(line)
                what = "trial length" if trial else "tax rate"
                out.append(_f("CLIENT_BILLING_TERM", line, lang, source=f"{what} {name.strip(chr(39) + chr(34))} "
                              f"taken from the request", guard="no server-side value" + (" or upper bound" if trial
                                                                                          else ""),
                              sink="subscription / charge terms",
                              reason=("A client can ask for a 3650-day trial: take the trial length from the plan, "
                                      "or cap it." if trial else
                                      "The client chooses its own tax: compute the rate on the server from the "
                                      "billing address (tax service / table), never from the request."), conf=0.5))
                break
    return out


# ------------------------------------------------------------------ CURRENCY_MINOR_UNITS

TIMES_100_RE = re.compile(r"\*\s*100(?:\.0*)?m?\b(?!\s*\))|\*\s*100\s*\)|bcmul\s*\([^;]*['\"]100['\"]")
# a supported-currency list that includes JPY is not handling (it is the bug's setting); handling is a
# zero-decimal table, the currency's exponent or a money library
ZERO_DEC_RE = re.compile(r"(?i)zero.?decimal|minor.?unit|exponent|fraction_?digits|subunit|"
                         r"decimal_?places|currency\w*\s*(?:\.|->)\s*(?:decimals|digits|precision)|"
                         r"getDefaultFractionDigits|Money::of|brick\\\\money|moneyphp|dinero|currency\.js")
DYN_CURRENCY_RE = re.compile(r"(?i)['\"]?currency['\"]?\s*(?:=>|:|=)(?!=)\s*(?!['\"])\$?[A-Za-z_][\w>\-.()\[\]'\"]*")


def currency_minor_units(code: str, m: str, lang: str, fns) -> list[dict]:
    if ZERO_DEC_RE.search(mask(code, lang, strings=False)) or not DYN_CURRENCY_RE.search(code):
        return []
    # the operand itself is a money value (`fixedAmount * 100`, `bcmul($amount, '100')`), not a ratio
    # (`(a - b) / b * 100` is a percentage)
    mm = None
    if _ast() is not None:
        hit = _times_100_ast(code, lang)
        if hit is None:
            return []
        return [_minor_units_finding(line_at(code, hit), lang)]
    for x in TIMES_100_RE.finditer(code):
        if x.group(0).startswith("bcmul"):
            opnd = re.match(r"bcmul\s*\(\s*([^,]+)", x.group(0)).group(1)
        else:
            opnd = re.search(r"([\w$\]\)>.\-]*)\s*$", code[max(0, x.start() - 60):x.start()]).group(1)
        toks = re.findall(r"[A-Za-z_]\w*", opnd)
        if opnd and not opnd.endswith(")") and toks and is_money_name(toks[-1]):
            mm = x
            break
    if not mm:
        return []
    return [_minor_units_finding(line_at(code, mm.start()), lang)]


def _times_100_ast(code: str, lang: str):
    """Position of the first `money * 100` in code (not in a comment or a string; `100M` / `100.0` count), or of a
    `bcmul($amount, '100')`."""
    hits = []
    for n in _ast().binaries("*"):
        if _ast().num(n.child_by_field_name("right")) != 100:
            continue
        left = _ast().rightmost(n.child_by_field_name("left"))
        while left is not None and left.type in ("cast_expression", "unary_op_expression") and left.named_children:
            left = left.named_children[-1]  # `(float) $amount * 100`
        if left is None or left.type not in OPERAND_TYPES:
            continue  # `(a - b) / b * 100` is a percentage, `Number(x) * 100` a conversion
        names = _ast().code_names(left)
        if names and is_money_name(names[-1]):
            hits.append(_ast().c(n.child_by_field_name("operator").start_byte))
    kept = mask(code, lang, strings=False)
    for x in re.finditer(r"bcmul\s*\([^;]*['\"]100['\"]", kept):
        toks = re.findall(r"[A-Za-z_]\w*", re.match(r"bcmul\s*\(\s*([^,]+)", x.group(0)).group(1))
        if toks and is_money_name(toks[-1]):
            hits.append(x.start())
    return min(hits) if hits else None


def _minor_units_finding(line: int, lang: str) -> dict:
    return _f("CURRENCY_MINOR_UNITS", line, lang,
               source="amount times 100 with a currency that changes per record",
               guard="no zero-decimal currency handling (JPY, KRW: 1 unit = 1, not 100)",
               sink="gateway amount in minor units",
               reason="For zero-decimal currencies this charges 100x. Convert with the currency's minor-unit "
                      "exponent (a table or a money library), not a fixed 100.", conf=0.45)


# ------------------------------------------------------------------ PAYMENT_STATUS_UNCHECKED

FETCH_VAR_RE = re.compile(r"(?:const|let|var|\$)\s*(?P<v>[A-Za-z_]\w*)\s*=\s*(?:await\s+)?[\w$.>\-]*?"
                          r"(?:sessions|paymentIntents|payment_intents|charges|orders|PaymentIntent|Session|Order)"
                          r"\s*(?:\.|->|::)\s*(?:retrieve|get|find|capture)\w*\s*\(")
PROVIDER_RECV_RE = re.compile(r"(?i)stripe|paypal|mercadopago|mollie|razorpay|square|adyen|braintree|checkout\s*\.|"
                              r"gateway|provider|psp|PaymentIntent::|Session::|\\Stripe\\")
PAID_WRITE_RE = re.compile(r"(?i)status['\"]?\s*(?:=>|:|=)(?![=>])\s*['\"](?:paid|completed|succeeded|confirmed)['\"]|"
                           r"\bmark\w*paid\w*\s*\(|\bpaid_?at['\"]?\s*(?:=>|:|=)(?![=>])")


def payment_status_unchecked(code: str, m: str, lang: str, fns) -> list[dict]:
    out = []
    for a, b in fns:
        fn = code[a:b]
        # the provider's object, not the app's own order row (`prisma.printOrder.findUnique`)
        fv = next((x for x in FETCH_VAR_RE.finditer(fn) if PROVIDER_RECV_RE.search(x.group(0))), None)
        if not fv:
            continue
        v = re.escape(fv.group("v"))
        w = PAID_WRITE_RE.search(fn, fv.end())
        if not w:
            continue
        checked = re.search(rf"\$?{v}\s*(?:\.|->|\[)\s*['\"]?(?:payment_?status|status|paid|amount_?received|"
                            rf"PaymentStatus|Status)\b", fn)
        if checked:
            continue
        out.append(_f("PAYMENT_STATUS_UNCHECKED", line_at(code, a + w.start()), lang,
                      source=f"provider object {fv.group('v')} fetched", guard="its payment status is never read",
                      sink="order marked paid",
                      reason="Retrieving the session / payment proves it exists, not that it was paid: an abandoned "
                             "or failed checkout marks the order paid. Check payment_status == 'paid' (and the "
                             "amount) before fulfilling.", conf=0.55))
    return out


# ------------------------------------------------------------------ WEBHOOK_REPLAY_CREDIT

WEBHOOK_FILE_RE = re.compile(r"(?i)webhook|notification|callback|ipn")
CREDIT_RE = re.compile(r"(?P<f>" + ORM_BAL + r")\s*\+=|(?P<f2>" + ORM_BAL + r")\s*\+\s*[\w$.>\-]+|"
                       r"(?:increment|Increment)\w*\s*\(\s*['\"]" + ORM_BAL + r"|" + ORM_BAL +
                       r"['\"]?\s*:\s*\{\s*increment")
# checks only, on code with strings blanked (a log line "already credited" is not a check)
DEDUPE_RE = re.compile(r"(?i)\balready\w*\s*(?:\(|[!=]=|is\b)|\bidempot|duplicate|dedup|\bunique|"
                       r"\.status\s*(?:[!=]==?|is\b)|\bstatus\b\s*[!=]==?|\bstate\s*[!=]==?|"
                       r"(?:completed|processed|credited|paid|applied|handled|consumed)\w*\s*(?:[!=]==?|is)\s*(?:not\s+)?"
                       r"null|\bis_?(?:processed|credited|applied)\b|[!=]==?\s*0\b|\bevent_?id\b|EventId|"
                       r"PspReference\s*(?:[!=]=|is\s+not|is\s+null)|exists\s*\(|\bAny(?:Async)?\s*\(|firstOrCreate|"
                       r"insertOrIgnore|ON\s+CONFLICT|INSERT\s+IGNORE|upsert")


def webhook_replay_credit(code: str, m: str, lang: str, fns) -> list[dict]:
    if not WEBHOOK_FILE_RE.search(code):
        return []
    out = []
    for a, b in fns:
        fn = code[a:b]
        cm = CREDIT_RE.search(fn)
        if not cm or DEDUPE_RE.search(m[a:b]):
            continue
        out.append(_f("WEBHOOK_REPLAY_CREDIT", line_at(code, a + cm.start()), lang,
                      source="payment notification credits a balance",
                      guard="no check that this event / payment was already applied",
                      sink="stored balance incremented",
                      reason="Providers redeliver notifications (retries, at-least-once): each delivery credits "
                             "again. Record the event / PSP reference with a unique constraint, or flip the top-up "
                             "state conditionally (WHERE status = 'pending'), before crediting.", conf=0.5))
    return out


# ------------------------------------------------------------------ CLIENT_QUANTITY_UNBOUNDED

QTY_PARSE_RE = re.compile(r"(?:const|let|var|\$)\s*(?P<v>\w*(?:qty|quantity|Qty|Quantity|count|units)\w*)\s*=\s*"
                          r"(?:Number|parseInt|parseFloat|\(int\)|\(float\)|intval|floatval|int\.Parse|"
                          r"Convert\.ToInt32|\+)\s*\(?\s*(?P<src>[\w$.\[\]'\">\-]+)")


def client_quantity_unbounded(code: str, m: str, lang: str, fns) -> list[dict]:
    if not REQUEST_RE.search(code) or not re.search(r"(?i)price|cents|amount|total", code):
        return []
    out = []
    for a, b in fns:
        fn = m[a:b]
        for qm in QTY_PARSE_RE.finditer(fn):
            v = re.escape(qm.group("v"))
            lower = re.search(rf"{v}\s*(?:<|<=|>|>=)\s*[01]\b|\b[01]\s*(?:<|<=|>|>=)\s*{v}|isInteger|isSafeInteger|"
                              rf"positive|\bmin\s*:\s*1|Math\.max\s*\(\s*1|max\s*\(\s*1|Range\s*\(\s*1|"
                              rf"{v}\s*(?:<|<=)\s*0|{v}\s*>\s*0", fn)
            if lower:
                continue
            out.append(_f("CLIENT_QUANTITY_UNBOUNDED", line_at(code, a + qm.start()), lang,
                          source=f"quantity {qm.group('v')} parsed from client input",
                          guard="no check that it is a positive integer",
                          sink="order total (price x quantity)",
                          reason="A negative or fractional quantity lowers the total (or pays the customer). "
                                 "Require an integer >= 1 (and a sane maximum) before pricing.", conf=0.5))
            break
    return out


# ------------------------------------------------------------------ REFUND_UNBOUNDED (refunded total incremented)

REFUNDED_INC_RES = [
    re.compile(r"(?i)\b(?P<c>refunded\w*)\s*=\s*(?P=c)\s*\+"),                                    # SQL
    re.compile(r"SetProperty\s*\(\s*\w+\s*=>\s*\w+\.(?P<c>Refunded\w*)\s*,\s*\w+\s*=>\s*\w+\.(?P=c)\s*\+"),  # EF
    re.compile(r"(?i)increment\s*\(\s*['\"](?P<c>refunded\w*)['\"]"),                              # Laravel
    re.compile(r"(?i)\b(?P<c>refunded\w*)['\"]?\s*:\s*\{\s*increment"),                           # Prisma
    re.compile(r"(?i)(?:\.|->)(?P<c>refunded\w*)\s*\+="),                                           # object
]
REFUND_CMP_WORD = r"(?:refund\w*|captured\w*|amount\w*|paid\w*|charged\w*|total\w*|remaining\w*)"
REFUND_CMP_RE = re.compile(rf"(?i){REFUND_CMP_WORD}[^;\n{{}}]*?(?:<=|>=|<|>)[^;\n{{}}]*?{REFUND_CMP_WORD}")


def refunded_increment_unbounded(code: str, m: str, lang: str, fns) -> list[dict]:
    """`UPDATE payments SET refunded_cents = refunded_cents + $1 WHERE id = $2` / `->increment('refunded_cents', $x)`
    with no comparison against the captured amount anywhere in the function."""
    kept = mask(code, lang, strings=False)
    out = []
    for a, b in fns:
        fn = kept[a:b]
        for rx in REFUNDED_INC_RES:
            mm = rx.search(fn)
            if not mm:
                continue
            plain = fn.replace("=>", "  ").replace("->", "  ")
            plain = re.sub(r"<[\w\s,?\[\]]*>", lambda x: " " * len(x.group(0)), plain)  # generics
            if any(not re.search(r"(?:<|>)=?\s*0\b", c.group(0)) for c in REFUND_CMP_RE.finditer(plain)):
                break
            # the remaining balance in a local first: `var left = p.Amount - p.RefundedAmount; if (x > left)`
            if any(re.search(rf"(?<![\w$.]){re.escape(lm.group(1))}\b\s*(?:<=|>=|<|>)|(?:<=|>=|<|>)\s*"
                             rf"{re.escape(lm.group(1))}\b", plain)
                   for lm in re.finditer(r"(?i)(\$?\w+)\s*=(?![=>])[^;\n]*-[^;\n]*refund", plain)):
                break
            out.append(_f("REFUND_UNBOUNDED", line_at(code, a + mm.start()), lang,
                          source=f"refunded total {mm.group('c')} increased",
                          guard="no check that refunded + amount stays within the captured amount",
                          sink="refund ledger / gateway refund",
                          reason="Nothing stops the refunds from adding up past what was paid. Add the condition to "
                                 "the same atomic UPDATE (WHERE refunded + @amount <= captured) and check the affected "
                                 "rows, or compare inside the locked transaction.", conf=0.5))
            break
    return out


# ------------------------------------------------------------------ CURRENCY_MINOR_UNITS (major units as minor)

MINOR_KEY_RE = re.compile(r"(?i)(?<![\w$])['\"]?(?P<k>amount_?minor\w*|minor_?amount\w*|amount_?in_?cents|amount_?cents|"
                          r"unit_?amount)['\"]?\s*(?::|=>|=)(?![=>])\s*(?P<v>[^,;\n]+)")
MAJOR_TOKENS = {"eur", "euro", "euros", "usd", "dollars", "dollar", "gbp", "pounds", "major"}


def major_as_minor(code: str, m: str, lang: str) -> list[dict]:
    out = []
    for mm in MINOR_KEY_RE.finditer(m):
        v = mm.group("v")
        if re.search(r"100|\bmul\w*\s*\(|\*|toMinor|minor|cents|ToCents|to_cents", v, re.I):
            continue
        toks = set()
        for ident in re.findall(r"[A-Za-z_]\w*", v):
            toks |= _tokens(ident)
        if not toks & MAJOR_TOKENS:
            continue
        out.append(_f("CURRENCY_MINOR_UNITS", line_at(code, mm.start()), lang,
                      source=f"{mm.group('k')} set from {short(v.strip(), 40)}",
                      guard="a major-unit amount (euros / dollars) passed where minor units (cents) are expected",
                      sink="gateway amount in minor units",
                      reason="The gateway reads this field in cents: 12.50 EUR becomes 0.12 EUR (or 12 EUR in "
                             "another field). Convert with the currency's minor-unit exponent before sending.",
                      conf=0.5))
    return out


# ------------------------------------------------------------------ CLIENT_QUANTITY_UNBOUNDED (validation rules)

QTY_RULE_PHP_RE = re.compile(r"['\"](?:[\w.*]*\.)?(?:quantity|qty|quantities)['\"]\s*=>\s*(?P<r>\[[^\]\n]*\]|'[^'\n]*'|"
                             r"\"[^\"\n]*\")")
QTY_RULE_ZOD_RE = re.compile(r"\b(?:quantity|qty)\s*:\s*(?P<r>z\s*\.[^,\n]*)")
QTY_LOWER_RE = re.compile(r"(?i)\bmin:|\bgt:|\bgte:|between:|digits_between|\.min\s*\(|\.positive\s*\(|\.gte?\s*\(|"
                          r"\.nonnegative\s*\(|Rule::in|\bin:|\.int\(\)\.min")
QTY_CONTEXT_RE = re.compile(r"(?i)order|cart|checkout|ticket|booking|purchase|basket|invoice|price")


def quantity_rule_unbounded(code: str, m: str, lang: str) -> list[dict]:
    if not QTY_CONTEXT_RE.search(code):
        return []
    kept = mask(code, lang, strings=False)
    out = []
    for rx in (QTY_RULE_PHP_RE, QTY_RULE_ZOD_RE):
        for mm in rx.finditer(kept):
            r = mm.group("r")
            if not re.search(r"(?i)integer|numeric|int\(|number\(|\bint\b", r) or QTY_LOWER_RE.search(r):
                continue
            out.append(_f("CLIENT_QUANTITY_UNBOUNDED", line_at(code, mm.start()), lang,
                          source="quantity accepted from the request",
                          guard="validated as a number with no lower bound (min:1 / .positive())",
                          sink="order total (price x quantity)",
                          reason="A negative quantity subtracts from the total: the buyer pays less for the other "
                                 "lines. Require an integer >= 1 and a sane maximum.", conf=0.5))
    return out


HINT_RE = re.compile(r"(?i)price|amount|total|cents|dollar|charge|capture|payment|billing|invoice|balance|credit|"
                     r"discount|sms|llm|openai|anthropic|completion|geocod|maps|mail|pdf|fare|fee|tax|wallet|voucher|"
                     r"refund|trial|currency|twilio|gift|quantity|qty|paid|settle|transfer|coupon|promo")


LAST_MODE = None  # "ast" / "regex": which path the last analyze() took (tests and tooling)


def analyze(code: str, lang: str, focuses, root=None, source: bytes | None = None, path=None) -> list[dict]:
    """root / source: the tree-sitter root node and the bytes the pack parsed. Without them (or with parse errors)
    every rule runs on the regex path. path: the analyzed file, for the project-wide lookups of vetgate/projectdefs.py
    (a wrapper's declaration, an entity's concurrency token); None: single file only."""
    global LAST_MODE
    if "practices" not in focuses or not HINT_RE.search(code):
        return []
    from .money_ast import build
    _STATE.ast = build(root, source, code, lang)
    _STATE.path = path
    LAST_MODE = "regex" if _STATE.ast is None else "ast"
    try:
        return _analyze(code, lang)
    finally:
        _STATE.ast = None
        _STATE.path = None


def _analyze(code: str, lang: str) -> list[dict]:
    m = mask(code, lang)
    fns = functions(m)
    out = money_float(code, m, lang)
    out += charge_no_idempotency(code, m, lang, fns)
    out += paid_calls(code, m, lang, fns)
    out += balance_lost_update(code, lang)
    out += client_discount_unbounded(code, m, lang, fns)
    out += coupon_unchecked(code, m, lang, fns)
    out += payment_check_stub(code, m, lang, fns)
    out += balance_object_update(code, m, lang, fns)
    out += paid_per_request(code, m, lang)
    out += money_parse_float(code, m, lang)
    out += refund_unbounded(code, m, lang, fns)
    out += client_billing_term(code, m, lang, fns)
    out += currency_minor_units(code, m, lang, fns)
    out += payment_status_unchecked(code, m, lang, fns)
    out += webhook_replay_credit(code, m, lang, fns)
    out += client_quantity_unbounded(code, m, lang, fns)
    out += refunded_increment_unbounded(code, m, lang, fns)
    out += major_as_minor(code, m, lang)
    out += quantity_rule_unbounded(code, m, lang)
    seen, uniq = set(), []
    for x in out:
        k = (x["rule"], x["line"])
        if k not in seen:
            seen.add(k)
            uniq.append(x)
    return uniq
