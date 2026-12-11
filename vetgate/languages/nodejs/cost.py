"""Denial-of-wallet: paid API calls (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) that can run unbounded.

PAID_API_UNBOUNDED
  medium  call inside a loop / .map/.forEach callback / setInterval / useEffect without a deps array,
          in a file with no visible rate limit or quota, where no cap bounds that loop (`.slice(0, MAX)` on the
          list, `i < MAX`, a break on a max) and no cache lookup guards the call
"""
import re

from .common import FUNCTION_LIKE, callee, call_args, enclosing, iter_nodes, line_of, make_finding, node_text

PAID_URL_RE = re.compile(r"(?i)(?:maps|places|routes|vision|translation|language|texttospeech|speech|"
                         r"generativelanguage|aiplatform|customsearch|youtube)\.googleapis\.com|"
                         r"api\.openai\.com|api\.anthropic\.com|api\.mistral\.ai|api\.cohere\.|api\.groq\.com|"
                         r"api\.replicate\.com|api\.stability\.ai|api\.elevenlabs\.io|api\.twilio\.com|"
                         r"api\.sendgrid\.com|api\.mapbox\.com|api\.deepl\.com")
SDK_CHAIN_RE = re.compile(r"(?:chat\.)?completions\.create|messages\.create|responses\.create|embeddings\.create|"
                          r"images\.generate|audio\.\w+\.create|generateContent(?:Stream)?|embedContent|"
                          r"\b(?:geocode|getDetails|nearbySearch|textSearch|findPlaceFromQuery|getPlacePredictions|"
                          r"route|computeRoutes|getDistanceMatrix|placeAutocomplete|placeDetails|reverseGeocode)\b")
SDK_HINT_RE = re.compile(r"(?i)openai|anthropic|@google/(?:genai|generative-ai)|googlemaps|google\.maps|"
                         r"@googlemaps|vertexai|mistral|cohere|groq|replicate")
HTTP_CALLS = {"fetch", "get", "post", "put", "request", "axios", "got", "ky"}
LOOPS = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
ITER_METHODS = {"map", "forEach", "flatMap", "filter", "reduce", "some", "every"}
LIMIT_RE = re.compile(r"(?i)rate.?limit|throttle|debounce|p-limit|pLimit|bottleneck|quota|memoiz|"
                      r"maxCalls|maxRequests|useMemo|useQuery|swr")
# a cache counts as code (`const cache = new Map()`, `lru`), not as a word in a comment or a string ('no-cache')
CACHE_WORD_RE = re.compile(r"(?i)\bcache\b|\blru\b")
# A cap counts only where it bounds the loop itself (`.slice(0, MAX)` on the iterated list, `i < MAX`, a break on a
# max), never as a word anywhere in the file: `max_tokens` bounds tokens per call, `MAX_RETRIES` bounds retries.
CONST_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*|\d+|(?i:max|limit|cap)\w*|\w*(?:Max|Limit|Cap)")
CACHE_NAME_RE = re.compile(r"(?i)cache")
PASS_THROUGH = {"filter", "map", "sort", "reverse", "toSorted", "toReversed"}


def _strip(n):
    while n is not None and n.type in {"parenthesized_expression", "await_expression", "expression_statement",
                                      "non_null_expression"}:
        inner = [c for c in n.children if c.is_named]
        n = inner[0] if inner else None
    return n


def _const_bound(n, src: bytes) -> bool:
    """A number, an UPPER_CASE / max* / *Limit constant, or Math.min(...) over one."""
    n = _strip(n)
    if n is None:
        return False
    if n.type == "number":
        return True
    if n.type == "identifier":
        return bool(CONST_NAME_RE.fullmatch(node_text(n, src)))
    if n.type == "member_expression":
        prop = n.child_by_field_name("property")
        name = node_text(prop, src) if prop is not None else ""
        return name != "length" and bool(CONST_NAME_RE.fullmatch(name))
    if n.type == "call_expression":
        recv, name = callee(n, src)
        return recv == "Math" and name == "min" and any(_const_bound(a, src) for a in call_args(n))
    return False


def _capped_list(n, src: bytes) -> bool:
    """`list.slice(0, MAX)` / `.take(MAX)` / `.limit(MAX)`, possibly followed by filter / map / sort."""
    n = _strip(n)
    if n is None or n.type != "call_expression":
        return False
    recv, name = callee(n, src)
    args = call_args(n)
    if name == "slice" and len(args) >= 2 and node_text(args[0], src).strip() == "0" and _const_bound(args[1], src):
        return True
    if name in {"take", "limit"} and args and _const_bound(args[0], src):
        return True
    if name in PASS_THROUGH:
        fn = n.child_by_field_name("function")
        return fn is not None and fn.type == "member_expression" and _capped_list(fn.child_by_field_name("object"), src)
    return False


def _compare_capped(cond, src: bytes, upper: bool) -> bool:
    """`i < MAX` (upper=True: loop condition) / `sent >= MAX` (upper=False: break condition), `&&` / `||` parts."""
    cond = _strip(cond)
    if cond is None or cond.type != "binary_expression":
        return False
    op = cond.child_by_field_name("operator")
    op = node_text(op, src) if op is not None else ""
    left, right = cond.child_by_field_name("left"), cond.child_by_field_name("right")
    if op in {"&&", "||"}:  # loop runs while both parts hold / a break fires when either part holds
        hits = [_compare_capped(p, src, upper) for p in (left, right)]
        return any(hits) if (op == "&&") == upper else all(hits)
    lo, hi = ({"<", "<="}, {">", ">="}) if upper else ({">", ">=", "===", "=="}, {"<", "<="})
    if op in lo:
        return _const_bound(right, src) and _counter(left, src)
    return op in hi and _const_bound(left, src) and _counter(right, src)


def _counter(n, src: bytes) -> bool:
    """`i` / `sent` / `out.length`: a count, not a field like `res.status` (`status >= 400` is not a max)."""
    n = _strip(n)
    if n is None:
        return False
    if n.type in {"identifier", "update_expression"}:
        return True
    if n.type == "member_expression":
        prop = n.child_by_field_name("property")
        return prop is not None and node_text(prop, src) in {"length", "size"}
    return False


def _walk_scope(n, stop=()):
    """Descendants of n, not entering nested functions (nor the node types in stop)."""
    stack = list(n.children)
    while stack:
        c = stack.pop()
        yield c
        if c.type not in FUNCTION_LIKE and c.type not in stop:
            stack.extend(c.children)


def _break_on_max(body, src: bytes) -> bool:
    # a break inside an inner loop / switch leaves that one, not this loop
    for c in _walk_scope(body, stop=LOOPS | {"switch_statement"}):
        if c.type != "if_statement":
            continue
        cons = c.child_by_field_name("consequence")
        stops = cons is not None and (cons.type == "break_statement" or
                                      any(k.type == "break_statement" for k in cons.children))
        if stops and _compare_capped(c.child_by_field_name("condition"), src, upper=False):
            return True
    return False


def _cache_guard(scope, call, src: bytes) -> bool:
    """`fooCache.has(k)` / `.get(k)` before the paid call in the same loop body / callback."""
    for c in _walk_scope(scope):
        if c.type == "call_expression" and c.start_byte < call.start_byte:
            recv, name = callee(c, src)
            if name in {"has", "get"} and CACHE_NAME_RE.search(recv):
                return True
    return False


def _loop_capped(loop, call, src: bytes) -> bool:
    body = loop.child_by_field_name("body")
    if loop.type == "for_in_statement" and _capped_list(loop.child_by_field_name("right"), src):
        return True
    if loop.type in {"for_statement", "while_statement", "do_statement"} and \
            _compare_capped(loop.child_by_field_name("condition"), src, upper=True):
        return True
    return body is not None and (_break_on_max(body, src) or _cache_guard(body, call, src))


def _is_paid(call, src: bytes, sdk_file: bool) -> str | None:
    recv, name = callee(call, src)
    fn = call.child_by_field_name("function")
    chain = node_text(fn, src) if fn is not None else ""
    if name in HTTP_CALLS or recv in HTTP_CALLS:
        args = call_args(call)
        if args:
            m = PAID_URL_RE.search(node_text(args[0], src))
            if m:
                return m.group(0)
    if sdk_file and SDK_CHAIN_RE.search(chain):
        return chain[:60]
    return None


def _unbounded_context(call, src: bytes) -> str | None:
    """The first loop / iteration callback around the call that is not capped; a capped one is passed through,
    so an uncapped outer loop still counts."""
    n = call.parent
    while n is not None:
        if n.type in LOOPS:
            if not _loop_capped(n, call, src):
                return "inside a loop"
            n = n.parent
            continue
        if n.type in FUNCTION_LIKE:
            outer = n.parent.parent if n.parent is not None and n.parent.type == "arguments" else None
            if outer is not None and outer.type == "call_expression":
                recv, name = callee(outer, src)
                if name in ITER_METHODS:
                    fn = outer.child_by_field_name("function")
                    obj = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
                    if _capped_list(obj, src) or _cache_guard(n, call, src):
                        n = outer.parent
                        continue
                    return f"inside .{name}() over a collection"
                if name == "setInterval":
                    return "inside setInterval"
                if name in {"useEffect", "useLayoutEffect"} and len(call_args(outer)) < 2:
                    return "inside useEffect with no dependency array (runs on every render)"
            return None
        n = n.parent
    return None


def analyze(root, src: bytes, **_) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    sdk_file = bool(SDK_HINT_RE.search(code))
    from ...money import mask
    limited = bool(LIMIT_RE.search(mask(code, "nodejs", strings=False)) or CACHE_WORD_RE.search(mask(code, "nodejs")))
    out = []
    for n in iter_nodes(root):
        if n.type != "call_expression":
            continue
        api = _is_paid(n, src, sdk_file)
        if not api:
            continue
        ctx = _unbounded_context(n, src)
        if ctx is None or limited and not ctx.startswith("inside useEffect"):
            continue
        f = make_finding("PAID_API_UNBOUNDED", line_of(n), severity="medium", confidence=0.7,
                         source=f"paid API call {api}", guard=f"{ctx}, no rate limit / cache / cap",
                         sink="per-request billing",
                         reason="Each iteration is billed; a large list, a render loop or a timer can run up a big "
                                "invoice. Batch, cache, cap the count (p-limit / max items) or move it behind a quota.")
        f["module"] = "nodejs-security"
        out.append(f)
    return out
