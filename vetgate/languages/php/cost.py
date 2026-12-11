"""Denial-of-wallet: PAID_API_UNBOUNDED (medium).

A paid API call (Google Maps/Places, OpenAI, Anthropic, ... by URL literal, or an OpenAI/Anthropic PHP SDK
chain like $client->chat()->create()) inside a for/foreach/while loop or an array_map/array_walk callback,
in a file with no visible rate limit, cache or cap (a counter compared with a `$limit` / `$max*` variable is a cap).
"""
import re

from ...core import make_finding
from ..nodejs.cost import PAID_URL_RE
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, iter_nodes, line_of, node_text

# `$client->chat()->create(...)` and the Laravel facade `OpenAI::chat()->create(...)`
SDK_CHAIN_RE = re.compile(r"(?:->|::)(?:chat|completions|messages|responses|embeddings|images)\(\)\s*->\s*create\(|"
                          r"->generateContent\(|->embedContent\(")
SDK_HINT_RE = re.compile(r"(?i)openai|anthropic|gemini|googlemaps|mistral|cohere|groq|replicate")
# a run cap: a counter compared with a limit / max / cap variable (`if ($generated >= $limit) break;`); not `=>` / `->`,
# not `$captured` / `$caption`, not token / retry / size limits
_CAP_VAR = r"\$(?!\w*(?i:token|retr|attempt|length|size))(?:\w+_|[a-z]\w*?(?=[A-Z]))?(?i:limit|max|cap)(?:_\w*|[A-Z]\w*)?\b"
LIMIT_RE = re.compile(r"(?i:rate.?limit|throttle|RateLimiter|quota|\bcache\b|Cache::|remember\(|memoiz|maxCalls|"
                      r"maxRequests|array_slice|array_chunk)|"
                      r"(?<![=\-])(?:>=?|<=?)\s*" + _CAP_VAR + r"|" + _CAP_VAR + r"\s*(?:>=?|<=?)(?![=>])")
HTTP_FUNCS = {"curl_init", "file_get_contents", "curl_setopt"}
HTTP_METHODS = {"get", "post", "put", "request", "send"}
LOOPS = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
ITER_FUNCS = {"array_map", "array_walk", "array_filter", "array_reduce"}


def _paid(call, src: bytes, sdk_file: bool) -> str | None:
    recv, name = call_name(call, src)
    if name in HTTP_FUNCS or name in HTTP_METHODS:
        for a in call_args(call)[:3]:
            m = PAID_URL_RE.search(node_text(a, src))
            if m:
                return m.group(0)
    if sdk_file and call.type == "member_call_expression" and name in {"create", "generateContent", "embedContent"}:
        txt = node_text(call, src)
        if SDK_CHAIN_RE.search(txt):
            return txt.split("(")[0][:60]
    return None


def _unbounded(call, src: bytes) -> str | None:
    n = call.parent
    while n is not None:
        if n.type in LOOPS:
            return "inside a loop"
        if n.type in FUNCTION_LIKE:
            p = n.parent
            while p is not None and p.type in {"argument", "arguments"}:
                p = p.parent
            if p is not None and p.type == "function_call_expression" and call_name(p, src)[1] in ITER_FUNCS:
                return f"inside {call_name(p, src)[1]}() over a collection"
            return None
        n = n.parent
    return None


def analyze(root, src: bytes) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    sdk_file = bool(SDK_HINT_RE.search(code))
    if LIMIT_RE.search(code):
        return []
    out = []
    for n in iter_nodes(root):
        if n.type not in CALL_TYPES:
            continue
        api = _paid(n, src, sdk_file)
        ctx = _unbounded(n, src) if api else None
        if ctx:
            f = make_finding("PAID_API_UNBOUNDED", line_of(n), severity="medium", confidence=0.7,
                             source=f"paid API call {api}", guard=f"{ctx}, no rate limit / cache / cap",
                             sink="per-request billing",
                             reason="Each iteration is billed; a large list can run up a big invoice. Batch, cache, "
                                    "cap the count or move it behind a quota.")
            f["module"] = "php-security"
            out.append(f)
    return out
