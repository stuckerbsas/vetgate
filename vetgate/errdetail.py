"""Shared test for EXCEPTION_DETAILS_IN_RESPONSE (Node, PHP): a domain error answered with a 4xx is not a leak.

`catch (err) { if (err instanceof PricingMismatchError) return res.status(422).json({ error: err.message }) }` and
`catch (\\InvalidArgumentException $e) { return new JsonResponse(['error' => $e->getMessage()], 422); }` hand the
client the text of an exception the application raised for that client (validation, business rule). Only the
message, never a stack, and only when both hold: the exception is narrowed to a specific type that is not a generic /
infrastructure one, and the response carries an explicit 4xx status.
"""
import re

# Generic or infrastructure types: their message can carry SQL, paths, hosts or library internals.
GENERIC_EXC_RE = re.compile(
    r"^\\?(?:[\w\\]*\\)?(?:(?i:Exception|Throwable|Error|ErrorException|RuntimeException|LogicException|SystemException|"
    r"TypeError|RangeError|ReferenceError|SyntaxError|AggregateError|Object)|"
    r"\w*(?:PDO|Query|Database|Db|DB|Sql|SQL|Connection|Driver|Http|HTTP|Guzzle|Request|Network|Socket|IO|File|Axios|"
    r"Fetch|Mongo|Prisma|Sequelize|Redis)(?=[A-Z]|Exception\b|Error\b)\w*(?:Exception|Error))$")
STATUS_4XX_RE = re.compile(r"(?:\bstatus\s*\(\s*|\bstatus(?:Code)?\s*[:=]\s*|,\s*)4\d\d\b")


def specific_types(types: list[str]) -> bool:
    """Every named type is a specific (domain / validation) exception."""
    types = [t.strip() for t in types if t.strip()]
    return bool(types) and not any(GENERIC_EXC_RE.match(t) for t in types)


def client_error_4xx(response_text: str) -> bool:
    """The response statement sets an explicit 4xx status (res.status(422), { status: 404 }, new JsonResponse(.., 422))."""
    return bool(STATUS_4XX_RE.search(response_text))


# `status >= 500 ? 'Internal error' : err.message`, `if (err.expose)`: the message is shown only for client errors
STATUS_CMP_RE = re.compile(r"(?i)\b(?:status|statusCode)\s*(>=?|<=?|===?|!==?)\s*([45]\d\d)\b")


def _client_error_branch(ctext: str) -> str | None:
    """Which branch of a status test is the client-error (4xx) one: "consequence", "alternative" or None."""
    if re.search(r"\.expose\b", ctext) and not re.search(r"!\s*[\w$.]*\.expose", ctext):
        return "consequence"
    m = STATUS_CMP_RE.search(ctext)
    if m is None or re.search(r"&&|\|\|", ctext):
        return None
    op, num = m.group(1), int(m.group(2))
    if op in {"<", "<="} and num >= 499 or op in {"==", "==="} and num < 500 or op in {"!=", "!=="} and num >= 500:
        return "consequence"
    if op in {">", ">="} and num >= 499 or op in {"==", "==="} and num >= 500 or op in {"!=", "!=="} and num < 500:
        return "alternative"
    return None


def detail_reads_guarded(best: str, scope, src: bytes, dev_guard_re) -> bool:
    """Every read of the error's stack / message in the handler sits under a dev-only condition (the stack) or a
    dev-only / 4xx-only condition (the message): `if (NODE_ENV === 'development') body.stack = err.stack`,
    `{ error: status >= 500 ? 'Internal server error' : err.message }`. The whole error object passed on is never
    guarded this way (r2-err)."""
    m = re.search(r"error (?:stack|message) '([\w$]+)\.(?:stack|message)'", best)
    if m is None or scope is None:
        return False
    from .languages.nodejs.common import iter_nodes, node_text
    ename, reads = m.group(1), 0
    for n in iter_nodes(scope):
        if n.type != "member_expression":
            continue
        obj, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
        if obj is None or prop is None or node_text(obj, src) != ename or \
                node_text(prop, src) not in {"stack", "message"}:
            continue
        reads += 1
        stack = node_text(prop, src) == "stack"
        guarded, child, p = False, n, n.parent
        while p is not None and p.id != scope.id and not guarded:
            if p.type in {"if_statement", "ternary_expression"}:
                cond = p.child_by_field_name("condition")
                if cond is not None and cond.id != child.id:
                    ctext = node_text(cond, src)
                    branch = None if stack else _client_error_branch(ctext)
                    side = p.child_by_field_name(branch) if branch else None
                    guarded = bool(dev_guard_re.search(ctext) or (side is not None and side.id == child.id))
            child, p = p, p.parent
        if not guarded:
            return False
    return reads > 0


# `try { msg = JSON.parse(raw) } catch { return; }`: dropping input that does not parse is the intended outcome
PARSE_ONLY_CALLS = {"parse", "eval", "parseint", "parsefloat", "decodeuricomponent", "decodeuri", "atob", "number",
                    "url", "deserialize", "json_decode", "unserialize", "tryparse", "parseexact", "frombase64string",
                    "tostring", "trim", "base64_decode", "intval", "floatval"}


def parse_only_try(catch_node, src: bytes) -> bool:
    """The try block guarded by this catch only parses / decodes values (no I/O, no await)."""
    t = catch_node.parent
    while t is not None and t.type not in {"try_statement"}:
        t = t.parent
    body = t.child_by_field_name("body") if t is not None else None
    if body is None:
        body = next((c for c in t.children if c.type in {"block", "compound_statement", "statement_block"}), None) \
            if t is not None else None
    if body is None:
        return False
    text = src[body.start_byte:body.end_byte].decode("utf-8", "ignore")
    if re.search(r"\bawait\b", text):
        return False
    calls = [c.split(".")[-1].split("::")[-1].split("->")[-1].lower()
             for c in re.findall(r"([\w$.:>-]+?)\s*\(", text)]
    calls = [c for c in calls if c and c not in {"if", "for", "while", "switch", "catch", "function", "return", "new"}]
    return bool(calls) and all(c in PARSE_ONLY_CALLS for c in calls)
