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
