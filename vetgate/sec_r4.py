"""Security round 4 (r4-seg): detections the r4 trap notes list as missed, for C#, Node and PHP.

    LOG_SENSITIVE_DATA        a log call whose arguments carry a card number / CVV field (object literals included),
                              wherever the value comes from (not only the request)
    AUTH_BYPASS_PATTERN       an admin / role decision made from a body field, query value or header the client sends
    SECRET_FILE_PERMISSIONS   a file that stores tokens / credentials is created or chmod-ed readable or writable by
                              every local user (octal "others" bits, UnixFileMode.Other*)
    MASS_ASSIGNMENT_ROLE      (C#) a request body bound straight to a persisted entity and written in bulk
                              (Update(entity), Attach, SetValues(input), TryUpdateModelAsync without a field list)

Called from sec_r3.analyze; findings carry the language's -security module.
"""
from __future__ import annotations

import re

LOG_CALL_RE = re.compile(r"(?:\bconsole\.(?:log|info|warn|error|debug)|\b(?:logger|log|_logger|_log|this\.logger|"
                         r"this\._logger|Logger)\s*(?:\.|->)\s*(?:Log\w*|info|warn\w*|error|debug|notice|critical|"
                         r"trace|fatal|verbose)|\bLog::\w+|\berror_log|\blogger\s*\(\s*\)\s*->\s*\w+|\bLog\.\w+)\s*\(")
CARD_FIELD_RE = re.compile(r"(?i)\b(?:card_?number|cardNo|card_no|ccnumber|cc_number|creditCard(?:Number)?|"
                           r"credit_card(?:_number)?|pan|cvv2?|cvc2?|card_?code|security_?code|cardVerification\w*)\b|"
                           r"\bcard\s*(?:\??\.|->)\s*(?:number|cvv|cvc)\b|\[\s*['\"](?:card_?number|cvv|cvc|pan)['\"]\s*\]")
MASK_RE = re.compile(r"(?i)mask|last4|last_4|lastFour|slice\s*\(\s*-4|substr\w*\s*\([^)]*-\s*4|Substring\s*\([^)]*Length\s*-\s*4|"
                     r"redact|\*\*\*\*|\.length\b|Length\b|\bisset\b|!!|Boolean\(|hash")


def _call_args(code: str, open_paren: int) -> tuple[str, int]:
    depth, i, quote = 0, open_paren, None
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren + 1:i], i
        i += 1
    return code[open_paren + 1:], len(code)


def _strings_blanked(s: str) -> str:
    """Blank the text of string literals but keep array / object keys that are strings ('cvv' => ...)."""
    s = re.sub(r"(['\"])((?:(?!\1).)*)\1(\s*(?:=>|:))", lambda m: "K_" + re.sub(r"\W", "_", m.group(2)) + m.group(3), s)
    s = re.sub(r"\[\s*(['\"])([\w-]+)\1\s*\]", lambda m: "[K_" + m.group(2) + "]", s)
    return re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`", "''", s)


def card_data_logged(lang, code, out, have, finding):
    for m in LOG_CALL_RE.finditer(code):
        args, end = _call_args(code, m.end() - 1)
        a = _strings_blanked(args)
        a = re.sub(r"\bK_", "", a)
        hits = [h for h in CARD_FIELD_RE.finditer(a)]
        if not hits:
            continue
        # the value of every card field must be raw: `cvv: req.body.cvv`, `order.card.number`, `r.CardNumber`
        raw = False
        for h in hits:
            seg = a[max(0, h.start() - 40):h.end() + 60]
            seg_after = a[h.end():h.end() + 60].split(",")[0]
            if MASK_RE.search(seg_after) or MASK_RE.search(a[max(0, h.start() - 25):h.start()]):
                continue
            if re.match(r"\s*(?:=>|:)\s*(?:null|true|false|\d+|''|\"\")\s*(?:[,}\]]|$)", a[h.end():]):
                continue
            raw = True
            break
        if not raw:
            continue
        line = code.count("\n", 0, m.start()) + 1
        if ("LOG_SENSITIVE_DATA", line) in have:
            continue
        out.append(finding(lang, "LOG_SENSITIVE_DATA", line, "medium", "card number / security code in a log call",
                           "payment card data written to the log", "application log",
                           "Card numbers and CVV must never be logged (PCI DSS). Log the order id or the last 4 digits."))
        have.add(("LOG_SENSITIVE_DATA", line))


CLIENT_ROLE_SRC = (r"(?:req\.(?:body|query|params)\s*(?:\.\s*|\[\s*['\"])(?:role|roles|isAdmin|is_admin|admin|userRole|"
                   r"user_role|access|accessLevel|permission)\b|req\.(?:headers|get|header)\s*[\[(]\s*['\"]x-[\w-]*"
                   r"(?:role|admin|permission|access)[\w-]*['\"]|"
                   r"\$request\s*->\s*(?:input|get|query|post|header)\s*\(\s*['\"](?:role|roles|is_admin|isAdmin|admin|"
                   r"user_role|access_level|X-[\w-]*(?:Role|Admin)[\w-]*)['\"]|\$request\s*->\s*(?:role|is_admin)\b|"
                   r"\$_(?:POST|GET|REQUEST|SERVER)\s*\[\s*['\"](?:role|is_admin|HTTP_X_[\w]*ROLE\w*|HTTP_X_[\w]*ADMIN\w*)['\"]|"
                   r"Request\.(?:Headers|Query|Form)\s*\[\s*\"(?:X-[\w-]*(?:Role|Admin)[\w-]*|role|isAdmin)\"\s*\])")
PRIV_LIT = r"['\"](?i:admin|administrator|superadmin|super_admin|root|owner|staff|manager|moderator|true)['\"]|\btrue\b"


def client_role_decision(lang, code, out, have, finding):
    """if (req.body.role === 'admin') / $request->header('X-Role') == 'admin' / Request.Headers["X-Role"] == "Admin"."""
    pat = re.compile(r"(?:" + CLIENT_ROLE_SRC + r")\s*(?:\?\?\s*['\"][^'\"]*['\"]\s*)?\)?\s*(?:\.\s*(?:ToString|toLowerCase|"
                     r"ToLower\w*|trim)\s*\(\s*\)\s*)?(?:!==?|===?|!=|==|\.Equals\s*\()\s*(?:" + PRIV_LIT + r")|"
                     r"(?:" + PRIV_LIT + r")\s*(?:!==?|===?|!=|==)\s*(?:" + CLIENT_ROLE_SRC + r")|"
                     r"in_array\s*\(\s*(?:" + CLIENT_ROLE_SRC + r")[^)]*['\"]admin['\"]")
    for m in pat.finditer(code):
        stmt_start = max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("}", 0, m.start()))
        ctx = code[stmt_start + 1:m.end() + 200]
        if not re.match(r"\s*(?:if\b|return\b|else\s+if\b|\$?\w+\s*=|const\b|let\b|var\b|bool\b|\w+\s*&&|!?\s*\()", ctx) \
                and "?" not in code[m.end():m.end() + 3]:
            continue
        line = code.count("\n", 0, m.start()) + 1
        if ("AUTH_BYPASS_PATTERN", line) in have:
            continue
        out.append(finding(lang, "AUTH_BYPASS_PATTERN", line, "high", m.group(0),
                           "privilege decided from a value the client sends (body / query / header)", "authorization",
                           "Any caller can send role=admin. Take the role from the verified session / token claims or "
                           "the database, never from the request."))
        have.add(("AUTH_BYPASS_PATTERN", line))


SECRET_FILE_RE = r"(?i)token|cred|secret|passw|session|apikey|api_key|\.env\b|key(?:s|file|store)?\b|auth|oauth|jwt|\.pem"


def _others_bits(octal: str) -> bool:
    digits = octal.lower().replace("0o", "").lstrip("0") or "0"
    return len(digits) >= 1 and digits[-1] != "0" and len(digits) <= 4 and all(c in "01234567" for c in digits)


def secret_file_permissions(lang, code, out, have, finding):
    pats = [
        r"\b(?:fs\.)?(?:chmod|chmodSync|promises\.chmod)\s*\(\s*(?P<p>[^,]+),\s*(?P<m>0o?[0-7]{3,4}|['\"][0-7]{3,4}['\"])",
        r"\b(?:writeFile|writeFileSync|open|openSync|createWriteStream|mkdir|mkdirSync)\s*\(\s*(?P<p>[^,]+),[^;]*?"
        r"mode\s*:\s*(?P<m>0o?[0-7]{3,4})",
        r"\bchmod\s*\(\s*(?P<p>[^,]+),\s*(?P<m>0[0-7]{3,4})\s*\)",  # PHP
        r"\bumask\s*\(\s*(?P<m>0o?0{2,3})\s*\)(?P<p>)",
    ]
    for pat in pats:
        for m in re.finditer(pat, code):
            mode = m.group("m").strip("'\"")
            if "umask" in m.group(0):
                bad = True
            else:
                bad = _others_bits(mode)
            if not bad:
                continue
            window = code[max(0, m.start() - 400):m.end()]
            if not re.search(SECRET_FILE_RE, m.group("p") or "") and not re.search(SECRET_FILE_RE, window.split("\n")[-1]):
                # the path variable is assigned a token-ish path nearby
                pv = re.match(r"\s*([\w$.]+)", m.group("p") or "")
                if not pv or not re.search(re.escape(pv.group(1)) + r"\s*=\s*[^;]*(?:" + SECRET_FILE_RE[4:] + r")", window):
                    continue
            line = code.count("\n", 0, m.start()) + 1
            if ("SECRET_FILE_PERMISSIONS", line) in have:
                continue
            out.append(finding(lang, "SECRET_FILE_PERMISSIONS", line, "medium", short_(m.group(0)),
                               "credential file readable / writable by every local user", "file system",
                               "Create token / credential files with mode 0600 (owner only)."))
            have.add(("SECRET_FILE_PERMISSIONS", line))
    if lang == "csharp":
        for m in re.finditer(r"\bFile\.SetUnixFileMode\s*\((?P<a>[^;]*)\)\s*;|UnixCreateMode\s*=\s*(?P<b>[^,;}]*)", code):
            a = m.group("a") or m.group("b") or ""
            if not re.search(r"UnixFileMode\.Other(?:Read|Write)", a):
                continue
            window = code[max(0, m.start() - 400):m.end()]
            if not re.search(SECRET_FILE_RE, window):
                continue
            line = code.count("\n", 0, m.start()) + 1
            out.append(finding(lang, "SECRET_FILE_PERMISSIONS", line, "medium", short_(m.group(0)),
                               "credential file readable / writable by every local user", "file system",
                               "Use UnixFileMode.UserRead | UnixFileMode.UserWrite only."))


def short_(s: str) -> str:
    s = " ".join(s.split())
    return s if len(s) <= 80 else s[:77] + "..."


def cs_mass_assignment(code, out, have, finding):
    """[HttpPut] Update(int id, [FromBody] Product product) { _db.Update(product) / Entry(e).CurrentValues.SetValues(product) }
    where Product is a DbSet entity of the project: every column, privileged ones included, comes from the body."""
    entities = set(re.findall(r"\bDbSet\s*<\s*(\w+)\s*>", code))
    if not entities:
        try:
            from .projectfacts import walk_allowed  # noqa: F401
        except ImportError:
            pass
    for m in re.finditer(r"\[Http(?:Post|Put|Patch)\b[^\]]*\][^{;]*?\b\w+\s*\((?P<params>[^)]*)\)\s*\{", code):
        params = m.group("params")
        body_start = m.end() - 1
        depth, i = 0, body_start
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = code[body_start:i]
        for pm in re.finditer(r"(?:\[FromBody\]\s*)?(?P<t>\w+)\s+(?P<n>\w+)\s*(?:,|$)", params):
            t, n = pm.group("t"), pm.group("n")
            if t in {"int", "long", "string", "Guid", "bool", "CancellationToken", "decimal", "double"} or \
                    re.search(r"(?i)dto|request|input|model|command|form|vm|viewmodel|payload|body|args", t):
                continue
            if entities and t not in entities:
                continue
            if not entities and not re.search(r"\b(?:_db|_context|db|context|_dbContext|dbContext)\.\w+", body):
                continue
            bulk = re.search(r"\b(?:\w+)\.(?:Update|Attach|UpdateRange)\s*\(\s*" + re.escape(n) + r"\s*\)|"
                             r"CurrentValues\.SetValues\s*\(\s*" + re.escape(n) + r"\s*\)|"
                             r"\bEntry\s*\(\s*" + re.escape(n) + r"\s*\)\.State\s*=\s*EntityState\.Modified|"
                             r"TryUpdateModelAsync\s*\(\s*\w+\s*\)", body)
            if not bulk:
                continue
            if not re.search(r"(?i)\b(?:public|internal)\s+(?:bool|string|int|decimal|\w+)\s+(?:Is\w*Admin|Role\w*|IsVerified|"
                             r"Balance|Credits?|Price|OwnerId|UserId|TenantId|Status|IsApproved|Permissions?)\b", code) \
                    and entities:
                pass  # the entity class may live elsewhere: report anyway (bulk bind of a persisted entity)
            line = code.count("\n", 0, body_start + bulk.start()) + 1
            if ("MASS_ASSIGNMENT_ROLE", line) in have:
                continue
            out.append(finding("csharp", "MASS_ASSIGNMENT_ROLE", line, "medium",
                               f"{t} {n} bound from the request and saved whole",
                               "request body bound straight to a persisted entity", "database update",
                               "Every property of the entity (role, owner, price, flags) is taken from the client. Bind a "
                               "DTO with the editable fields and copy them one by one."))
            have.add(("MASS_ASSIGNMENT_ROLE", line))
            break


def analyze(lang: str, code: str, findings: list[dict], out: list[dict], finding) -> None:
    have = {(f.get("rule"), f.get("line")) for f in findings + out}
    card_data_logged(lang, code, out, have, finding)
    client_role_decision(lang, code, out, have, finding)
    secret_file_permissions(lang, code, out, have, finding)
    if lang == "csharp":
        cs_mass_assignment(code, out, have, finding)
