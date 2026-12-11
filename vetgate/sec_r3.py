"""Security rules and false-alarm refinements of round r3 (C#, Node, PHP).

Entry points (one call site per language pack, at the end of its security pass):

- refine(lang, path, text, findings) -> findings
    drops findings the code itself shows are safe (spec "clean traps"):
    * CERT_VALIDATION_DISABLED / INSECURE_COOKIE inside a development-only branch;
    * LOG_SENSITIVE_DATA whose secret-named values are only logged as a length or a boolean;
    * C# low SQL_INJ whose interpolated local is a lookup in a fixed table of string literals;
    * PHP SQL_INJ whose interpolated variable is an in_array allow-list pick;
    * PHP HARDCODED_SECRET on a Laravel validation-rule string ('required|min:8|confirmed');
    and re-anchors C# ADMIN_ROUTE_NO_ROLE on the class-level [Authorize] that grants the access.
- analyze(lang, path, text, findings) -> new findings (module <lang>-security):
    AUTH_PLAINTEXT_PASSWORD   stored password compared with the presented one as plain strings
    AUTH_MASTER_PASSWORD      presented password compared with a string literal (a master password)
    AUTH_STUB_ALWAYS_TRUE     a verify/check function for a code, token or password that only returns true
    AUTH_BYPASS_PATTERN       (C#, PHP) a request header that switches the caller to an admin / other user
    CORS_PERMISSIVE           Access-Control-Allow-Origin set from the request's Origin with credentials allowed
    INSECURE_COOKIE           (PHP) auth cookie queued with secure / httpOnly false
    JWT_VALIDATION_DISABLED   (PHP) expired / invalid token decoded without verification in the catch branch
    HARDCODED_SECRET          (C#) secret-named local / field holding a key-like literal;
                              (PHP config) env('..._PASSWORD', '<real default>')
    DEV_MODE_IN_PRODUCTION    (C#) UseDeveloperExceptionPage outside a development check; (PHP) 'debug' => true
    CODE_INJECTION            (C#) DataTable.Compute of a request value; (PHP) Blade::render of request data
    ENDPOINT_NO_AUTH / ADMIN_ROUTE_NO_ROLE  admin routers / route groups mounted without auth or without a role
                              (Node mounts, Laravel route files and admin middleware)
    XSS_RAW_HTML              raw template output of a user-content field (Blade {!! !!}, EJS <%- %>)

Everything is text based and local to the file, except the mount checks, which read the router file a Node app file
mounts (only when the project walk is allowed: never from the edit hook / --diff).
"""
from __future__ import annotations

import re
from pathlib import Path

from .core import make_finding, short

MODULE = {"csharp": "csharp-security", "nodejs": "nodejs-security", "php": "php-security"}

# ------------------------------------------------------------------ text helpers


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_start(text: str, line: int) -> int:
    pos = 0
    for _ in range(line - 1):
        nxt = text.find("\n", pos)
        if nxt < 0:
            return len(text)
        pos = nxt + 1
    return pos


def _blank_comments(text: str, lang: str) -> str:
    """Comments replaced by spaces (offsets kept). Strings are kept as they are."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'`":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n" and c != "`":
                    break
                j += 1
            i = j + 1
            continue
        if text.startswith("//", i) or (lang == "php" and c == "#" and not text.startswith("#[", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def _blocks(code: str) -> list[tuple[int, int, str]]:
    """(open, close, header) of every brace block; header is the text since the previous ; { or }."""
    stack: list[tuple[int, str]] = []
    out = []
    last_sep = 0
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if c in "\"'`":
            j = i + 1
            while j < n and code[j] != c:
                if code[j] == "\\":
                    j += 1
                elif code[j] == "\n" and c != "`":
                    break
                j += 1
            i = j + 1
            continue
        if c == "{":
            stack.append((i, code[last_sep:i]))
            last_sep = i + 1
        elif c == "}":
            if stack:
                o, h = stack.pop()
                out.append((o, i, h))
            last_sep = i + 1
        elif c == ";":
            last_sep = i + 1
        i += 1
    for o, h in stack:
        out.append((o, n, h))
    return out


DEV_COND_RE = re.compile(
    r"IsDevelopment\s*\(\s*\)|IsEnvironment\s*\(\s*\"(?:Development|Local)\"|"
    r"NODE_ENV\s*===?\s*['\"](?:development|dev|local|test)['\"]|['\"](?:development|dev|local)['\"]\s*===?\s*"
    r"process\.env\.NODE_ENV|NODE_ENV\s*!==?\s*['\"]production['\"]|"
    r"environment\s*\(\s*['\"](?:local|development|testing|dev)['\"]|isLocal\s*\(\s*\)|"
    r"APP_ENV['\"]?\s*\)?\s*===?\s*['\"](?:local|dev|development)['\"]|\bis_?[Dd]ev(?:elopment)?\b|\bdevMode\b|__DEV__")


def _dev_condition(header: str) -> bool:
    h = header.strip()
    if not re.match(r"(?:else\s+)?(?:if|elseif)\b", h):
        return False
    for m in DEV_COND_RE.finditer(h):
        before = h[:m.start()].rstrip()
        before = re.sub(r"(?:[\w$>\-]+(?:\(\))?\s*(?:\.|->|::)\s*)+$", "", before).rstrip()  # app.Environment.
        if before.endswith("!"):
            continue
        if "||" in h:
            continue  # `isDev || flag`: not development-only
        return True
    return False


def dev_gated(text: str, line: int, lang: str) -> bool:
    """The line sits inside an `if (<development-only condition>) { ... }` block."""
    code = _blank_comments(text, lang)
    pos = _line_start(code, line)
    end = code.find("\n", pos)
    pos = (pos + end) // 2 if end > pos else pos
    for o, c, h in _blocks(code):
        if o < pos <= c and _dev_condition(h):
            return True
    return False


# ------------------------------------------------------------------ refine: LOG_SENSITIVE_DATA
SENSITIVE_RE = re.compile(r"(?i)[\w$]*(?:password|passwd|\bpwd|secret|token|cvv|cardnumber|card_number)[\w]*")
DERIVED_AFTER_RE = re.compile(r"^\s*\??\.\s*(?:length|Length|Count|count)\b|^\s*(?:!==?|===?)\s*(?:null|undefined)\b")
DERIVED_BEFORE_RE = re.compile(r"(?:Boolean\s*\(|!!|\bstrlen\s*\(|\bmb_strlen\s*\(|\bisset\s*\(|\bempty\s*\(|"
                               r"\bcount\s*\(|ContainsKey\s*\(|hasHeader\s*\(|\bhas\s*\(|IsNullOrEmpty\s*\()\s*$")
_JS_TEMPLATE_RE = re.compile(r"`(?:[^`\\]|\\.)*`", re.S)


def _code_only(stmt: str) -> str:
    """Statement with string literals removed, keeping ${...} interpolations of template literals."""
    def tpl(m):
        return " ".join(re.findall(r"\$\{([^}]*)\}", m.group(0)))
    s = _JS_TEMPLATE_RE.sub(tpl, stmt)
    s = re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', s)
    return s


def _statement_at(text: str, line: int, max_lines: int = 6) -> str:
    lines = text.split("\n")[line - 1:line - 1 + max_lines]
    out = []
    for ln in lines:
        out.append(ln)
        if ln.rstrip().endswith((";", ");", "})")):
            break
    return "\n".join(out)


def log_only_derived(text: str, line: int) -> bool:
    """Every secret-named value in the logging statement is logged as its length / presence, not its value."""
    stmt = _code_only(_statement_at(_blank_comments(text, "csharp"), line))
    if re.search(r"\breq\.body\b(?!\s*(?:\.|\[|\?\.))|\$request->(?:all|input|post|except)\s*\(|\$_(?:POST|REQUEST)\b(?!\s*\[)|"
                 r"Serialize\s*\(|JSON\.stringify\s*\(\s*req\b|\{@", stmt):
        return False  # a whole bag is logged too
    hits = list(SENSITIVE_RE.finditer(stmt))
    if not hits:
        return False
    for m in hits:
        after, before = stmt[m.end():], stmt[:m.start()]
        before = re.sub(r"(?:[\w$]+(?:\(\))?\s*(?:\??\.|->)\s*)+$", "", before)  # req.body. / $request->
        if DERIVED_AFTER_RE.match(after) or DERIVED_BEFORE_RE.search(before):
            continue
        return False
    return True


# ------------------------------------------------------------------ refine: fixed-table SQL parts
def _cs_fixed_lookup(text: str, var: str) -> bool:
    """`var` is assigned from a lookup in a static readonly table of string literals, with a literal fallback, or from
    a switch expression whose every arm is a string literal."""
    sw = re.search(r"\b(?:var|string)\s+" + re.escape(var) + r"\s*=\s*[\w.?]+\s+switch\s*\{(?P<arms>[^{}]*)\}\s*;", text)
    if sw:
        arms = [a.strip() for a in sw.group("arms").split(",") if a.strip()]
        return bool(arms) and all(re.fullmatch(r'(?:"[^"]*"|_|[\w.]+|"[^"]*"\s+or\s+"[^"]*")\s*'
                                               r'(?:when\s+[^=]+)?=>\s*"[^"]*"', a) for a in arms)
    m = re.search(r"\bvar\s+" + re.escape(var) + r"\s*=\s*(\w+)\.TryGetValue\s*\([^;]*?out\s+(?:var|string)\s+(\w+)\s*\)"
                  r"\s*\?\s*\2\s*:\s*\"[^\"]*\"\s*;", text)
    if not m:
        m = re.search(r"\bvar\s+" + re.escape(var) + r"\s*=\s*(\w+)\.GetValueOrDefault\s*\([^;,]*,\s*\"[^\"]*\"\s*\)\s*;", text)
    if not m:
        m2 = re.search(r"\b(?:var|string)\s+" + re.escape(var) + r"\s*=\s*(\w+)\s*\[[^\]]+\]\s*;", text)
        if not m2:
            return False
        table = m2.group(1)
    else:
        table = m.group(1)
    d = re.search(r"static\s+readonly\s+(?:I?(?:ReadOnly)?Dictionary|FrozenDictionary)\s*<\s*string\s*,\s*string\s*>\s+"
                  + re.escape(table) + r"\s*=\s*new[^{;]*\{(?P<body>[^}]*)\}", text)
    if not d:
        return False
    body = d.group("body")
    entries = [e.strip() for e in body.split(",") if e.strip()]
    return bool(entries) and all(re.fullmatch(r'(?:\[\s*"[^"]*"\s*\]\s*=\s*"[^"]*"|\{\s*"[^"]*"\s*,\s*"[^"]*"\s*\})', e)
                                 for e in entries)


def _php_allowlisted(text: str, var: str, before: int) -> bool:
    """$var = in_array(X, LIST, true) ? X : 'literal';  (or the same with array_key_exists / match on literals)"""
    v = re.escape(var)
    fn = list(re.finditer(r"\bfunction\b", text[:before]))
    start = fn[-1].start() if fn else 0  # the enclosing function only
    ms = list(re.finditer(r"\$" + v + r"\s*(?:\.=|=)(?!=)\s*([^;]+);", text[start:before]))
    if not ms:
        return False
    if len(ms) > 1:
        return False  # reassigned: keep it simple, keep reporting
    rhs = ms[-1].group(1).strip()
    a = re.fullmatch(r"in_array\s*\(\s*(?P<x>[^,]+?)\s*,\s*[^,]+,\s*true\s*\)\s*\?\s*(?P<y>.+?)\s*:\s*(['\"])[\w.\-]*\3", rhs)
    return bool(a and re.sub(r"\s", "", a.group("x")) == re.sub(r"\s", "", a.group("y")))


LARAVEL_RULE_RE = re.compile(r"^(?:(?:required|nullable|sometimes|string|confirmed|email|min:\d+|max:\d+|size:\d+|"
                             r"between:\d+,\d+|alpha_num|alpha_dash|regex:[^|]+|different:\w+|same:\w+|current_password|"
                             r"unique:[\w,.]+|exists:[\w,.]+|bail|filled|present|password|integer|numeric|boolean)"
                             r"(?:\||$))+$")


def _php_validation_rule(text: str, line: int) -> bool:
    ln = text.split("\n")[line - 1] if 0 < line <= text.count("\n") + 1 else ""
    vals = re.findall(r"=>\s*(['\"])([^'\"]+)\1", ln)
    return bool(vals) and all(LARAVEL_RULE_RE.match(v) for _, v in vals)


# ------------------------------------------------------------------ refine entry
NON_AUTH_COOKIE_RE = re.compile(r"(?i)^(?:ui[-_]?)?(?:theme|color[-_]?scheme|dark[-_]?mode|lang|language|locale|culture|"
                                r"\.AspNetCore\.Culture|tz|timezone|currency|cookie[-_]?consent|cookies[-_]?accepted|"
                                r"consent|layout|sidebar[-_]?collapsed|font[-_]?size)$")


IO_CALL_RE = re.compile(r"(?i)\b(?:db|knex|prisma|pool|client|conn\w*|sql\w*|repo\w*|_context|context|dbContext|"
                        r"session|fs|axios|http\w*|redis|mongo\w*|stripe|s3|DB|PDO|\$pdo|\$db)\s*(?:\.|->|::)\s*\w+\s*\(|"
                        r"\bfetch\s*\(|\b(?:exec|spawn|execFile|query|execute)\w*\s*\(|\bawait\s+\w+\.(?:find|save|create|"
                        r"update|delete|insert|select)\w*\s*\(|\bSaveChanges\w*\s*\(|\bfile_get_contents\s*\(|\bcurl_")
THROW_RE = re.compile(r"\bthrow\s+(?:new\s+)?(?P<t>[\w\\.]+)\s*\((?P<a>[^;]*)\)\s*;")


def _client_message_4xx(text: str, line: int) -> bool:
    """catch (e) { return 4xx with e.message }: safe only when every call in the try block is a function of this file
    whose body does no database / file / network / process call and throws only errors with literal text."""
    ln = text.split("\n")[line - 1]
    if not re.search(r"\b(?:status\s*\(\s*4\d\d|sendStatus\s*\(\s*4\d\d|BadRequest|UnprocessableEntity|Conflict|"
                     r"NotFound|StatusCode\s*\(\s*4\d\d|response\s*\([^;]*,\s*4\d\d|json\s*\([^;]*,\s*4\d\d|abort\s*\(\s*4\d\d)",
                     ln) or re.search(r"(?i)\.stack\b|StackTrace|ToString\s*\(\s*\)|getTrace", ln):
        return False
    if not re.search(r"\.message\b|\.Message\b|->getMessage\s*\(", ln):
        return False
    code = _blank_comments(text, "csharp")
    before = code[:_line_start(code, line)]
    catches = list(re.finditer(r"\bcatch\b", before))
    if not catches:
        return False
    c = catches[-1].start()
    tries = [m for m in re.finditer(r"\btry\b\s*\{", before[:c])]
    if not tries:
        return False
    t = tries[-1]
    body = before[t.end() - 1:_block_end(before, t.end() - 1) + 1]
    if not body.strip("{} \n\r\t"):
        return False
    if IO_CALL_RE.search(body) or re.search(r"(?:\.|->|::)\s*\w+\s*\(", body):
        return False  # a method call cannot be resolved here
    called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)) - {"if", "for", "while", "switch", "return", "await",
                                                                  "typeof", "new", "throw"}
    if not called:
        return False
    for name in called:
        fm = re.search(r"(?:function\s+" + re.escape(name) + r"\s*\([^)]*\)|(?:const|let|var)\s+" + re.escape(name) +
                       r"\s*=\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*=>|(?:private|public|protected|static|internal|"
                       r"\s)+[\w<>\[\]?]+\s+" + re.escape(name) + r"\s*\([^)]*\))\s*\{", code)
        if not fm:
            return False
        fbody = code[fm.end() - 1:_block_end(code, fm.end() - 1) + 1]
        if IO_CALL_RE.search(fbody) or re.search(r"(?:\.|->|::)\s*\w+\s*\(", fbody.replace("Number.isInteger(", "")):
            return False
        throws = list(THROW_RE.finditer(fbody))
        if not all(re.match(r"\s*['\"`][^'\"`$]*['\"`]\s*(?:,[^;]*)?$", m.group("a")) for m in throws):
            return False
    return True


def _admin_write_route(path, text: str, line: int) -> bool:
    stmt = _statement_at(text, line)
    if not re.search(r"(?i)(?:::|->|\.)\s*(?:post|put|patch|delete|destroy)\s*\(|\[Http(?:Post|Put|Patch|Delete)\b|"
                     r"methods\s*:\s*\[?[^\]]*['\"](?:POST|PUT|PATCH|DELETE)", stmt):
        return False
    stem = Path(str(path)).stem.lower() if path is not None else ""
    return bool(re.search(r"(?i)['\"]/?admin(?:/|['\"])", stmt)) or stem in {"admin", "admin.routes", "adminroutes"}


def _cs_no_ambient_credential(path, text: str) -> bool:
    """A whole ASP.NET app (composition root in the walk) that configures no cookie / Identity / session / Windows
    sign-in: a forged cross-site POST carries no credential, so there is no CSRF."""
    from .projectfacts import proves_absent, proves_fact
    return path is not None and proves_fact(path, "cs_app_root") and \
        proves_absent(path, ("cs_cookie_auth",), text)


def _non_auth_cookie_name(text: str, line: int) -> bool:
    """The flagged cookie options belong to a preference cookie (theme, language, consent) set with explicit options:
    the cookie call whose argument span holds the flagged line, not just the nearest one."""
    code = _blank_comments(text, "csharp")
    lstart = _line_start(code, line)
    lend = code.find("\n", lstart)
    lend = len(code) if lend < 0 else lend
    for c in re.finditer(r"(?:Cookies\.Append|\.cookie|\bsetcookie|\bsetrawcookie|Cookie::queue|Cookie::make|\bcookie)\s*"
                         r"\(\s*['\"]([^'\"]+)['\"]", code[max(0, lstart - 2000):lend]):
        open_ = max(0, lstart - 2000) + c.end() - len(c.group(0)) + c.group(0).index("(")
        close = _paren_end(code, open_)
        if open_ <= lend and close >= lstart:
            span = code[open_:close + 1]
            return bool(re.search(r"(?i)\bfalse\b", span)) and bool(NON_AUTH_COOKIE_RE.match(c.group(1)))
    return False


def _paren_end(code: str, open_: int) -> int:
    depth, quote, i = 0, None, open_
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(code)


def _role_copied_from_stored_record(text: str, line: int) -> bool:
    """`req.session.role = user.role` where `user` was loaded through the model (a lookup), or created from an object
    literal that sets no role / admin key and spreads no request data: the server-side value goes to the session."""
    ln = text.split("\n")[line - 1]
    m = re.search(r"=\s*(?P<obj>\w+)\??\.(?:role|roles|isAdmin|is_admin)\b\s*;?\s*$", ln)
    if not m or re.search(r"\breq(?:uest)?\.(?:body|query|params)\b", ln):
        return False
    before = _line_start_slice(text, line)
    a = list(re.finditer(r"(?:const|let|var)\s+" + re.escape(m.group("obj")) +
                         r"\s*=\s*await\s+[\w.]+\.(?P<op>create|insert\w*|save|findOne|findById|findUnique|findFirst|"
                         r"findByPk|findOneBy|first)\s*\(", before))
    if not a:
        return False
    open_ = a[-1].end() - 1
    args = before[open_ + 1:_paren_end(before, open_)]
    if re.search(r"\breq(?:uest)?\s*\.\s*(?:body|query|params)\b|\.\.\.", args):
        return False
    if a[-1].group("op") in {"create", "save"} or a[-1].group("op").startswith("insert"):
        if not re.fullmatch(r"\s*\{.*\}\s*", args, re.S):
            return False  # created from a variable: its keys are unknown
        if re.search(r"(?i)\b(?:role|roles|isAdmin|is_admin|admin|permissions?|scopes?)\b\s*[:,}]", args):
            return False
    return True


def _line_start_slice(text: str, line: int) -> str:
    return "\n".join(text.split("\n")[:line - 1])


def _node_safe_error_text(text: str, line: int) -> bool:
    """err.expose ? err.message : '...' (http-errors marks client-safe messages), or the 400 answer of a webhook
    signature check (the library's fixed text)."""
    ln = text.split("\n")[line - 1]
    if re.search(r"\b(\w+)\.expose\s*\?\s*\1\.message\s*:", ln):
        return True
    if not re.search(r"status\s*\(\s*400\s*\)", ln):
        return False
    before = _blank_comments(_line_start_slice(text, line), "nodejs")
    tries = list(re.finditer(r"\btry\s*\{", before))
    if not tries:
        return False
    t = tries[-1]
    body = before[t.end() - 1:_block_end(before, t.end() - 1) + 1]
    calls = re.findall(r"(?:\.|\b)(\w+)\s*\(", body)
    return bool(calls) and all(c in {"constructEvent", "constructEventAsync", "verifyHeader", "verifySignature"}
                               for c in calls) and re.search(r"\bcatch\b", before[t.start():]) is not None


def _php_log_keyed_fields_only(text: str, line: int) -> bool:
    """Log::x('...', ['email_domain' => strstr($credentials['email'], '@')]): the credential bag is only read at
    non-secret keys; no secret-named key or variable is written."""
    stmt = _statement_at(_blank_comments(text, "php"), line)
    if not re.search(r"\bLog::|\blogger\(|->(?:info|notice|warning|error|debug)\s*\(", stmt):
        return False
    if re.search(r"\$request->(?:all|input|post|except)\s*\(\s*\)|\$_(?:POST|REQUEST)\b(?!\s*\[)", stmt):
        return False
    rest = re.sub(r"\$\w+\[\s*['\"](?P<k>[\w-]+)['\"]\s*\]",
                  lambda m: "X" if not SENSITIVE_RE.search(m.group("k")) else "$secret", stmt)
    rest = re.sub(r"\$this\s*->\s*\w+|\$\w+\s*->\s*(?:ip|id|getKey|userAgent|url|path|method)\s*\(\s*\)|"
                  r"\$\w+\s*->\s*(?:id|email|name|uuid)\b(?!\s*\()", "X", rest)
    if re.search(r"\$\w+", rest):
        return False  # a whole variable / bag is logged too
    return not re.search(r"\$\w*(?:password|passwd|secret|token|credential|cvv|card)\w*", rest, re.I) and \
        not re.search(r"(?i)['\"](?:password|token|secret|cvv)['\"]\s*=>", rest)


def refine(lang: str, path, text: str, findings: list[dict]) -> list[dict]:
    if lang not in MODULE or not findings:
        return findings
    out = []
    for f in findings:
        rule, line = f.get("rule"), int(f.get("line") or 0)
        if f.get("file"):  # finding routed to another file: its text is not this one
            out.append(f)
            continue
        if rule in {"CERT_VALIDATION_DISABLED", "INSECURE_COOKIE"} and line and dev_gated(text, line, lang):
            continue
        if rule == "LOG_SENSITIVE_DATA" and line and (log_only_derived(text, line) or
                                                     (lang == "php" and _php_log_keyed_fields_only(text, line))):
            continue
        if rule == "EXCEPTION_DETAILS_IN_RESPONSE" and line and _client_message_4xx(text, line):
            continue
        if rule == "CSRF_MISSING" and lang == "csharp" and _cs_no_ambient_credential(path, text):
            continue
        if rule == "MASS_ASSIGNMENT_ROLE" and line and _role_copied_from_stored_record(text, line):
            continue
        if rule == "INSECURE_COOKIE" and line and _non_auth_cookie_name(text, line):
            continue
        if rule in {"EXCEPTION_DETAILS_IN_RESPONSE", "XSS_RAW_HTML"} and lang == "nodejs" and line and \
                _node_safe_error_text(text, line):
            continue
        if rule == "SQL_INJ" and lang == "csharp" and f.get("severity") == "low" and "constants/locals" in str(f.get("guard")):
            src_ = re.sub(r"\(built in .*$", "", str(f.get("source") or ""))  # drop "(built in X() line N)"
            names = [n for n in re.split(r"[^\w]+", src_) if n]
            if names and all(_cs_fixed_lookup(text, n) for n in names):
                continue
        if rule == "SQL_INJ" and lang == "php" and line:
            ln = text.split("\n")[line - 1]
            dq = " ".join(re.findall(r'"((?:[^"\\]|\\.)*)"', ln))
            interp = set(re.findall(r"\$(\w+)", dq))
            if interp and all(_php_allowlisted(text, v, _line_start(text, line)) for v in interp) and \
                    not re.search(r"\.\s*\$|\$\w+\s*\.", ln):
                continue
        if rule == "SQL_INJ" and lang == "nodejs" and f.get("severity") == "low":
            names = [n for n in re.split(r"[^\w$]+", str(f.get("source") or "")) if n]
            if names and all(_js_literal_only(text, n) for n in names):
                continue
        if rule == "HARDCODED_SECRET" and lang == "php" and line and _php_validation_rule(text, line):
            continue
        if rule == "ENDPOINT_NO_AUTH" and lang == "php" and line and \
                php_controllers_guarded(path, text, _statement_at(text, line)):
            continue
        if rule == "SECURITY_HEADER_MISSING" and lang == "csharp" and str(f.get("source", "")).startswith("X-Frame") and \
                re.search(r"\bAdd(?:ControllersWithViews|RazorPages|Mvc)\s*\(", text) and \
                "SuppressXFrameOptionsHeader" not in text and _cs_views_post_forms(path):
            continue  # MVC / Razor Pages antiforgery sends X-Frame-Options: SAMEORIGIN with every form it renders
        if rule == "ADMIN_ROUTE_NO_ROLE" and lang == "php" and line and _php_role_middleware(_statement_at(text, line)):
            continue
        if rule == "ADMIN_ROUTE_NO_ROLE" and lang == "csharp" and line:
            at = _cs_class_authorize_line(text, line)
            if at != line and line - at > 3:  # the access decision is the class attribute: point there too
                g = dict(f)
                g["line"] = at
                out.append(g)
        if rule == "ENDPOINT_NO_AUTH" and f.get("severity") == "low" and line and _admin_write_route(path, text, line):
            f = dict(f)
            f["severity"] = "medium"  # r4: a write / delete route under an administrative path, no authentication
        out.append(f)
    return out


def _cs_views_post_forms(path) -> bool:
    """The project's Razor views / pages render POST forms (each one gets an antiforgery token, and with it the
    X-Frame-Options: SAMEORIGIN header). Full scans only."""
    from .projectfacts import walk_allowed
    if path is None or not walk_allowed():
        return False
    from .globallimit import project_root
    root = project_root(Path(str(path)))
    n = 0
    for pat in ("Views/**/*.cshtml", "Pages/**/*.cshtml", "*/Views/**/*.cshtml", "*/Pages/**/*.cshtml"):
        for f in root.glob(pat):
            n += 1
            if n > 300:
                return False
            try:
                t = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if re.search(r"<form\b[^>]*method\s*=\s*[\"']post", t, re.I):
                return True
    return False


def _php_role_middleware(chain: str) -> bool:
    """A middleware entry besides the login one that names a role / admin gate: ['auth:sanctum', 'admin'],
    'role:admin', 'is_admin', EnsureUserIsAdmin::class."""
    m = re.search(r"middleware\s*\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", chain)
    if not m:
        return False
    items = re.findall(r"['\"]([^'\"]+)['\"]|(\w+)::class", m.group(1))
    names = [a or b for a, b in items]
    return any(re.search(r"(?i)admin|role|staff|permission|ability|can:|superuser", x) and not re.fullmatch(r"auth(?::\w+)?", x)
               for x in names)


def _cs_class_authorize_line(text: str, line: int) -> int:
    """Line of the bare class-level [Authorize] above the finding (the access decision), else the finding's line."""
    head = text[:_line_start(text, line)]
    cls = list(re.finditer(r"\bclass\s+\w+", head))
    if not cls:
        return line
    before = head[:cls[-1].start()]
    m = list(re.finditer(r"\[\s*Authorize\s*(?:\(\s*\))?\s*\]", before))
    if m and _line_of(text, cls[-1].start()) - _line_of(text, m[-1].start()) <= 4:
        return _line_of(text, m[-1].start())
    return line


# ------------------------------------------------------------------ detection helpers
def _finding(lang, rule, line, sev, source, guard, sink, reason):
    f = make_finding(rule, line, severity=sev, source=short(source, 90), guard=guard, sink=sink, reason=reason)
    f["module"] = MODULE[lang]
    return f


STORED_PW = r"(?:[\w$]+(?:\??\.|->))+(?:password|Password|passwd|pass|PasswordHash|password_hash|passwordHash|pwd|Pwd)\b"
PRESENTED_PW = (r"(?:(?:req|request)\.body\.password|\$request->(?:input\(\s*['\"]password['\"]\s*\)|password|get\(\s*['\"]"
                r"password['\"]\s*\))|\$credentials\[\s*['\"]password['\"]\s*\]|\$data\[\s*['\"]password['\"]\s*\]|"
                r"\$_POST\[\s*['\"]password['\"]\s*\]|(?:req|request|model|input|dto|body|login|creds|credentials)"
                r"\.(?:password|Password)\b|\$password\b|(?<![\w.$>])password\b|(?<![\w.$>])Password\b)")
CMP = r"\s*(?:===?|!==?)\s*"


def _plaintext_compare(lang, text, code, out):
    rx = re.compile(r"(?P<a>" + STORED_PW + r")" + CMP + r"(?P<b>" + PRESENTED_PW + r")|(?P<c>" + PRESENTED_PW + r")" +
                    CMP + r"(?P<d>" + STORED_PW + r")|(?P<e>" + STORED_PW + r")\s*\.\s*Equals\s*\(\s*(?P<f>" +
                    PRESENTED_PW + r")")
    for m in rx.finditer(code):
        stored = m.group("a") or m.group("d") or m.group("e") or ""
        presented = m.group("b") or m.group("c") or m.group("f") or ""
        if stored.split(".")[-1].split(">")[-1] == presented.split(".")[-1].split(">")[-1] and \
                re.match(r"(?:req|request|model|input|dto|body|\$request)", stored):
            continue  # two request fields (password == passwordConfirm style)
        if re.search(r"(?i)confirm|repeat|new_?password|old_?password", stored + presented):
            continue
        line = _line_of(code, m.start())
        ln = text.split("\n")[line - 1]
        if re.search(r"(?i)hash\s*\(|bcrypt|password_verify|Hash::check|compare\s*\(|Verify", ln):
            continue
        out.append(_finding(lang, "AUTH_PLAINTEXT_PASSWORD", line, "high", ln.strip(),
                            "stored password compared with the presented one as plain strings",
                            "login / credential check",
                            "Passwords must be stored hashed (bcrypt / Argon2 / PasswordHasher) and checked with the "
                            "hasher's verify function; a plain comparison means they are stored in clear text."))
        return


def _master_password(lang, text, code, out, findings):
    have = {f["line"] for f in findings if f.get("rule") in {"HARDCODED_SECRET", "AUTH_BYPASS_PATTERN"}}
    lit = r"(?P<q>['\"])(?P<v>[^'\"\n]{6,})(?P=q)"
    rx = re.compile(r"(?P<p>" + PRESENTED_PW + r")" + CMP + lit + r"|" + lit.replace("q>", "q2>").replace("v>", "v2>")
                    .replace("(?P=q)", "(?P=q2)") + CMP + r"(?P<p2>" + PRESENTED_PW + r")")
    for m in rx.finditer(code):
        v = m.group("v") or m.group("v2") or ""
        if re.fullmatch(r"(?i)(?:\*+|x+|undefined|null|password|changeme|your[_ -]?password)", v) or " " in v.strip():
            continue
        line = _line_of(code, m.start())
        if line in have or re.search(r"typeof\s*\(?\s*$", code[max(0, m.start() - 12):m.start()]):
            continue
        ln = text.split("\n")[line - 1]
        out.append(_finding(lang, "AUTH_MASTER_PASSWORD", line, "high", ln.strip(),
                            "the presented password is compared with a literal",
                            "login / credential check",
                            "A hard-coded master password opens every account to whoever reads the code. Remove it; "
                            "support access goes through audited impersonation, not a shared password."))
        return


STUB_NAME_RE = re.compile(r"(?i)^(?:verify|validate|check|is_?valid|confirm)_?\w*?(?:otp|code|token|password|pin|"
                          r"signature|credential|totp|mfa|2fa|twofactor|captcha|hmac|sms|email_?code)s?\w*$")
FUNC_RE = {
    "csharp": re.compile(r"(?:public|private|internal|protected)[\w\s<>]*?\bbool\s+(?P<name>\w+)\s*\([^)]*\)\s*(?:\{|=>)"),
    "php": re.compile(r"function\s+(?P<name>\w+)\s*\([^)]*\)\s*(?::\s*\??bool\s*)?\{"),
    "nodejs": re.compile(r"(?:function\s+(?P<name>\w+)\s*\([^)]*\)\s*\{|(?P<name2>\w+)\s*(?:=|:)\s*(?:async\s*)?"
                         r"(?:function\s*)?\([^)]*\)\s*(?:=>\s*)?\{|^\s*(?:async\s+)?(?P<name3>\w+)\s*\([^)]*\)\s*\{)",
                         re.M),
}


def _stub_true(lang, text, code, out, findings):
    have = {f["line"] for f in findings if f.get("rule") in {"AUTH_BYPASS_PATTERN"}}
    rx = FUNC_RE[lang]
    for m in rx.finditer(code):
        name = m.group("name") if lang != "nodejs" else (m.group("name") or m.group("name2") or m.group("name3"))
        if not name:
            continue
        if not STUB_NAME_RE.match(name):
            cls = list(re.finditer(r"\bclass\s+(\w+)", code[:m.start()]))
            if not (cls and re.match(r"(?i)^(?:verify|validate|check|is_?valid)\w*$", name) and
                    STUB_NAME_RE.match("verify" + cls[-1].group(1))):
                continue
        if code[m.end() - 2:m.end()] == "=>":
            em = re.match(r"\s*true\s*;", code[m.end():])
            if em:
                line = _line_of(code, m.end())
                if not any(abs(line - h) <= 3 for h in have):
                    out.append(_finding(lang, "AUTH_STUB_ALWAYS_TRUE", line, "high", f"{name}() => true",
                                        "verification stub accepts every code / token / password",
                                        "authentication check", "This check grants access to any input. Implement "
                                        "the verification (or fail closed until it exists)."))
            continue
        open_ = m.end() - 1
        depth, i = 0, open_
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = code[open_ + 1:i]
        stmts = [s.strip() for s in body.split("\n") if s.strip()]
        if len(stmts) != 1 or not re.fullmatch(r"return\s+(?:true|Task\.FromResult\s*\(\s*true\s*\))\s*;?", stmts[0]):
            continue
        line = _line_of(code, open_ + 1 + body.find("return"))
        if line in have or any(abs(line - h) <= 3 for h in have):
            continue
        out.append(_finding(lang, "AUTH_STUB_ALWAYS_TRUE", line, "high", f"{name}(): return true",
                            "verification stub accepts every code / token / password", "authentication check",
                            "This check grants access to any input. Implement the verification (or fail closed until "
                            "it exists)."))


# ------------------------------------------------------------------ C#
HDR_CS_RE = re.compile(r"Request\.Headers(?:\.ContainsKey\s*\(\s*\"(?P<a>X-[\w-]+)\"\s*\)|\s*\[\s*\"(?P<b>X-[\w-]+)\"\s*\]"
                       r"[^;{]*?==\s*\"[^\"]*\"|\.TryGetValue\s*\(\s*\"(?P<c>X-[\w-]+)\")")
GRANT_CS_RE = re.compile(r"context\.User\s*=|HttpContext\.User\s*=|ClaimTypes\.Role\s*,\s*\"Admin|SignInAsync\s*\(")
SECRET_NAME_CS = re.compile(r"(?i)(?:secret|password|passwd|apikey|api_key|signingkey|signing_key|jwtkey|jwt_key|"
                            r"tokenkey|privatekey|private_key|clientsecret|encryptionkey|encryption_key|hmackey|"
                            r"secretkey|secret_key|accesskey|access_key|masterkey|master_key)$")
PLACEHOLDER_RE = re.compile(r"(?i)change.?me|your|example|placeholder|dummy|sample|test|xxx|todo|<|\*{3}|^\s*$")


def _key_like(v: str) -> bool:
    return len(v) >= 16 and not PLACEHOLDER_RE.search(v) and bool(re.search(r"[A-Za-z]", v)) and \
        bool(re.search(r"\d", v)) and " " not in v


def _cs_analyze(path, text, code, findings, out):
    # hard-coded secret in a secret-named local / field
    have = {f["line"] for f in findings if f.get("rule") in {"HARDCODED_SECRET", "CONFIG_HARDCODED_SECRET"}}
    for m in re.finditer(r"\b(?:var|string|const\s+string|static\s+readonly\s+string|readonly\s+string)\s+(?P<n>\w+)\s*=\s*"
                         r"\"(?P<v>[^\"\n]+)\"\s*;", code):
        n, v = m.group("n"), m.group("v")
        if not SECRET_NAME_CS.search(n) or not _key_like(v) or re.search(r"(?i)header|name|path|route|url|claim", n):
            continue
        line = _line_of(code, m.start())
        if line not in have:
            out.append(_finding("csharp", "HARDCODED_SECRET", line, "high", f"{n} = \"<literal>\"",
                                "secret-looking literal in source", "credentials / signing key",
                                "Read the key from configuration / a secret store (user-secrets, Key Vault, environment) "
                                "and fail at startup when it is missing."))
    for m in re.finditer(r"SymmetricSecurityKey\s*\(\s*Encoding\.\w+\.GetBytes\s*\(\s*\"(?P<v>[^\"\n]+)\"\s*\)", code):
        line = _line_of(code, m.start())
        if _key_like(m.group("v")) or len(m.group("v")) >= 12 and line not in have:
            out.append(_finding("csharp", "HARDCODED_SECRET", line, "high", "SymmetricSecurityKey(\"<literal>\")",
                                "JWT signing key is a literal", "token signing",
                                "Anyone with the code can mint valid tokens. Load the key from configuration."))
    # header switch that grants a user / role
    for m in HDR_CS_RE.finditer(code):
        line = _line_of(code, m.start())
        window = code[m.start():m.start() + 600]
        if GRANT_CS_RE.search(window) and not re.search(r"(?i)configuration|_options|options\.|secret|apikey|Compare", window[:200]):
            hdr = m.group("a") or m.group("b") or m.group("c")
            out.append(_finding("csharp", "AUTH_BYPASS_PATTERN", line, "high", f"request header '{hdr}'",
                                "a client-chosen header sets the user / role", "authentication",
                                "Any caller can send this header and become that user. Remove the switch; use a real "
                                "authentication scheme for support / debug access."))
            break
    # developer exception page outside a development check
    for m in re.finditer(r"\.UseDeveloperExceptionPage\s*\(\s*\)", code):
        line = _line_of(code, m.start())
        if not dev_gated(text, line, "csharp"):
            out.append(_finding("csharp", "DEV_MODE_IN_PRODUCTION", line, "medium", "app.UseDeveloperExceptionPage()",
                                "developer exception page enabled in every environment", "error responses",
                                "Stack traces, source lines and configuration leak to any visitor. Enable it only "
                                "inside `if (app.Environment.IsDevelopment())`."))
    # whole login / credential request object serialized into a log line
    have_log = {f["line"] for f in findings if f.get("rule") == "LOG_SENSITIVE_DATA"}
    for m in re.finditer(r"(?:_?logger|_log|Log)\.(?:Log\w*|Information|Warning|Debug|Error|Trace|Info|Warn)\s*\((?P<a>[^;]*)\)\s*;",
                         code):
        args = m.group("a")
        ser = re.search(r"Serialize\s*\(\s*(\w+)\s*[,)]", args)
        obj = ser.group(1) if ser else None
        if obj is None and re.search(r"\{@\w+\}", args):
            tail = [a.strip() for a in args.split(",")[1:]]
            obj = next((a for a in tail if re.fullmatch(r"\w+", a)), None)
        if not obj:
            continue
        head = code[:m.start()]
        sig = list(re.finditer(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?:\{|=>)", head))
        ptype = None
        for sm in reversed(sig[-3:]):
            pm = re.search(r"(\w+)\??\s+" + re.escape(obj) + r"\b", sm.group(1))
            if pm:
                ptype = pm.group(1)
                break
        if ptype and re.search(r"(?i)login|signin|register|signup|credential|password|auth\w*request|token", ptype):
            line = _line_of(code, m.start())
            if line not in have_log:
                out.append(_finding("csharp", "LOG_SENSITIVE_DATA", line, "medium", f"{ptype} {obj} serialized into a log",
                                    "the whole credential request (password included) is logged", "application log",
                                    "Log the user id or e-mail only; never the request that carries the password."))
    # DataTable.Compute of request data
    dt_vars = set(re.findall(r"\b(?:DataTable|var)\s+(\w+)\s*=\s*new\s+(?:System\.Data\.)?DataTable\b", code)) | \
        set(re.findall(r"\bDataTable\s+(\w+)\b", code))
    for m in re.finditer(r"(?:\b(?P<recv>\w+)|new\s+(?:System\.Data\.)?DataTable\s*\(\s*\))\s*\.Compute\s*\(\s*(?P<a>[\w.]+)\s*,", code):
        if m.group("recv") and m.group("recv") not in dt_vars:
            continue  # only DataTable.Compute evaluates expressions; GpoEngine.Compute(...) is a plain method
        a = m.group("a")
        head = code[:m.start()]
        sig = list(re.finditer(r"(?:public|private|protected|internal)[^;{=]*?\(([^)]*)\)\s*(?:=>|\{)", head))
        if sig and re.search(r"\b" + re.escape(a.split(".")[0]) + r"\b", sig[-1].group(1)) and \
                re.search(r"\[(?:From\w+|Http\w+)|ControllerBase|: Controller\b", code):
            out.append(_finding("csharp", "CODE_INJECTION", _line_of(code, m.start()), "high", f"Compute({a}, ...)",
                                "request value evaluated as an expression", "DataTable.Compute",
                                "DataTable.Compute evaluates expression syntax from the caller; parse the formula with "
                                "a closed grammar or map it to predefined operations."))
            break


# ------------------------------------------------------------------ PHP
HDR_PHP_RE = re.compile(r"\$request->(?:header|headers->get)\(\s*['\"](?P<h>X-[\w-]+)['\"]\s*\)|"
                        r"\$_SERVER\[\s*['\"](?P<h2>HTTP_X_\w+)['\"]\s*\]")
GRANT_PHP_RE = re.compile(r"Auth::(?:setUser|login|loginUsingId|onceUsingId)|auth\(\)->(?:setUser|login|loginUsingId)|"
                          r"->setUserResolver|is_admin['\"]?\s*(?:=>|=)\s*true")


def _php_analyze(path, text, code, findings, out):
    p = Path(str(path)) if path else None
    name = p.name.lower() if p else ""
    # header switch
    for m in HDR_PHP_RE.finditer(code):
        window = code[m.start():m.start() + 400]
        if GRANT_PHP_RE.search(window) and not re.search(r"config\(|env\(|hash_equals", window[:200]):
            out.append(_finding("php", "AUTH_BYPASS_PATTERN", _line_of(code, m.start()), "high",
                                f"request header '{m.group('h') or m.group('h2')}'",
                                "a client-chosen header logs the caller in as another user / admin", "authentication",
                                "Any caller can send this header. Remove the switch; support access goes through audited "
                                "impersonation."))
            break
    # auth cookie with secure / httpOnly false
    for m in re.finditer(r"(?:->cookie|\bcookie|Cookie::queue|Cookie::make|\bsetcookie)\s*\(\s*['\"](?P<n>[\w.-]+)['\"]"
                         r"(?P<args>[^;]*?)\)\s*;", code):
        if not re.search(r"(?i)token|session|auth|jwt|remember|sid", m.group("n")):
            continue
        args = [a.strip() for a in re.split(r",(?![^(\[]*[)\]])", m.group("args"))[1:]]
        if len(args) >= 6 and (args[4].lower() == "false" or args[5].lower() == "false"):
            line = _line_of(code, m.start())
            if not dev_gated(text, line, "php"):
                out.append(_finding("php", "INSECURE_COOKIE", line, "medium", f"cookie '{m.group('n')}' secure/httpOnly false",
                                    "auth cookie readable from JavaScript or sent over HTTP", "browser cookie",
                                    "Send auth cookies with secure: true, httpOnly: true and a SameSite mode."))
    # expired / invalid token decoded without verification
    for m in re.finditer(r"catch\s*\(\s*\\?(?:[\w\\]*\\)?(?P<e>ExpiredException|SignatureInvalidException|"
                         r"BeforeValidException|\w*Exception)\s+\$\w+\s*\)\s*\{(?P<b>[^}]*)\}", code):
        b = m.group("b")
        if re.search(r"urlsafeB64Decode|base64_decode\s*\(\s*(?:strtr\s*\()?explode|jsonDecode\s*\(", b) and \
                re.search(r"JWT::decode|->decode\(", code):
            off = m.start("b") + re.search(r"urlsafeB64Decode|base64_decode|jsonDecode", b).start()
            out.append(_finding("php", "JWT_VALIDATION_DISABLED", _line_of(code, off), "high",
                                f"catch ({m.group('e')}): payload decoded without verification",
                                "a token that failed verification is still accepted", "JWT authentication",
                                "Fail closed: return 401 when JWT::decode throws; never read the claims of an "
                                "unverified token."))
    # env('X_PASSWORD', '<real default>') in config files
    if p is not None and p.parent.name == "config":
        for m in re.finditer(r"env\(\s*['\"](?P<k>\w*(?:PASSWORD|SECRET|_KEY|TOKEN)\w*)['\"]\s*,\s*['\"](?P<v>[^'\"]+)['\"]\s*\)",
                             code):
            v = m.group("v")
            if re.search(r"(?i)PUBLISHABLE|PUBLIC|^STRIPE_KEY$|_PK$|SITE_KEY", m.group("k")) or \
                    re.match(r"pk_(?:live|test)_", v):
                continue  # publishable / public keys ship to the browser by design
            if PLACEHOLDER_RE.search(v) or len(v) < 8 or re.fullmatch(r"(?i)secret|password|root|forge|homestead|"
                                                                     r"laravel|null|base64:", v):
                continue
            out.append(_finding("php", "HARDCODED_SECRET", _line_of(code, m.start()), "high",
                                f"env('{m.group('k')}', '<literal>')", "real credential as the default value",
                                "configuration", "The default is used whenever the variable is missing and it is "
                                "committed with the code. Leave the default empty (or null) and set the value in .env."))
        if name == "app.php":
            for m in re.finditer(r"['\"]debug['\"]\s*=>\s*(?:true|env\(\s*['\"]APP_DEBUG['\"]\s*,\s*true\s*\))", code):
                out.append(_finding("php", "DEV_MODE_IN_PRODUCTION", _line_of(code, m.start()), "medium",
                                    "'debug' => true", "debug mode on in every environment", "error pages",
                                    "Debug pages expose stack traces, environment values and queries. Use "
                                    "env('APP_DEBUG', false)."))
    # Blade::render of request data
    for m in re.finditer(r"Blade::render\s*\(\s*(?P<a>\$request->(?:input|get|query|post)\([^)]*\)|\$request->\w+|"
                         r"\$_(?:GET|POST|REQUEST)\[[^\]]+\]|\$\w+)", code):
        a = m.group("a")
        ok = a.startswith(("$request", "$_"))
        if not ok:
            src = re.search(r"\$" + re.escape(a[1:]) + r"\s*=\s*([^;]+);", code[:m.start()])
            ok = bool(src and re.search(r"\$request->|\$_(?:GET|POST|REQUEST)", src.group(1)))
        if ok:
            out.append(_finding("php", "CODE_INJECTION", _line_of(code, m.start()), "high", f"Blade::render({a})",
                                "request data compiled as a Blade template", "template engine (PHP code)",
                                "A Blade template can run arbitrary PHP (@php, {{ }} expressions). Render fixed "
                                "templates and pass the user's text as data."))
    # admin middleware that checks only the login
    if p is not None and "middleware" in str(p.parent).lower().replace("\\", "/").split("/")[-1].lower():
        cls = re.search(r"class\s+(\w*(?:Admin|Staff|Role)\w*)", code)
        h = re.search(r"function\s+handle\s*\([^)]*\)[^{]*\{", code)
        if cls and h:
            body = code[h.end():]
            from .web import ROLE_RE
            if not ROLE_RE.search(body) and not re.search(r"(?i)admin|role|staff|permission|can\(", body):
                u = re.search(r"\$request->user\(\)|auth\(\)->(?:check|user)\(\)|Auth::(?:check|user)\(\)", body)
                if u:
                    out.append(_finding("php", "ADMIN_ROUTE_NO_ROLE", _line_of(code, h.end() + u.start()), "low",
                                        f"middleware {cls.group(1)}", "checks only that a user is signed in",
                                        "admin routes", "The admin middleware lets every signed-in user through; check "
                                        "the admin role / flag here."))
    # Laravel route files: admin routes outside any auth group, admin groups without middleware
    if p is not None and p.parent.name == "routes" and not _php_routes_file_mounted_with_auth(p):
        _php_routes(code, out, path)


PHP_CTRL_GUARD_RE = re.compile(r"""->middleware\(\s*\[?\s*['"](?:auth|can:|role:|admin)|new\s+Middleware\(\s*['"]"""
                               r"""(?:auth|can:|role:|admin)|#\[(?:Middleware|Authorize|IsGranted)|->authorize\(|Gate::""")


def php_controllers_guarded(path, routes_code: str, chunk: str) -> bool:
    """Every controller a route chunk names declares its own auth middleware (constructor ->middleware('auth'),
    HasMiddleware, attributes). Reads the controller files under the project's app/ folder."""
    if path is None:
        return False
    from .projectfacts import walk_allowed
    if not walk_allowed():
        return False
    names = set(re.findall(r"(\w+)::class", chunk))
    if not names:
        return False
    from .globallimit import project_root
    root = project_root(Path(str(path)))
    uses = {}
    for m in re.finditer(r"^\s*use\s+([\w\\]+?)(?:\s+as\s+(\w+))?\s*;", routes_code, re.M):
        fq = m.group(1)
        uses[m.group(2) or fq.split("\\")[-1]] = fq
    for n in names:
        fq = uses.get(n)
        if not fq or not fq.startswith("App\\"):
            return False
        f = root / "app" / Path(*fq.split("\\")[1:]).with_suffix(".php")
        try:
            t = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False
        if not PHP_CTRL_GUARD_RE.search(t):
            return False
    return True


LARAVEL_AUTH_MW_RE = re.compile(r"^(?:auth(?::[\w,]+)?|can:[\w.,:-]+|role:[\w|,.-]+)$")


def _chain_has_auth(chain: str) -> bool:
    """Route::middleware(['web', 'auth'])->prefix(...) chain: one exact auth / can: / role: middleware name."""
    if not re.match(r"\s*(?:<\?php\s*)?Route\s*::", chain):
        return False
    for mw in re.finditer(r"->middleware\s*\(|Route\s*::\s*middleware\s*\(", chain):
        args = chain[mw.end():]
        depth, k = 1, 0
        while k < len(args) and depth:
            depth += {"(": 1, ")": -1}.get(args[k], 0)
            k += 1
        if any(LARAVEL_AUTH_MW_RE.match(n) for n in re.findall(r"['\"]([^'\"]+)['\"]", args[:k])):
            return True
    return False


def _stmt_start(t: str, pos: int) -> int:
    return max(t.rfind(";", 0, pos), t.rfind("{", 0, pos), t.rfind("}", 0, pos)) + 1


def _php_routes_file_mounted_with_auth(p: Path) -> bool:
    """Every place that loads this route file (Route::...->group(base_path('routes/x.php')), require / include of it
    inside a group closure) sits behind an auth / can: / role: middleware, and there is at least one."""
    from .projectfacts import walk_allowed
    if not walk_allowed():
        return False
    from .globallimit import project_root
    root = project_root(p)
    try:
        rel = p.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return False
    cands = [root / "bootstrap" / "app.php"] + list((root / "app" / "Providers").glob("*.php"))[:20] + \
        [f for f in (root / "routes").glob("*.php") if f != p][:20]
    ref = re.compile(r"(?:base_path\(\s*['\"]" + re.escape(rel) + r"['\"]|__DIR__\s*\.\s*['\"]/(?:\.\./)?(?:" +
                     re.escape(rel) + "|" + re.escape(p.name) + r")['\"])")
    loads = covered = 0
    for f in cands:
        try:
            t = _blank_comments(f.read_text(encoding="utf-8", errors="ignore"), "php")
        except OSError:
            continue
        for r_ in ref.finditer(t):
            if "__DIR__" in r_.group(0) and "../" not in r_.group(0) and f.parent.resolve() != p.parent.resolve():
                continue  # __DIR__.'/x.php' from another folder is another file
            loads += 1
            ok = False
            # direct: Route::middleware([...])->...->group(<ref>)
            g = list(re.finditer(r"->group\s*\(", t[:r_.start()]))
            if g and not re.search(r"[;{}]", t[g[-1].end():r_.start()]):
                ok = _chain_has_auth(t[_stmt_start(t, g[-1].start()):g[-1].start()])
            else:  # inside a group closure: any enclosing closure chain with auth
                for gm in re.finditer(r"->group\s*\(\s*function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?\{", t[:r_.start()]):
                    if _block_end(t, gm.end() - 1) > r_.start() and \
                            _chain_has_auth(t[_stmt_start(t, gm.start()):gm.start()]):
                        ok = True
                        break
            covered += ok
    return loads > 0 and covered == loads


def _php_routes(code: str, out: list, path=None):
    AUTH_MW = re.compile(r"""middleware\s*\(\s*\[?[^)]*['"](?:auth|auth:\w+|verified|can:|role:|admin)""")
    ADMIN_PATH = re.compile(r"""(?i)['"]/?admin\b|prefix\s*\(\s*['"]/?admin""")
    stack: list[bool] = []  # per open brace: True when it is the body of a group with auth middleware
    stmt_start = 0
    i, n = 0, len(code)
    reported = 0
    while i < n:
        c = code[i]
        if c in "\"'":
            j = code.find(c, i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == "{":
            header = code[stmt_start:i]
            stack.append(bool(re.search(r"->group\s*\(|Route::group\s*\(", header) and AUTH_MW.search(header)))
            if re.search(r"->group\s*\(|Route::group\s*\(", header) and ADMIN_PATH.search(header) and \
                    not AUTH_MW.search(header) and not any(stack[:-1]) and reported < 1 and \
                    not php_controllers_guarded(path, code, code[i:_block_end(code, i)]):
                m = re.search(r"Route\s*::", header)
                pos = stmt_start + (m.start() if m else 0)
                out.append(_finding("php", "ENDPOINT_NO_AUTH", _line_of(code, pos), "low", "admin route group",
                                    "no auth middleware on the group or around it", "admin endpoints",
                                    "Wrap the admin group in auth + an admin role middleware."))
                reported += 1
            stmt_start = i + 1
        elif c == "}":
            if stack:
                stack.pop()
            stmt_start = i + 1
        elif c == ";":
            stmt = code[stmt_start:i]
            m = re.search(r"Route\s*::\s*(?:get|post|put|patch|delete|any|match|resource|apiResource)\s*\(", stmt)
            if m and ADMIN_PATH.search(stmt) and not AUTH_MW.search(stmt) and not any(stack) and \
                    "->group" not in stmt and reported < 1 and not php_controllers_guarded(path, code, stmt):
                out.append(_finding("php", "ENDPOINT_NO_AUTH", _line_of(code, stmt_start + m.start()), "low",
                                    short(stmt.strip(), 80), "admin route outside every auth group",
                                    "admin endpoint", "Move the route into the auth + admin middleware group."))
                reported += 1
            stmt_start = i + 1
        i += 1


def _block_end(code: str, open_: int) -> int:
    depth = 0
    for i in range(open_, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(code)


# ------------------------------------------------------------------ Node


def _node_require_map(code: str) -> dict[str, str]:
    out = {}
    for m in re.finditer(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"](\.[^'\"]+)['\"]\s*\)", code):
        out[m.group(1)] = m.group(2)
    for m in re.finditer(r"import\s+(\w+)\s+from\s+['\"](\.[^'\"]+)['\"]", code):
        out[m.group(1)] = m.group(2)
    # destructured / named imports: const { a, b: c } = require('./m'); import { a, b as c } from './m'
    for m in re.finditer(r"(?:(?:const|let|var)\s*\{(?P<a>[^}]*)\}\s*=\s*require\(\s*|import\s*\{(?P<b>[^}]*)\}\s*from\s*)"
                         r"['\"](?P<s>\.[^'\"]+)['\"]", code):
        for part in (m.group("a") or m.group("b")).split(","):
            names = re.findall(r"\w+", part)
            if names:
                out.setdefault(names[-1], m.group("s"))
    return out


def _resolve_js(base: Path, spec: str) -> Path | None:
    p = (base / spec)
    for cand in (p, p.with_suffix(".js"), p.with_suffix(".ts"), p.with_suffix(".mjs"), p / "index.js", p / "index.ts"):
        try:
            if cand.is_file():
                return cand
        except OSError:
            return None
    return None


def _router_guarded(rtext: str, rpath: Path | None = None) -> tuple[bool, bool]:
    """(auth, role) applied router-wide (router.use guards), on every route, or by an inline check that rejects."""
    code = _blank_comments(rtext, "nodejs")
    rreq = _node_require_map(code)
    base = rpath.parent if rpath is not None else None
    use_args = [x for m in re.finditer(r"\brouter\.use\s*\((?P<a>[^;]*)\)\s*;", code) for x in _split_args(m.group("a"))]
    auth = any(_node_auth_guard(x, rreq, base) for x in use_args) or \
        bool(re.search(r"if\s*\(\s*!\s*req\.(?:user|session\.user\w*)\s*\)[^;]{0,80}(?:40[13]|login)", code))
    role = any(_node_role_guard(x) for x in use_args) or \
        bool(re.search(r"req\.(?:user|session\.user)\??\.(?:role|roles|isAdmin|is_admin)\b\s*(?:!==?|===?|\.includes|\))", code))
    if not auth:
        heads = [_split_args(r)[1:-1] for r in re.findall(r"router\.(?:get|post|put|patch|delete)\s*\(([^;]*)\)\s*;", code)]
        auth = bool(heads) and all(any(_node_auth_guard(x, rreq, base) for x in h) for h in heads)
    return auth, role


def _node_analyze(path, text, code, findings, out):
    from .projectfacts import walk_allowed
    if path is None or not walk_allowed():
        return
    p = Path(str(path))
    # routes registered before `router.use(auth...)` in the same router
    use = re.search(r"\brouter\.use\s*\(\s*(?P<args>[^;]*)\)\s*;", code)
    req = _node_require_map(code)
    if use and not re.search(r"['\"]", use.group("args").split(",")[0]) and \
            any(_node_auth_guard(x, req, p.parent) for x in _split_args(use.group("args"))):
        for m in re.finditer(r"\brouter\.(?:get|post|put|patch|delete)\s*\((?P<a>\s*['\"][^'\"]*['\"]\s*,[^;]*)\)\s*;",
                             code[:use.start()]):
            if any(_node_auth_guard(x, req, p.parent) for x in _split_args(m.group("a"))[1:-1]):
                continue
            out.append(_finding("nodejs", "ENDPOINT_NO_AUTH", _line_of(code, m.start()), "medium",
                                short(m.group(0), 70), "route registered before router.use(auth...)",
                                "endpoint", "Express applies router.use() only to routes registered after it: move "
                                "the guard above this route or add it to the route."))
            break
    _node_router_side(p, code, out)
    # mounts: app.use('/admin...', [mw...], router)
    req = _node_require_map(code)
    for m in re.finditer(r"\b(?:app|server|api|router)\.use\s*\(\s*['\"](?P<path>[^'\"]*)['\"]\s*,(?P<rest>[^;]*?)\)\s*;",
                         code):
        mpath = m.group("path")
        if not re.search(r"(?i)(?:^|/)admin\b", mpath):
            continue
        recv = re.match(r"\s*\.?\s*(\w+)", code[m.start():]).group(1)
        cov_auth, cov_role = _node_mount_covered(code, m.start(), mpath, recv, req, p.parent)
        parts = [a.strip() for a in m.group("rest").split(",") if a.strip()]
        if not parts:
            continue
        ident, mws = parts[-1], " ".join(parts[:-1])
        target = req.get(ident)
        rtext = ""
        if target:
            rp = _resolve_js(p.parent, target)
            if rp is not None:
                try:
                    rtext = rp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    rtext = ""
        if not rtext:
            continue
        r_auth, r_role = _router_guarded(rtext, rp)
        mw_list = _split_args(m.group("rest"))[:-1]
        auth = cov_auth or any(_node_auth_guard(x, req, p.parent) for x in mw_list) or r_auth
        role = cov_role or any(_node_role_guard(x) for x in mw_list) or r_role
        line = _line_of(code, m.start())
        if not auth:
            out.append(_finding("nodejs", "ENDPOINT_NO_AUTH", line, "medium", f"app.use('{mpath}', {ident})",
                                "admin router mounted without authentication", "admin endpoints",
                                "Mount the admin router behind auth and an admin role check."))
        elif not role:
            out.append(_finding("nodejs", "ADMIN_ROUTE_NO_ROLE", line, "low", f"app.use('{mpath}', {mws}, {ident})",
                                "login required, but no role / admin check", "admin endpoints",
                                "Any signed-in user reaches the admin router; add a role check."))


# ------------------------------------------------------------------ analyze entry
def analyze(lang: str, path, text: str, findings: list[dict] | None = None) -> list[dict]:
    if lang not in MODULE:
        return []
    findings = findings or []
    if path is not None and re.search(r"(?i)(?:^|[\\/])(?:tests?|__tests__|spec|fixtures?)[\\/]|\.(?:test|spec)\.\w+$",
                                       str(path)):
        return []
    code = _blank_comments(text, lang)
    out: list[dict] = []
    _plaintext_compare(lang, text, code, out)
    _master_password(lang, text, code, out, findings)
    _stub_true(lang, text, code, out, findings)
    _cors_reflect(lang, text, code, out, findings)
    if lang == "csharp":
        _cs_analyze(path, text, code, findings, out)
    elif lang == "php":
        _php_analyze(path, text, code, findings, out)
        _php_more(path, text, code, findings + out, out)
    else:
        _node_analyze(path, text, code, findings, out)
        _node_more(path, text, code, findings + out, out)
    from . import sec_r4  # r4 detections (card data in logs, client-sent role, credential file modes, C# bulk bind)
    sec_r4.analyze(lang, code, findings, out, _finding)
    have = {(f.get("rule"), f.get("line")) for f in findings}
    return [f for f in out if (f["rule"], f["line"]) not in have]


ORIGIN_SRC = (r"(?:req\.headers\.origin|req\.get\(\s*['\"]origin['\"]\s*\)|req\.header\(\s*['\"]origin['\"]\s*\)|"
              r"\$request->header\(\s*['\"]Origin['\"]\s*\)|\$request->headers->get\(\s*['\"]Origin['\"]\s*\)|"
              r"\$_SERVER\[\s*['\"]HTTP_ORIGIN['\"]\s*\]|Request\.Headers\[\s*\"Origin\"\s*\]|Request\.Headers\.Origin)")


def _cors_reflect(lang, text, code, out, findings):
    m = re.search(r"Access-Control-Allow-Origin['\"]\s*,\s*(?P<v>[^;\n]*)", code, re.I)
    if not m:
        return
    v = m.group("v")
    origin_var = None
    if not re.search(ORIGIN_SRC, v, re.I):
        vm = re.match(r"\s*(\$?\w+)", v)
        if not vm:
            return
        origin_var = vm.group(1)
        if not re.search(re.escape(origin_var) + r"\s*=\s*" + ORIGIN_SRC, code, re.I):
            return
    if not re.search(r"Access-Control-Allow-Credentials['\"]\s*,\s*['\"]?true", code, re.I):
        return
    if re.search(r"(?i)allow(?:ed)?_?(?:list|origins)|whitelist|trusted|in_array|\.includes\s*\(|\.has\s*\(|"
                 r"Contains\s*\(|ALLOWED", code):
        return
    if any(f.get("rule") == "CORS_PERMISSIVE" for f in findings):
        return
    out.append(_finding(lang, "CORS_PERMISSIVE", _line_of(code, m.start()), "high",
                        "Access-Control-Allow-Origin = request Origin, credentials allowed",
                        "every origin is echoed back with credentials", "CORS policy",
                        "Any website can call the API with the victim's cookies. Echo the origin only when it is in an "
                        "explicit allow-list."))


# ------------------------------------------------------------------ raw template output of user content
USER_FIELD_RE = re.compile(r"(?i)^(?:body|comment|comments|content|message|text|bio|description|note|notes|review|"
                           r"title|name|author|username|reply|subject|summary|caption|query|q|search|feedback)$")
SAFE_FIELD_RE = re.compile(r"(?i)html|rendered|markdown|sanitiz|safe|purif|clean|svg|icon|csrf|script|json|widget|"
                           r"embed|partial|layout|slot")
TEMPLATE_RAW = {
    "blade": re.compile(r"\{!!\s*(?P<e>.*?)\s*!!\}", re.S),
    "ejs": re.compile(r"<%-\s*(?P<e>.*?)\s*-?%>", re.S),
}


SANITIZER_CALL_RE = re.compile(r"(?:\\?Mews\\Purifier\\Facades\\)?Purifier::clean|clean|Purify::clean|"
                               r"DOMPurify\.sanitize|sanitizeHtml|filterXSS|e|htmlspecialchars|htmlentities|"
                               r"escapeHtml|_\.escape|validator\.escape|he\.encode|he\.escape")


def _whole_call(e: str) -> bool:
    """`e` is exactly one call of a known sanitizer / escaper: name( ... ) whose closing ')' ends the expression."""
    m = re.match(r"(?:" + SANITIZER_CALL_RE.pattern + r")\s*\(", e)
    if not m:
        return False
    depth, quote, esc = 0, None, False
    for i in range(m.end() - 1, len(e)):
        c = e[i]
        if quote:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                quote = None
            continue
        if c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i == len(e) - 1
    return False


USER_ACCESS_RE = re.compile(r"\$?\w+(?:->|\?->|\.)(\w+)\b(?!\s*\()")


def _top_level(e: str) -> str:
    """The expression with every parenthesised call argument and string literal removed."""
    out, depth, quote = [], 0, None
    for c in e:
        if quote:
            quote = None if c == quote else quote
            continue
        if c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            out.append(c)
    return "".join(out)


def _partly_unsanitized(e: str) -> bool:
    """A user-content field written raw next to other output (`clean($a->body) . $a->body`), or passed to a
    sanitizer-looking function vetgate does not know (`sanitizeFoo($c->body)`): it cannot be shown to be cleaned."""
    if _whole_call(e):
        return False
    top = _top_level(e)
    if any(USER_FIELD_RE.match(f) and not SAFE_FIELD_RE.search(f) for f in USER_ACCESS_RE.findall(top)):
        return True
    m = re.fullmatch(r"([\w:.\\]+)\s*\((.*)\)", e, re.S)
    if m and _top_level(e).strip() != m.group(1).strip():
        m = None  # more than one call at the top level: handled above
    return bool(m and re.search(r"(?i)saniti|clean|purif|escape", m.group(1)) and
                any(USER_FIELD_RE.match(f) for f in USER_ACCESS_RE.findall(m.group(2))))


def template_raw_output(kind: str, text: str, findings: list[dict] | None = None, path=None) -> list[dict]:
    """{!! $comment->body !!} / <%- c.body %>: stored user text written without escaping (XSS_RAW_HTML, low)."""
    have = {f.get("line") for f in (findings or []) if f.get("rule") == "XSS_RAW_HTML"}
    out = []
    module = "php-security" if kind == "blade" else "html-security"
    for m in TEMPLATE_RAW[kind].finditer(text):
        e = m.group("e").strip()
        if _whole_call(e):
            continue  # the whole expression is one sanitizer call
        while True:  # formatting helpers keep the raw text: nl2br($x->body) is $x->body
            w = re.fullmatch(r"(?:nl2br|trim|ucfirst|Str::limit|\\?Illuminate\\Support\\Str::limit|strtoupper|"
                             r"wordwrap)\s*\(\s*(.+?)\s*(?:,[^()]*)?\)", e)
            if not w:
                break
            e = w.group(1)
        if kind == "ejs" and re.match(r"include\b|body\b\s*$", e):
            continue  # partials; `<%- body %>` is the layout slot of express-ejs-layouts
        req = re.match(r"(?:req|request)\.(?:query|params|body)\.\w+$|\$_(?:GET|POST|REQUEST)\[", e)
        fm = re.fullmatch(r"\$?[\w]+(?:(?:\.|->|\?->)\w+|\[['\"]\w+['\"]\])*(?:\.|->|\?->)(\w+)|"
                          r"\$?\w+\[['\"](\w+)['\"]\]", e)
        field = (fm.group(1) or fm.group(2)) if fm else None
        if not req and not (field and USER_FIELD_RE.match(field) and not SAFE_FIELD_RE.search(e)) and \
                not _partly_unsanitized(e):
            continue
        line = text.count("\n", 0, m.start()) + 1
        if line in have:
            continue
        f = make_finding("XSS_RAW_HTML", line, severity="medium" if req else "low", source=short(e, 60),
                         guard=("{!! !!} skips Blade escaping" if kind == "blade" else "<%- %> skips EJS escaping"),
                         sink="HTML output",
                         reason="User-written text is sent as raw HTML, so a stored <script> runs in every reader's "
                                "browser. Use the escaping output ({{ }} / <%= %>) or sanitize the HTML first.")
        f["module"] = module
        out.append(f)
    return out


# ------------------------------------------------------------------ C# admin write action in a slice
def cs_admin_write_in_slice(node, src: bytes, path, method_attrs: set) -> bool:
    """ENDPOINT_NO_AUTH keeps reporting a write action of an admin-looking controller even when the scan holds only a
    slice of the app (no composition root, no auth anywhere): an admin surface with no visible access control is the
    defect the rule exists for. A proven global policy still silences it."""
    from .authscope import is_admin_scope
    from .languages.csharp.common import enclosing, node_text
    from .languages.csharp.security import _route_template
    from .projectfacts import proves_fact
    if proves_fact(path, "cs_global_authz"):
        return False
    if not method_attrs & {"HttpDelete", "HttpPut", "HttpPatch", "HttpPost", "HttpDeleteAttribute", "HttpPutAttribute",
                           "HttpPatchAttribute", "HttpPostAttribute"}:
        return False
    cls = enclosing(node, {"class_declaration"})
    name = cls.child_by_field_name("name") if cls is not None else None
    return is_admin_scope(_route_template(node, src), node_text(name, src) if name is not None else "",
                          _route_template(cls, src) if cls is not None else "")


def _node_router_side(p: Path, code: str, out: list):
    """A router module whose only mount (in an app file next to it) is an admin path without auth middleware, while
    the router itself authenticates nothing: report its first write route."""
    if not re.search(r"\bRouter\s*\(", code) or re.search(r"\bapp\.use\s*\(", code):
        return
    if _router_guarded(code, p)[0]:
        return
    w = re.search(r"\brouter\.(?:delete|post|put|patch)\s*\(", code)
    if not w:
        return
    cands = []
    for d in (p.parent, p.parent.parent):
        try:
            cands += [f for f in d.iterdir() if f.suffix in {".js", ".ts", ".mjs"} and f != p][:30]
        except OSError:
            pass
    for f in cands:
        try:
            t = _blank_comments(f.read_text(encoding="utf-8", errors="ignore"), "nodejs")
        except OSError:
            continue
        for ident, spec in _node_require_map(t).items():
            rp = _resolve_js(f.parent, spec)
            if rp is None or rp.resolve() != p.resolve():
                continue
            treq = _node_require_map(t)
            for m in re.finditer(r"\b(?P<recv>\w+)\.use\s*\(\s*['\"](?P<path>[^'\"]*)['\"]\s*,(?P<rest>[^;]*?)\b" +
                                 re.escape(ident) + r"\s*\)", t):
                rest = _split_args(m.group("rest"))  # the router itself is outside the match
                if re.search(r"(?i)(?:^|/)admin\b", m.group("path")) and \
                        not any(_node_auth_guard(x, treq, f.parent) for x in rest) and \
                        not _node_mount_covered(t, m.start(), m.group("path"), m.group("recv"), treq, f.parent)[0]:
                    out.append(_finding("nodejs", "ENDPOINT_NO_AUTH", _line_of(code, w.start()), "medium",
                                        f"router mounted at '{m.group('path')}' ({f.name})",
                                        "admin router without authentication on the mount or in the router",
                                        "admin endpoint", "Mount the router behind auth + an admin role check."))
                    return


# ------------------------------------------------------------------ r3b: more idioms (Node / PHP)
def _node_more(path, text, code, findings, out):
    have = {(f.get("rule"), f.get("line")) for f in findings}
    # header switch that sets the session / request user (support impersonation)
    for m in re.finditer(r"(?:req\.get|req\.header)\(\s*['\"](?P<h>x-[\w-]+)['\"]\s*\)|req\.headers\[\s*['\"](?P<h2>x-[\w-]+)['\"]\s*\]",
                         code, re.I):
        window = code[m.start():m.start() + 400]
        g = re.search(r"req\.(?:session\.)?user\s*=\s*\{[^}]*\}|req\.session\.user(?:Id)?\s*=", window)
        if g and not re.search(r"process\.env|timingSafeEqual|config\.", window[:g.start()]):
            line = _line_of(code, m.start() + g.start())
            if not any(f.get("rule") == "AUTH_BYPASS_PATTERN" for f in findings):
                out.append(_finding("nodejs", "AUTH_BYPASS_PATTERN", line, "high",
                                    f"request header '{m.group('h') or m.group('h2')}'",
                                    "a client-chosen header sets the signed-in user", "authentication",
                                    "Any caller can send this header and become that user. Remove it; support access "
                                    "goes through audited impersonation."))
            break
    # token that failed verification decoded and used anyway
    for m in re.finditer(r"catch\s*(?:\(\s*\w*\s*\))?\s*\{", code):
        end = _block_end(code, m.end() - 1)
        b = code[m.end():end]
        d = re.search(r"jwt\.decode\s*\(", b)
        if d and re.search(r"jwt\.verify\s*\(", code[:m.start()]) and re.search(r"next\s*\(\s*\)|req\.user\s*=", b):
            line = _line_of(code, m.end() + d.start())
            if ("JWT_VALIDATION_DISABLED", line) not in have:
                out.append(_finding("nodejs", "JWT_VALIDATION_DISABLED", line, "high",
                                    "jwt.decode() in the catch of jwt.verify()",
                                    "a token that failed verification is still accepted", "JWT authentication",
                                    "Fail closed: answer 401 when jwt.verify throws; never trust decoded claims."))
            break
    # whole request body logged on a login / password route
    if re.search(r"(?i)['\"]/(?:api/)?(?:auth/)?(?:login|signin|sign-in|register|signup|password|reset)", code):
        for m in re.finditer(r"\b(?:console\.(?:log|info|debug|warn)|logger\.\w+|log\.\w+)\s*\((?P<a>[^;]*)\)\s*;", code):
            if re.search(r"\breq\.body\b(?!\s*(?:\.|\[|\?\.))", m.group("a")):
                line = _line_of(code, m.start())
                if ("LOG_SENSITIVE_DATA", line) not in have:
                    out.append(_finding("nodejs", "LOG_SENSITIVE_DATA", line, "medium", "req.body logged",
                                        "the whole sign-in body (password included) is written to the log",
                                        "application log", "Log the user id / e-mail only."))
                break
    # cors({ origin: (o, cb) => cb(null, o || true), credentials: true })
    for m in re.finditer(r"cors\s*\(\s*\{(?P<b>[^;]*?)\}\s*\)", code, re.S):
        b = m.group("b")
        if re.search(r"credentials\s*:\s*true", b) and \
                re.search(r"origin\s*:\s*(?:function\s*)?\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*(?:=>)?\s*\{?\s*(?:return\s+)?\2\s*\(\s*null\s*,\s*(?:\1|true)\b", b) and \
                not re.search(r"includes|indexOf|allow|whitelist|test\(|match\(|endsWith|has\(", b):
            line = _line_of(code, m.start())
            if not any(f.get("rule") == "CORS_PERMISSIVE" for f in findings):
                out.append(_finding("nodejs", "CORS_PERMISSIVE", line, "high", "origin callback accepts every origin",
                                    "any origin is allowed with credentials", "CORS policy",
                                    "Check the origin against an explicit allow-list in the callback."))
            break
    # admin router guarded by authentication only
    p = Path(str(path)) if path else None
    if p is not None and re.search(r"(?i)admin", p.stem):
        use = re.search(r"\brouter\.use\s*\(\s*(?P<a>[^;]*)\)\s*;", code)
        if use and any(_node_auth_guard(x, _node_require_map(code), p.parent) for x in _split_args(use.group("a"))) \
                and not _router_guarded(code, p)[1]:
            out.append(_finding("nodejs", "ADMIN_ROUTE_NO_ROLE", _line_of(code, use.start()), "low",
                                short(use.group(0), 60), "login required, but no role / admin check",
                                "admin router", "Add an admin role check to the router guard."))


def _php_more(path, text, code, findings, out):
    have = {(f.get("rule"), f.get("line")) for f in findings}
    for m in re.finditer(r"config\s*\(\s*\[\s*['\"]app\.debug['\"]\s*=>\s*true", code):
        line = _line_of(code, m.start())
        if not dev_gated(text, line, "php"):
            out.append(_finding("php", "DEV_MODE_IN_PRODUCTION", line, "medium", "config(['app.debug' => true])",
                                "debug mode switched on at runtime in every environment", "error pages",
                                "Debug pages expose stack traces, environment values and queries."))
    if re.search(r"(?i)login|authenticat|password|LoginRequest|Auth::attempt", code):
        for m in re.finditer(r"(?:Log::|logger\(\)->|Log::channel\([^)]*\)->)\w+\s*\((?P<a>[^;]*)\)\s*;", code):
            a = m.group("a")
            ex = re.search(r"\$request->except\(\s*(?P<l>[^)]*)\)", a)
            whole = re.search(r"\$request->(?:all|input|post)\(\s*\)", a) or (ex and "password" not in ex.group("l"))
            if whole:
                line = _line_of(code, m.start())
                if ("LOG_SENSITIVE_DATA", line) not in have:
                    out.append(_finding("php", "LOG_SENSITIVE_DATA", line, "medium", short(m.group(0), 70),
                                        "the whole sign-in request (password included) is logged", "application log",
                                        "Log the user id / e-mail only."))
                break
    p = Path(str(path)) if path else None
    if p is not None and p.name == "cors.php":
        if re.search(r"['\"]supports_credentials['\"]\s*=>\s*true", code):
            m = re.search(r"['\"]allowed_origins_patterns['\"]\s*=>\s*\[(?P<l>[^\]]*)\]", code)
            if m and any(re.fullmatch(r"(?:#|/|~)\^?(?:https?\??|\(https\?\)|https\?|\.\*)?(?::\/\/|:\\/\\/)?\.\*\$?(?:#|/|~)\w*",
                                      v.strip()) for v in re.findall(r"['\"]([^'\"]+)['\"]", m.group("l"))):
                if not any(f.get("rule") == "CORS_PERMISSIVE" for f in findings):
                    out.append(_finding("php", "CORS_PERMISSIVE", _line_of(code, m.start()), "high",
                                        "allowed_origins_patterns matches every origin", "credentials supported",
                                        "CORS policy", "List the trusted origins; a catch-all pattern with credentials "
                                        "lets any site call the API as the user."))


def _js_const_literal_table(text: str, name: str) -> bool:
    m = re.search(r"\bconst\s+" + re.escape(name) + r"\s*=\s*(?:Object\.freeze\(\s*)?\{(?P<b>[^{}]*)\}", text)
    if not m:
        return False
    entries = [e.strip() for e in m.group("b").split(",") if e.strip()]
    return bool(entries) and all(re.fullmatch(r"""(?:\w+|'[^']*'|"[^"]*")\s*:\s*(?:'[^']*'|"[^"]*")""", e)
                                 for e in entries)


def _js_literal_only(text: str, var: str) -> bool:
    """`var` only ever holds string literals: `const v = T[k] || T.x` / `T[k] ?? 'lit'` over a const table of
    literals, or a `let v = '...'` reassigned to literals only."""
    v = re.escape(var)
    m = re.search(r"\bconst\s+" + v + r"\s*=\s*(\w+)\s*\[[^\]]+\]\s*(?:\|\||\?\?)\s*(?:\1\.\w+|'[^']*'|\"[^\"]*\")\s*;", text)
    if m:
        return _js_const_literal_table(text, m.group(1))
    decl = re.search(r"\blet\s+" + v + r"\s*=\s*('[^']*'|\"[^\"]*\"|`[^`$]*`)\s*;", text)
    if not decl:
        return False
    for a in re.finditer(r"(?<![\w$.])" + v + r"\s*(?:\+?=)(?!=)\s*([^;]+);", text):
        if not re.fullmatch(r"'[^']*'|\"[^\"]*\"|`[^`$]*`", a.group(1).strip()):
            return False
    return True


AUTH_GUARD_NAME_RE = re.compile(r"^(?:requireAuth|requireAuthentication|requireLogin|requireUser|requireSession|"
                                r"authenticate|authenticateJWT|authenticateJwt|authenticateToken|authenticateUser|"
                                r"isAuthenticated|ensureAuthenticated|ensureLoggedIn|isLoggedIn|verifyToken|verifyJwt|"
                                r"verifyJWT|verifyAccessToken|authMiddleware|authGuard|checkJwt|checkAuth|protect|jwtAuth|"
                                r"authRequired|requireJwt)$")
OPTIONAL_GUARD_RE = re.compile(r"(?i)optional|maybe|soft|attach|load|parse|decode|log|trace|audit|try")
ROUTER_IDENT_RE = re.compile(r"(?i)(?:routes?|router|routers|controller|api|app)$")
REJECTS_RE = re.compile(r"status\s*\(\s*40[13]\s*\)|sendStatus\s*\(\s*40[13]\s*\)|Unauthori[sz]ed|"
                        r"redirect\s*\(\s*['\"][^'\"]*login")


def _js_function_body(text: str, name: str) -> str | None:
    m = re.search(r"(?:function\s+" + re.escape(name) + r"\s*\([^)]*\)|(?:const|let|var)\s+" + re.escape(name) +
                  r"\s*=\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*(?:=>)?)\s*\{", text)
    if not m:
        return None
    return text[m.end() - 1:_block_end(text, m.end() - 1) + 1]


def _verified_rejecting(name: str, req: dict, base: Path | None) -> bool:
    """The imported function `name` answers 401 / 403 (or redirects to login) and calls next(): a guard."""
    if base is None or name not in req:
        return False
    rp = _resolve_js(base, req[name])
    if rp is None:
        return False
    try:
        body = _js_function_body(_blank_comments(rp.read_text(encoding="utf-8", errors="ignore"), "nodejs"), name)
    except OSError:
        return False
    return bool(body and REJECTS_RE.search(body) and re.search(r"\bnext\s*\(", body))


def _node_auth_guard(expr: str, req: dict, base: Path | None = None) -> bool:
    """A middleware expression that is an authentication guard: passport.authenticate(...), express-jwt, a known guard
    name, or an imported function verified to reject unauthenticated requests. Router / routes identifiers, optional /
    logging / token-parsing middleware never count."""
    e = expr.strip()
    if re.fullmatch(r"passport\.authenticate\s*\([^;]*\)", e) or \
            re.fullmatch(r"(?:expressjwt|expressJwt|jwt)\s*\(\s*\{[^;]*\}\s*\)", e):
        return True
    m = re.fullmatch(r"(\w+)(?:\s*\([^()]*\))?", e)
    if not m:
        return False
    name = m.group(1)
    if OPTIONAL_GUARD_RE.search(name) or ROUTER_IDENT_RE.search(name):
        return False
    return bool(AUTH_GUARD_NAME_RE.match(name)) or _verified_rejecting(name, req, base)


ROLE_GUARD_RE = re.compile(r"^(?:requireRoles?|hasRole|hasAnyRole|hasRoles|isAdmin|requireAdmin|ensureAdmin|adminOnly|"
                           r"onlyAdmin|authorize|authorizeRoles?|can|checkRoles?|checkPermissions?|requirePermissions?|"
                           r"permit|allowRoles?|restrictTo|roleGuard|isStaff|requireStaff)\b")


def _node_role_guard(expr: str) -> bool:
    e = expr.strip()
    return bool(ROLE_GUARD_RE.match(e)) and not ROUTER_IDENT_RE.search(e.split("(")[0])


def _node_mount_covered(code: str, pos: int, mpath: str, recv: str = "app", req: dict | None = None,
                        base: Path | None = None) -> tuple[bool, bool]:
    """(authenticated, role-checked) by earlier `<recv>.use(...)` calls on the same receiver, without a path or with a
    prefix of this mount path. A prefixed call's last argument is the mounted handler, never a guard."""
    req = req or {}
    auth = role = False
    for m in re.finditer(r"\b" + re.escape(recv) + r"\.use\s*\((?P<a>[^;]*)\)\s*;", code[:pos]):
        a = m.group("a").strip()
        pm = re.match(r"['\"]([^'\"]*)['\"]\s*,(.*)", a, re.S)
        if pm:
            prefix = pm.group(1)
            if not (mpath == prefix or mpath.startswith(prefix.rstrip("/") + "/")):
                continue
            mws = _split_args(pm.group(2))
            last = mws.pop() if mws else ""
            # the last argument is what gets mounted: it counts only when it is itself a known guard by name
            if re.fullmatch(r"passport\.authenticate\s*\([^;]*\)", last) or \
                    (AUTH_GUARD_NAME_RE.match(last) and not ROUTER_IDENT_RE.search(last)) or \
                    (mws and _node_role_guard(last)):
                mws.append(last)
        else:
            mws = _split_args(a)
        for x in mws:
            if auth and _node_role_guard(x):
                role = True
            elif _node_auth_guard(x, req, base):
                auth = True
    return auth, role


def _split_args(a: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in a:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out
