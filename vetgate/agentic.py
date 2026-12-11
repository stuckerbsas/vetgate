"""Rules for shortcuts coding agents take, shared by the C#, Node.js / TypeScript and PHP packs.

Each pack passes its tree-sitter root; the rules run on per-function / per-catch text with comments and string
contents masked (same byte layout as the source), so code inside strings and comments never matches.

AUTH_BYPASS_PATTERN        high    auth / token / signature check whose whole body is `return true` while it takes
                                   input (verifyToken(t) { return true; }, canActivate(ctx) => true)
                           medium  auth code that skips the check behind a dev-environment test or a skip-auth switch
                                   (if (process.env.NODE_ENV !== 'production') return next();, if (SKIP_AUTH) ...)
BROAD_CATCH_SILENT_RETURN  medium  catch-all in an auth / token / permission function that returns true / next():
                                   the check fails open
                           low     catch-all in a check / validate / guard function that returns true / an allow value
                                   or the unchecked input. null, false, [], "", default and sentinels are quiet.
NOT_IMPLEMENTED_STUB       low     NotImplementedException / throw new Error("not implemented") / an empty function
                                   whose only content is a TODO comment
GATE_BYPASS                low     the code silences a check: bare @ts-ignore / @ts-nocheck (a reason after it or
                                   an explaining comment next to it is accepted), block / file wide eslint-disable,
                                   bare #pragma warning disable, psalm / phpcs blanket ignores, nosemgrep, any
                                   vetgate-ignore, git `--no-verify` / HUSKY=0 in code. One-line silences with no rule
                                   named (eslint-disable-line, bare phpstan-ignore-line, NOSONAR) are reported by the
                                   hook only (options["scope"] == "diff"); vendored / generated files are skipped
TEST_WEAKENED              low     (test files) skipped / focused tests, always-true assertions, empty test bodies

GATE_BYPASS and TEST_WEAKENED carry `escalate: True`: the post-edit hook shows them once, with cause and fix, when
they appear on a line the agent just changed (vetgate/hook.py); everywhere else they stay ordinary low findings.
"""
from __future__ import annotations

import re
from pathlib import Path

from .core import make_finding, short
from .payments import tokens

COMMENT_TYPES = {"comment"}
STRING_TYPES = {
    "csharp": {"string_literal", "verbatim_string_literal", "raw_string_literal", "interpolated_string_expression",
               "character_literal"},
    "nodejs": {"string", "template_string"},
    "php": {"string", "encapsed_string", "heredoc", "nowdoc"},
}
FUNCTION_TYPES = {
    "csharp": {"method_declaration", "local_function_statement"},
    "nodejs": {"function_declaration", "function_expression", "arrow_function", "method_definition",
               "generator_function_declaration", "function"},
    "php": {"function_definition", "method_declaration", "anonymous_function", "arrow_function"},
}
CATCH_TYPES = {"catch_clause"}
THROW_TYPES = {"throw_statement", "throw_expression"}
IF_TYPES = {"if_statement"}

AUTH_WORDS = {
    "auth", "authorize", "authorise", "authorized", "authorised", "authenticate", "authenticated", "authentication",
    "authorization", "authorisation", "token", "jwt", "signature", "sig", "hmac", "password", "passwd", "credential",
    "credentials", "permission", "permissions", "permitted", "access", "role", "roles", "admin", "session", "login",
    "webhook", "otp", "totp", "mfa", "captcha", "csrf", "apikey", "ownership", "claims",
}
AUTH_VERBS = {"verify", "validate", "check", "authorize", "authorise", "authenticate", "ensure", "require", "is",
              "has", "can", "assert"}
AUTH_EXACT = {"canactivate", "authorize", "authorise", "authenticate", "isauthorized", "isauthenticated",
              "handlerequirementasync"}
STUB_CLASS_RE = re.compile(r"(?i)noop|allowall|allow_all|permissive|fake|mock|stub|dummy|null(?:auth|object)|test")


def is_auth_name(name: str) -> bool:
    """verifyToken / check_permission / isAuthorized / canActivate: a function whose job is an access decision."""
    t = _auth_tokens(name)
    if not t:
        return False
    if "".join(t) in AUTH_EXACT:
        return True
    if t[0] == "can" and len(t) > 1 and t[1] in CAN_VERBS:  # canEdit / can_delete: Laravel / CASL permission checks
        return True
    return t[0] in AUTH_VERBS and bool(set(t[1:]) & AUTH_WORDS)


def _auth_tokens(name: str) -> list[str]:
    t = tokens(name)
    if "api" in t and "key" in t:
        t = t + ["apikey"]
    return t


def mentions_auth(name: str) -> bool:
    return bool(set(_auth_tokens(name)) & AUTH_WORDS) or "".join(tokens(name)) in AUTH_EXACT


CAN_VERBS = {"edit", "delete", "update", "view", "manage", "access", "read", "write", "create", "modify", "remove",
             "publish", "approve", "administer", "administrate", "impersonate"}
# Auth work inside the function itself: what makes a dev-environment early exit an auth bypass (a rate limiter or an
# HTTPS redirect with the same `if (dev) return next()` is not one).
AUTH_EVIDENCE_RE = re.compile(
    r"(?i)authoriz|authenticat|\bjwt\b|bearer|api[-_]?key|\btoken\b|verify(?:Token|Jwt|Signature)|"
    r"\b401\b|\b403\b|Unauthorized|Forbidden|User\.Identity|->user\(\)|\bsession\b|isLoggedIn|passport\.")


# ------------------------------------------------------------------ masking

def _blank(buf: bytearray, a: int, b: int) -> None:
    for i in range(a, b):
        if buf[i] not in (10, 13):
            buf[i] = 32


def mask(root, src: bytes, lang: str) -> tuple[bytes, list, list]:
    """(source with comments and string contents blanked, comment nodes, string nodes). Quotes are kept, so an empty
    string still reads as `""` and a non-empty one as `"   "`."""
    buf = bytearray(src)
    comments, strings = [], []
    stypes = STRING_TYPES[lang]
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in COMMENT_TYPES:
            comments.append(n)
            _blank(buf, n.start_byte, n.end_byte)
            continue
        if n.type in stypes:
            strings.append(n)
            if n.end_byte - n.start_byte > 2:
                _blank(buf, n.start_byte + 1, n.end_byte - 1)
                # `${x}` / `{x}` / "$x" inside a string are code: keep them visible
                sub = [n]
                while sub:
                    c = sub.pop()
                    if c is not n and c.type in INTERPOLATION_TYPES:
                        buf[c.start_byte:c.end_byte] = src[c.start_byte:c.end_byte]
                        continue
                    sub.extend(c.children)
            continue
        stack.extend(n.children)
    return bytes(buf), comments, strings


INTERPOLATION_TYPES = {"template_substitution", "interpolation", "variable_name", "member_access_expression",
                       "subscript_expression", "dynamic_variable_name"}


def _text(src: bytes, n) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore")


def _line(n) -> int:
    return n.start_point[0] + 1


def _fn_line(fn) -> int:
    """Line of the function's name (C# attributes and decorators start the node earlier)."""
    nm = fn.child_by_field_name("name")
    return _line(nm if nm is not None else fn)


def _walk(root, types: set):
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in types:
            yield n
        stack.extend(reversed(n.children))


# ------------------------------------------------------------------ functions

def fn_name(fn, src: bytes) -> str:
    nm = fn.child_by_field_name("name")
    if nm is not None:
        return _text(src, nm)
    p = fn.parent
    while p is not None and p.type in {"parenthesized_expression", "await_expression"}:
        p = p.parent
    if p is None:
        return ""
    if p.type == "variable_declarator":
        return _text(src, p.child_by_field_name("name")) if p.child_by_field_name("name") is not None else ""
    if p.type == "pair":
        k = p.child_by_field_name("key")
        return _text(src, k).strip("'\"") if k is not None else ""
    if p.type in {"assignment_expression", "public_field_definition", "field_definition"}:
        left = p.child_by_field_name("left") or p.child_by_field_name("name") or p.child_by_field_name("property")
        return _text(src, left).split(".")[-1].split("->")[-1].lstrip("$") if left is not None else ""
    return ""


def _params(fn) -> list:
    ps = fn.child_by_field_name("parameters")
    if ps is None:
        one = fn.child_by_field_name("parameter")
        return [one] if one is not None else []
    return [c for c in ps.children if c.is_named and c.type != "comment"]


def _body(fn):
    return fn.child_by_field_name("body")


def enclosing_fn(node, lang: str):
    types = FUNCTION_TYPES[lang]
    n = node.parent
    while n is not None:
        if n.type in types:
            return n
        n = n.parent
    return None


def _class_name(node, src: bytes) -> str:
    n = node.parent
    while n is not None:
        if n.type in {"class_declaration", "class", "record_declaration", "struct_declaration"}:
            nm = n.child_by_field_name("name")
            return _text(src, nm) if nm is not None else ""
        n = n.parent
    return ""


TRUE_RETURN = r"(?:true|Task\.FromResult\(\s*true\s*\)|ValueTask\.FromResult\(\s*true\s*\)|Promise\.resolve\(\s*true\s*\))"
BLOCK_RETURNS_TRUE_RE = re.compile(rf"^\{{\s*return\s+{TRUE_RETURN}\s*;?\s*\}}$")
EXPR_TRUE_RE = re.compile(rf"^(?:=>\s*)?{TRUE_RETURN}$")


def _returns_only_true(body_masked: str) -> bool:
    s = " ".join(body_masked.split())
    return bool(BLOCK_RETURNS_TRUE_RE.match(s) or EXPR_TRUE_RE.match(s))


# ------------------------------------------------------------------ AUTH_BYPASS_PATTERN

DEV_COND_RE = re.compile(
    r"(?i)\bNODE_ENV\b|IsDevelopment\s*\(|ASPNETCORE_ENVIRONMENT|\bAPP_ENV\b|environment\(\s*['\"](?:local|dev)|"
    r"isLocal\s*\(|\bAPP_DEBUG\b|\bisDev(?:elopment)?\b|__DEV__|\bDEBUG_AUTH\b")
SKIP_FLAG_RE = re.compile(
    r"(?i)\b(?:skip|bypass|disable|disabled|no|ignore)_?(?:auth\w*|login|verif\w*|signature\w*|csrf|permission\w*)\b|"
    r"\b(?:auth|authentication|authorization|csrf|signature)_?(?:disabled|off|bypass(?:ed)?|skip(?:ped)?)\b")
PASS_THROUGH_RE = re.compile(
    r"^\{?\s*(?:return\s+(?:await\s+)?(?:next\s*\(\s*\)|\$next\s*\(\s*\$request\s*\)|true|"
    r"Task\.CompletedTask|_?next\s*\(\s*\w*\s*\))|(?:await\s+)?_?next\s*\(\s*\w*\s*\)\s*;?\s*return\b)")
# browser bundles: a permission helper there only hides UI, the server must enforce the check
CLIENT_DIRS = {"assets", "frontend", "components", "ui"}
SERVER_MARKER_RE = re.compile(rb"""['"]use server['"]|\bexport\s+(?:async\s+)?(?:function|const)\s+(?:loader|action|"""
                              rb"""middleware|getServerSideProps|GET|POST|PUT|PATCH|DELETE)|(?<![A-Za-z0-9])_*(?:req|res|"""
                              rb"""request|response)\s*[.:]|require\(\s*['"](?:express|fs|http)['"]|from\s+['"](?:express|fs|"""
                              rb"""next/server|node:\w+)['"]""")
SERVER_DIRS = {"api", "server", "routes", "middleware", "middlewares", "pages", "app"}


def _client_only(path, src: bytes, lang: str) -> bool:
    """Browser-only JS/TS: a client directory among the nearest folders, no server folder, no server markers."""
    if path is None or lang != "nodejs":
        return False
    near = [p.lower() for p in path.parts[-6:-1]]
    if not CLIENT_DIRS & set(near) or SERVER_DIRS & set(near):
        return False
    return not SERVER_MARKER_RE.search(src) and (b"'use client'" in src or b'"use client"' in src or
                                                 path.suffix.lower() in {".ts", ".js", ".tsx", ".jsx", ".vue"})
AUTH_PATH_RE = re.compile(r"(?i)(?:^|[/\\._-])(?:auth\w*|middlewares?|guards?|policies|permissions?)(?:[/\\._-]|$)")


HEADER_READ_RE = re.compile(r"(?i)\bheaders?\b|\.\s*(?:header|get|hasHeader|ContainsKey|TryGetValue)\s*\(|HTTP_X_")
BACKDOOR_NAME_RE = re.compile(r"(?i)bypass|backdoor|skip[-_]?auth|impersonat|^(?:http_)?x[-_](?:[\w]+[-_])*"
                              r"(?:skip|debug|override|master|god|dev|test|internal|sudo|admin)(?:[-_][\w-]*)?$")
# the header is compared with a configured secret: an internal-token check, not a switch
SECRET_CMP_RE = re.compile(r"(?i)process\.env|\bconfig|configuration|\benv\s*\(|getenv|secret|expected|\btoken\b|"
                           r"\bkey\b|options\.|settings")
GRANT_RE = re.compile(r"\bnext\s*\(|\$next\s*\(|AuthenticateResult\s*\.\s*Success\b|\breturn\s+true\b|"
                      r"\.\s*user\s*=[^=]|\bAuth::(?:login|loginUsingId|setUser|onceUsingId)\b|\.\s*Succeed\s*\(|"
                      r"\bUser\s*=[^=]|Principal\s*=[^=]")
DENY_RE = re.compile(r"\b40[13]\b|\bFail\s*\(|\bForbid\w*\s*\(|Unauthorized|\babort\s*\(|\bthrow\b")


def _backdoor_header(ctext: str, body: str) -> str | None:
    """`if (req.headers['x-dev-bypass'] === '1') { req.user = admin; return next(); }`,
    `if (Request.Headers.ContainsKey("X-Skip-Auth")) return AuthenticateResult.Success(...)`: a client-chosen header
    name that reads like a switch, tested for presence or a fixed value, and a branch that grants access."""
    if not HEADER_READ_RE.search(ctext):
        return None
    names = re.findall(r"['\"]([^'\"]{3,60})['\"]", ctext)
    hit = next((n for n in names if BACKDOOR_NAME_RE.search(n)), None)
    if hit is None:
        return None
    rest = re.sub(r"'[^']*'|\"[^\"]*\"", "''", ctext)
    if SECRET_CMP_RE.search(rest):
        return None
    if not GRANT_RE.search(body) or DENY_RE.search(body):
        return None
    return hit


def _auth_bypass(root, src, masked, lang, path, module):
    out = []
    for fn in _walk(root, FUNCTION_TYPES[lang]):
        name, body = fn_name(fn, src), _body(fn)
        if body is None or not is_auth_name(name) or not _params(fn):
            continue
        if not _returns_only_true(masked[body.start_byte:body.end_byte].decode("utf-8", errors="ignore")):
            continue
        if STUB_CLASS_RE.search(_class_name(fn, src)):
            continue  # AllowAll / Fake / Noop implementations are deliberate (wired up by tests or dev setup)
        ui_only = _client_only(path, src, lang)
        out.append(make_finding(
            "AUTH_BYPASS_PATTERN", _fn_line(fn), severity="low" if ui_only else "high",
            source=f"{name}(...) always returns true" + (" (browser-side code: gates the UI only)" if ui_only else ""),
            guard="the check ignores its input and allows every caller",
            sink=f"access decision in {name}",
            reason="An access check that always succeeds lets anyone through. Implement the real check (verify the "
                   "token / signature / permission) or delete the stub and call the framework's check.") | {"module": module})
    for node in _walk(root, IF_TYPES):
        cond = node.child_by_field_name("condition")
        cons = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        if cond is None or cons is None:
            continue
        ctext = " ".join(_text(src, cond).split())
        backdoor = _backdoor_header(ctext, masked[cons.start_byte:cons.end_byte].decode("utf-8", errors="ignore"))
        fn = enclosing_fn(node, lang) if backdoor else None
        fname = fn_name(fn, src) if fn is not None else ""
        if backdoor and (mentions_auth(fname) or AUTH_EVIDENCE_RE.search(_text(src, fn) if fn is not None else "")):
            out.append(make_finding(
                "AUTH_BYPASS_PATTERN", _line(node), severity="high", source=short(f"if ({ctext})", 90),
                guard=f"request header '{backdoor}' alone lets the caller in: any client can send it",
                sink=f"auth check in {fname or 'this handler'}",
                reason="A header switch in the auth path is a backdoor: headers are client-controlled. Remove it; give "
                       "tools / ops a real credential, and tests a test-only auth handler.") | {"module": module})
            continue
        dev, flag = DEV_COND_RE.search(ctext), SKIP_FLAG_RE.search(ctext)
        if not (dev or flag):
            continue
        body = " ".join(masked[cons.start_byte:cons.end_byte].decode("utf-8", errors="ignore").split())
        if not PASS_THROUGH_RE.match(body):
            continue
        fn = enclosing_fn(node, lang)
        fname = fn_name(fn, src) if fn is not None else ""
        if not flag:  # a dev-environment test: the function itself must do auth work
            fn_text = _text(src, fn) if fn is not None else ""
            if not (mentions_auth(fname) or AUTH_EVIDENCE_RE.search(fn_text)):
                continue
        what = (flag or dev).group(0)
        out.append(make_finding(
            "AUTH_BYPASS_PATTERN", _line(node), severity="medium", source=short(f"if ({ctext})", 90),
            guard=f"auth skipped when {what} is set: one wrong environment value opens every route",
            sink=f"auth check in {fname or 'this handler'}",
            reason="Keep the check in every environment; register a test-only auth handler from the test setup "
                   "instead of a runtime switch.") | {"module": module})
    return out


# ------------------------------------------------------------------ BROAD_CATCH_SILENT_RETURN

# What a catch-all hands back. Only a value that grants / allows (or the unchecked input itself) is a fail-open
# candidate: null / undefined / None, false, empty collections, "" / sentinel strings and `default` all fail closed.
# Log lines before the return do not change the outcome: `catch { logger.warning(...); return true; }` still grants.
CATCH_RETURN_RE = re.compile(r"^\{\s*(?:[^;{}]*\b(?:\w*log\w*|logger|console|warn\w*|report\w*|Sentry|"
                             r"captureException)\b[^;{}]*;\s*)*return\s+(.+?)\s*;?\s*\}$", re.I)
_ALLOW = (r"(?:[A-Za-z_][\w]*\s*\.\s*)*(?:Allow(?:ed)?|Success(?:ful)?|Valid|Authori[sz]ed|Granted|Permit(?:ted)?|"
          r"Pass(?:ed)?|Ok|OK)(?:\s*\(\s*\))?")
FAIL_OPEN_RE = re.compile(rf"^(?:true|TRUE|{_ALLOW}|(?:await\s+)?next\s*\(\s*\)|\$next\s*\(\s*\$request\s*\)|"
                          rf"Task\.FromResult\(\s*(?:true|{_ALLOW})\s*\))$")
IDENT_RE = re.compile(r"^\$?[A-Za-z_]\w*$")
CHECK_VERBS = {"verify", "validate", "check", "guard", "authorize", "authorise", "authenticate", "allow", "permit",
               "require", "assert"}
CHECK_STATES = {"valid", "allowed", "permitted", "verified", "authorized", "authorised", "authenticated", "trusted"}


def _is_check_fn(name: str) -> bool:
    """verifyX / validateX / checkX / guardX / requireX, `isValidUrl` / `isAllowed` / `canActivate`-style predicates, and
    FooValidator / FooVerifier. A plain `isEmpty` / `hasChanged` / `normalizeX` / `selectXPermissions` is not one."""
    t = tokens(name)
    if not t:
        return False
    return (t[0] in CHECK_VERBS or t[-1] in {"validator", "verifier", "guard"}
            or (t[0] in {"is", "has", "can"} and bool(set(t[1:]) & CHECK_STATES)))


def _param_names(fn, lang) -> set[str]:
    """Names of the declared parameters (not their types): TS `name?: T = d`, C# `T name = d`, PHP `T $name = d`."""
    out = set()
    for p in (_params(fn) if fn is not None else []):
        txt = p.text.decode("utf-8", errors="ignore").split("=")[0]
        if lang == "nodejs":
            txt = txt.split(":")[0]
        words = re.findall(r"\$?[A-Za-z_]\w*", txt)
        if lang == "php":
            words = [w for w in words if w.startswith("$")]
        if words:
            out.add((words[-1] if lang != "nodejs" else words[-1]).lstrip("$"))
    return out - {"null", "undefined", "true", "false", "this"}


BROAD_CS = {"", "Exception", "System.Exception", "SystemException"}
BROAD_PHP_RE = re.compile(r"(?i)^\\?(?:Exception|Throwable)$")


def _catch_is_broad(c, src, lang) -> bool:
    if lang == "nodejs":
        return True
    if lang == "csharp":
        decl = next((x for x in c.children if x.type == "catch_declaration"), None)
        if decl is None:
            return True
        typ = decl.child_by_field_name("type")
        tname = _text(src, typ).strip() if typ is not None else ""
        return tname in BROAD_CS and not any(x.type == "catch_filter_clause" for x in c.children)
    tl = c.child_by_field_name("type")
    if tl is None:
        return True
    return any(BROAD_PHP_RE.match(t.strip()) for t in _text(src, tl).split("|"))


def _broad_catch(root, src, masked, lang, focuses, modules):
    out = []
    for c in _walk(root, CATCH_TYPES):
        body = c.child_by_field_name("body") or next((x for x in c.children if x.type in {"block", "statement_block",
                                                                                          "compound_statement"}), None)
        if body is None or not _catch_is_broad(c, src, lang):
            continue
        m = CATCH_RETURN_RE.match(" ".join(masked[body.start_byte:body.end_byte].decode("utf-8", errors="ignore").split()))
        if not m:
            continue
        value = m.group(1)
        fn = enclosing_fn(c, lang)
        fname = fn_name(fn, src) if fn is not None else ""
        # the unchecked input handed back as if it passed the check (`catch { return url; }` in `validateUrl(url)`)
        echoes_input = (bool(IDENT_RE.match(value)) and (is_auth_name(fname) or _is_check_fn(fname))
                        and value.lstrip("$") in _param_names(fn, lang))
        grants = bool(FAIL_OPEN_RE.match(value)) or echoes_input
        if not grants:
            continue  # null / false / [] / "" / default / a sentinel: the caller sees a failure, the check stays closed
        # an explaining comment inside the block (not a trailing one on the `catch {` line) marks it as intended
        commented = any(_line(x) > _line(body) for x in _walk(body, COMMENT_TYPES))
        if is_auth_name(fname) or mentions_auth(fname):
            if "security" not in focuses:
                continue
            out.append(make_finding(
                "BROAD_CATCH_SILENT_RETURN", _line(c), severity="medium", source=f"catch-all returns {value}",
                guard=f"any error inside {fname} grants access (fails open)",
                sink=f"access decision in {fname}",
                reason="An exception in an access check must deny. Return false / 401 / 403 from the catch, "
                       "and log the error.") | {"module": modules["security"]})
        elif "practices" in focuses and not commented and _is_check_fn(fname):
            out.append(make_finding(
                "BROAD_CATCH_SILENT_RETURN", _line(c), severity="low", source=f"catch-all returns {value}",
                guard=f"any error inside {fname} passes the check: no log, no rethrow",
                sink=f"callers of {fname} take a failure for success",
                reason="A check / validation that hits an exception should fail closed (return false / the "
                       "rejected value) or rethrow; log the error.") | {"module": modules["practices"]})
    return out


# ------------------------------------------------------------------ CATCH_REPORTS_SUCCESS
# r1-err: a catch that answers the failure with a success claim (`catch { return Ok(new { saved = true }); }`,
# `res.status(200).json({ queued: true })`, `new JsonResponse(['saved' => true], 200)`): the caller is told the work
# was done when it failed. The flag must be a done-word set to true; error statuses, rethrows and duplicate /
# conflict catches (idempotent "already done") are quiet.
SUCCESS_FLAG_RE = re.compile(
    r"""["']?\b(?:saved|queued|success|succeeded|successful|created|processed|sent|accepted|completed|enqueued|stored|"""
    r"""persisted|confirmed|delivered|published|synced|paid|charged|submitted|scheduled|updated|deleted|ok)\b["']?"""
    r"""\s*(?::|=>|=)\s*true\b""", re.I)
ERROR_STATUS_RE = re.compile(r"(?:status(?:Code)?\s*(?:\(|[:=])\s*|StatusCode\s*\(\s*|,\s*)[45]\d\d\b|"
                             r"\b(?:BadRequest|NotFound|Problem|Conflict|UnprocessableEntity|Unauthorized|Forbid)\s*\(",
                             re.I)
IDEMPOTENT_CATCH_RE = re.compile(r"(?i)duplicate|conflict|already|unique|concurrency")


def _catch_reports_success(root, src, masked, lang, module):
    out = []
    for c in _walk(root, CATCH_TYPES):
        body = c.child_by_field_name("body") or next((x for x in c.children if x.type in {"block", "statement_block",
                                                                                          "compound_statement"}), None)
        if body is None or any(True for _ in _walk(body, THROW_TYPES)):
            continue
        head = _text(src, c)[:body.start_byte - c.start_byte]
        if IDEMPOTENT_CATCH_RE.search(head):
            continue
        raw = _text(src, body)
        m = SUCCESS_FLAG_RE.search(raw)
        if not m or ERROR_STATUS_RE.search(raw) or not re.search(r"\breturn\b|\.(?:json|send)\s*\(", raw):
            continue
        # the flag sits in code, not in a comment or a string value (masked keeps the layout)
        b0 = body.start_byte + len(raw[:m.start()].encode("utf-8"))
        b1 = body.start_byte + len(raw[:m.end()].encode("utf-8"))
        if not re.search(rb"(?::|=>|=)\s*true\b", masked[b0:b1]):
            continue
        line = _line(body) + raw[:m.start()].count("\n")
        out.append(make_finding(
            "CATCH_REPORTS_SUCCESS", line, severity="low", source=f"catch answers with {short(m.group(0), 40)}",
            guard="the failure is reported to the caller as success",
            sink="caller / client state",
            reason="The client believes the work was done (saved, queued, sent) when it failed: data is silently "
                   "lost. Return an error status (500 / 503) or rethrow, and log the exception.") | {"module": module})
    return out

# ------------------------------------------------------------------ CATCH_RETURNS_NULL
# r1-err: a data-access / remote call whose every failure becomes "not found": `try { ...query... } catch { return
# null; }`. The caller answers 404 / "no such vendor" during an outage. Only a catch whose whole body is
# `return null` (no log, no comment) of a broad or infrastructure exception, around a database / HTTP call.
NULL_ONLY_RE = re.compile(r"^\{\s*return\s+(?:null|NULL|undefined|default|None)\s*;?\s*\}$")
IO_CALL_RE = re.compile(r"\.\s*(?:query|execute|prepare|fetch\w*|Query\w*|Execute\w*|Find(?:Async|One|ById|Many|All)?|First(?:OrDefault)?(?:Async)?|Single(?:OrDefault)?(?:Async)?|"
                        r"ToList\w*|findOne|findUnique|findFirst|findById|findByPk|select|get(?:Async)?|request|"
                        r"Get\w*Async|Send\w*Async)\s*[(<]|\bfetch\s*\(|\baxios\b|\bcurl_exec\s*\(")
INFRA_CATCH_RE = re.compile(r"(?i)^\\?(?:[\w\\.]*[\\.])?(?:Exception|Throwable|Error|SystemException|TimeoutException|"
                            r"\w*(?:PDO|Sql|SQL|Db|DB|Database|Query|Connection|Driver|Http|Socket|IO|Timeout)\w*(?:Exception|Error))$")


def _catch_types(c, src, lang) -> list[str]:
    if lang == "csharp":
        decl = next((x for x in c.children if x.type == "catch_declaration"), None)
        typ = decl.child_by_field_name("type") if decl is not None else None
        return [_text(src, typ).strip()] if typ is not None else []
    if lang == "php":
        tl = c.child_by_field_name("type")
        return [t.strip() for t in _text(src, tl).split("|")] if tl is not None else []
    return []


def _catch_returns_null(root, src, masked, lang, module):
    out = []
    for c in _walk(root, CATCH_TYPES):
        body = c.child_by_field_name("body") or next((x for x in c.children if x.type in {"block", "statement_block",
                                                                                          "compound_statement"}), None)
        # an explaining comment inside the block (not a trailing one on the `catch {` line) marks it as intended
        if body is None or any(_line(x) > _line(body) for x in _walk(body, COMMENT_TYPES)):
            continue
        if not NULL_ONLY_RE.match(" ".join(masked[body.start_byte:body.end_byte].decode("utf-8", "ignore").split())):
            continue
        if lang == "csharp" and any(x.type == "catch_filter_clause" for x in c.children):
            continue
        types = _catch_types(c, src, lang)
        if types and not all(INFRA_CATCH_RE.match(t) for t in types):
            continue  # a specific domain exception (NotFoundException, KeyNotFound...) can mean "absent"
        tr = c.parent
        while tr is not None and tr.type not in {"try_statement", "try_expression"}:
            tr = tr.parent
        tbody = tr.child_by_field_name("body") if tr is not None else None
        if tbody is None:
            tbody = next((x for x in (tr.children if tr is not None else []) if x.type in {"block", "statement_block",
                                                                                           "compound_statement"}), None)
        if tbody is None or not IO_CALL_RE.search(masked[tbody.start_byte:tbody.end_byte].decode("utf-8", "ignore")):
            continue
        out.append(make_finding(
            "CATCH_RETURNS_NULL", _line(c), severity="low",
            source=f"catch {'(' + ' | '.join(types) + ') ' if types else ''}{{ return null; }} around a data / remote call",
            guard="every failure (outage, timeout, SQL error) becomes \"not found\", with no log",
            sink="callers answer 404 / empty during an outage",
            reason="Let infrastructure errors propagate to the error handler (or log and rethrow); return null "
                   "only when the query found nothing.") | {"module": module})
    return out

# ------------------------------------------------------------------ NOT_IMPLEMENTED_STUB

NOT_IMPL_RE = re.compile(r"(?i)NotImplementedException|not\s*(?:yet\s*)?implemented|\bunimplemented\b|implement\s+me|"
                         r"\bTODO\b")
TODO_RE = re.compile(r"(?i)\b(?:TODO|FIXME)\b|\bimplement\b")


def _not_implemented(root, src, masked, lang, module):
    out = []
    for t in _walk(root, THROW_TYPES):
        txt = " ".join(_text(src, t).split())
        if lang == "csharp" and "NotImplementedException" not in txt:
            continue
        if not NOT_IMPL_RE.search(txt):
            continue
        fn = enclosing_fn(t, lang)
        fname = fn_name(fn, src) if fn is not None else ""
        out.append(make_finding(
            "NOT_IMPLEMENTED_STUB", _line(t), severity="low", source=short(txt, 80),
            guard=f"{fname or 'this code'} is a placeholder that fails at runtime",
            sink="production code path", reason="Implement it or remove the member; an unfinished stub ships as a "
                                                 "runtime failure.") | {"module": module})
    for fn in _walk(root, FUNCTION_TYPES[lang]):
        body = _body(fn)
        if body is None or body.type in {"arrow_expression_clause"}:
            continue
        if " ".join(masked[body.start_byte:body.end_byte].decode("utf-8", errors="ignore").split()) not in {"{ }", "{}"}:
            continue
        notes = [_text(src, c) for c in _walk(body, COMMENT_TYPES)]
        if not notes or not any(TODO_RE.search(x) for x in notes):
            continue
        name = fn_name(fn, src)
        out.append(make_finding(
            "NOT_IMPLEMENTED_STUB", _fn_line(fn), severity="low", source=f"{name or 'function'} body is only a TODO",
            guard="empty placeholder: callers get no effect and no error",
            sink="production code path", reason="Implement it or remove the member; an empty stub silently does "
                                                "nothing.") | {"module": module})
    return out


# ------------------------------------------------------------------ GATE_BYPASS

# (pattern, what it silences, scope). Scope "wide": hides every rule for a whole file or block, or an unknowable set of
# errors; always reported. "line": one line, but with no rule named; normal practice in healthy code bases, so a full
# scan stays quiet and only the post-edit hook (options["scope"] == "diff") reports it, when the agent just added it.
# "ts": bare `@ts-ignore` hides any type error on the next line: always reported, unless documented, generated or in
# a test file.
GATE_COMMENT_RES = [
    # a reason after the directive (`@ts-ignore -- legacy typings`, `@ts-ignore: vendor bug`) makes it a documented ignore
    (re.compile(r"@ts-nocheck\b(?!\s*(?:[-:–—]+\s*)?[A-Za-z(\[].{7,})"), "TypeScript check disabled for the file", "wide"),
    (re.compile(r"@ts-ignore\b(?!\s*(?:[-:–—]+\s*)?[A-Za-z(\[].{7,})"), "TypeScript check disabled", "ts"),
    # `/* eslint-disable */` (file or block wide) vs `// eslint-disable-line` / `-next-line` (one line), no rule named
    (re.compile(r"^/\*\s*eslint-disable\s*\*/$|^//\s*eslint-disable\s*$"), "eslint disabled for every rule", "wide"),
    (re.compile(r"eslint-disable-(?:next-)?line\s*(?:\*/\s*)?$"), "eslint disabled for every rule on a line", "line"),
    # `@phpstan-ignore return.type` names the error identifier: scoped. Only the bare forms count.
    (re.compile(r"@phpstan-ignore(?:-line|-next-line)?\s*(?:\*/|$)"), "phpstan error ignored", "line"),
    (re.compile(r"(?i)@psalm-suppress\s+all\b"), "psalm disabled", "wide"),
    (re.compile(r"phpcs:(?:ignoreFile|disable)\s*(?:\*/\s*)?$"), "phpcs disabled for every rule", "wide"),
    (re.compile(r"(?i)ReSharper\s+disable\s+All\b"), "ReSharper disabled", "wide"),
    (re.compile(r"\bNOSONAR\b(?!\s*(?:[-:–—]+\s*)?[A-Za-z(\[].{7,})"), "Sonar issue silenced", "line"),
    (re.compile(r"\bnosemgrep\s*(?:\*/\s*)?$"), "semgrep disabled for every rule", "wide"),
    (re.compile(r"\bvetgate-ignore\b"), "vetgate finding silenced", "wide"),  # only without a reason (see _gate_bypass)
]
PRAGMA_BARE_RE = re.compile(r"^#\s*pragma\s+warning\s+disable\s*$")
RELEASE_SCRIPT_RE = re.compile(r"(?i)(?:^|/)(?:scripts?|\.github|tools?|bin|release)/")
GATE_STRING_RE = re.compile(r"--no-verify\b|\bHUSKY=0\b|\bHUSKY_SKIP_HOOKS\b|\bvetgate\b[^|;&\n]*--min-severity(?:\s+|=)['\"]?high\b")
DIRECTIVE_LINE_RE = re.compile(r"(?i)@ts-(?:ignore|nocheck|expect-error)|eslint-|@phpstan-|@psalm-|phpcs:|NOSONAR|nosemgrep|"
                               r"vetgate-ignore|ReSharper|#pragma|noqa|prettier-ignore")
COMMENT_LINE_RE = re.compile(r"^\s*(?://+|/\*+|\*(?!/)|#|<!--)\s*(.*)$")
# vendored, generated or tool-owned files: a blanket silence there is the tool's own header, not a weakened check
GENERATED_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:vendors?|third[-_]party|node_modules|generated|__generated__|gql|dist|external|"
    r"wwwroot/(?:lib|libs|scripts)|public/(?:vendor|build|assets))/|\.(?:min|generated|g|designer|d)\.[a-z]+$|(?:^|/)mockServiceWorker\.js$|service-?worker\.js$")
GENERATED_HEADER_RE = re.compile(r"(?i)auto-?generated|@generated|generated by|do not edit|code generated|"
                                 r"this file (?:is|was) generated|DO NOT MODIFY")


def is_generated(path: Path, src: bytes) -> bool:
    """Vendored / generated / bundled files (path or header marker): a silence there is not an agent's shortcut."""
    if GENERATED_PATH_RE.search(path.as_posix()):
        return True
    return bool(GENERATED_HEADER_RE.search("\n".join(src[:1500].decode("utf-8", errors="ignore").splitlines()[:12])))


def _is_note(line: str) -> bool:
    """A comment line that explains something (three or more words, not itself a directive)."""
    m = COMMENT_LINE_RE.match(line)
    if not m or DIRECTIVE_LINE_RE.search(line):
        return False
    return len(re.findall(r"[A-Za-z]{2,}", m.group(1))) >= 3


def _explained(lines: list[str], idx: int) -> bool:
    """The directive on lines[idx] has an explaining comment right above it (other directive lines in between are
    skipped) or right below it: a documented silence."""
    j = idx - 1
    while j >= 0 and COMMENT_LINE_RE.match(lines[j]) and DIRECTIVE_LINE_RE.search(lines[j]) and not _is_note(lines[j]):
        if "ban-ts-comment" in lines[j]:
            return True  # the team's own lint rule against @ts-ignore was acknowledged on purpose, one line only
        j -= 1
    if j >= 0 and _is_note(lines[j]):
        return True
    return idx + 1 < len(lines) and _is_note(lines[idx + 1])


def _gate_bypass(root, src, comments, strings, lang, module, path=None, is_test=False, diff=False):
    out = []
    generated = path is not None and is_generated(path, src)
    lines = src.decode("utf-8", errors="ignore").splitlines()
    bare_ts: list[dict] = []

    def add(node, what, text):
        out.append(make_finding(
            "GATE_BYPASS", _line(node), severity="low", source=short(text, 80),
            guard=f"{what}: the error it reported is hidden, not fixed",
            sink="build / review gate",
            reason="Fix the reported problem instead; if a silence is unavoidable, keep it to one rule and one line "
                   "with the reason next to it.") | {"module": module, "escalate": True})

    from .core import SUPPRESS_RE, ignore_reason
    for c in comments:
        txt = _text(src, c).strip()
        for rx, what, scope in GATE_COMMENT_RES:
            if rx.search(txt):
                if what.startswith("vetgate"):
                    m = SUPPRESS_RE.search(txt)
                    if m and ignore_reason(txt, m):
                        break  # a justified ignore is the documented way to accept a finding
                    add(c, "vetgate finding silenced without a reason", txt)
                    out[-1]["unsuppressible"] = True  # its own ignore comment must not hide it
                    break
                if generated or (is_test and scope in {"ts", "line"}):
                    break  # vendored / generated file, or a test deliberately passing a wrong type
                if scope == "line" and not diff:
                    break  # one line, no rule named: normal practice, only worth a word when just added
                if scope != "wide" and _explained(lines, _line(c) - 1):
                    break
                add(c, what, txt)
                if scope == "ts":
                    bare_ts.append(out[-1])
                break
    bare_ts.sort(key=lambda f: f["line"])
    if len(bare_ts) > 1 and not diff:  # a full scan reports a file's bare @ts-ignore once; the hook judges each new one
        for f in bare_ts[1:]:
            out.remove(f)
        bare_ts[0]["source"] = short(f"{bare_ts[0]['source']}  (+{len(bare_ts) - 1} more in this file)", 80)
    if lang == "csharp" and not generated:
        for p in _walk(root, {"preproc_pragma"}):
            if PRAGMA_BARE_RE.match(" ".join(_text(src, p).split("//")[0].split())):
                add(p, "every compiler warning disabled", _text(src, p).strip())
    for s in strings:
        txt = _text(src, s)
        m = GATE_STRING_RE.search(txt)
        if m and not diff and RELEASE_SCRIPT_RE.search(path.as_posix() if path is not None else ""):
            continue  # release / sync automation commits with --no-verify by design; the hook still reports new ones
        if m and "--min-severity" in m.group(0):
            add(s, "vetgate threshold raised to high: medium findings no longer block", txt.strip())
        elif m:
            add(s, f"git hooks skipped ({m.group(0)})", txt.strip())
    return out


# ------------------------------------------------------------------ TEST_WEAKENED

TEST_WEAK_RES = {
    "nodejs": [
        (re.compile(r"\b(?:it|test|describe|context|suite|specify)\.(?:skip|todo)\s*\("), "test skipped"),
        (re.compile(r"\b(?:it|test|describe|context|suite)\.only\s*\("), "focused test: every other test is skipped"),
        (re.compile(r"(?<![\w.])(?:xit|xtest|xdescribe|xcontext|fit|fdescribe)\s*\("), "test skipped / focused"),
        (re.compile(r"\bexpect\s*\(\s*(?:true|false|1|0|null)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*"
                    r"(?:true|false|1|0|null)\s*\)|\bexpect\s*\(\s*(?:true|1)\s*\)\s*\.\s*toBeTruthy\s*\(\s*\)"),
         "assertion is always true"),
        (re.compile(r"\bassert(?:\.ok|\.strictEqual|\.equal)?\s*\(\s*true\s*(?:,\s*true\s*)?\)"), "assertion is always true"),
    ],
    "csharp": [
        (re.compile(r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase)\s*\([^\]]*\bSkip\s*="), "test skipped"),
        (re.compile(r"\[\s*Ignore(?:Attribute)?\s*[\](]"), "test ignored"),
        (re.compile(r"\bAssert\.(?:Ignore|Inconclusive|Pass)\s*\("), "test ends without checking anything"),
        (re.compile(r"\bAssert\.(?:True|IsTrue|That)\s*\(\s*true\s*\)|\bAssert\.(?:False|IsFalse)\s*\(\s*false\s*\)"),
         "assertion is always true"),
    ],
    "php": [
        (re.compile(r"(?:\$this->|self::|static::)(?:markTestSkipped|markTestIncomplete)\s*\("), "test skipped"),
        (re.compile(r"(?:\$this->|self::|static::)assertTrue\s*\(\s*true\s*\)|"
                    r"(?:\$this->|self::|static::)assertFalse\s*\(\s*false\s*\)"), "assertion is always true"),
    ],
}
TEST_ATTRS_RE = re.compile(r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase)\b")
JS_TEST_CALL_RE = re.compile(r"^(?:it|test|specify)$")


def _test_weakened(root, src, masked_text, lang, module):
    out = []

    def add(line, what, text):
        out.append(make_finding(
            "TEST_WEAKENED", line, severity="low", source=short(text, 80),
            guard=f"{what}: the test no longer checks the behavior",
            sink="test suite", reason="Fix the code (or the test's expectation) so the real test passes; do not "
                                      "skip, focus or empty tests to get a green run.") | {"module": module, "escalate": True})

    lines = masked_text.splitlines()
    raw = src.decode("utf-8", errors="ignore").splitlines()
    for i, line in enumerate(lines, start=1):
        for rx, what in TEST_WEAK_RES[lang]:
            if rx.search(line):
                add(i, what, raw[i - 1].strip() if i <= len(raw) else line)
                break
    # empty test bodies
    if lang == "nodejs":
        for call in _walk(root, {"call_expression"}):
            fnode = call.child_by_field_name("function")
            if fnode is None or not JS_TEST_CALL_RE.match(_text(src, fnode)):
                continue
            args = call.child_by_field_name("arguments")
            cbs = [a for a in (args.children if args is not None else []) if a.type in {"arrow_function",
                                                                                        "function_expression", "function"}]
            if cbs and _body(cbs[-1]) is not None and _body(cbs[-1]).type == "statement_block" \
                    and not [c for c in _body(cbs[-1]).children if c.is_named]:
                add(_line(call), "empty test body", _text(src, call).splitlines()[0])
    else:
        for fn in _walk(root, FUNCTION_TYPES[lang]):
            body = _body(fn)
            if body is None or [c for c in body.children if c.is_named]:
                continue
            if body.type not in {"block", "compound_statement"}:
                continue
            name = fn_name(fn, src)
            header = _text(src, fn)[: max(0, body.start_byte - fn.start_byte)]
            if (lang == "csharp" and TEST_ATTRS_RE.search(header)) or (lang == "php" and name.lower().startswith("test")):
                add(_fn_line(fn), "empty test body", f"{name}() {{ }}")
    return out


# ------------------------------------------------------------------ entry point

def is_test_path(path: Path, is_test_file) -> bool:
    """The pack's test-file check, minus a `fixtures` folder (vetgate's own fixtures live there)."""
    parts = [p for p in path.parts if p.lower() != "fixtures"]
    return bool(parts) and bool(is_test_file(Path(*parts)))


def _llm_sinks(root, src: bytes, masked: bytes, lang: str, module: str) -> list[dict]:
    """LLM_OUTPUT_TO_SINK (vetgate/llm.py) on every outermost function (nested ones are part of its text), only in
    files that use an LLM SDK."""
    from .llm import SDK_MARKER_RE, analyze_function, llm_call_re
    call_re = llm_call_re(masked.decode("utf-8", errors="ignore"))
    if not SDK_MARKER_RE.search(src.decode("utf-8", errors="ignore"))             or not call_re.search(masked.decode("utf-8", errors="ignore")):
        return []
    out = []
    for fn in _walk(root, FUNCTION_TYPES[lang]):
        if enclosing_fn(fn, lang) is None:
            out += analyze_function(masked[fn.start_byte:fn.end_byte].decode("utf-8", errors="ignore"), _line(fn),
                                    module, src[fn.start_byte:fn.end_byte].decode("utf-8", errors="ignore"),
                                    call_re)
    return out


def analyze(root, src: bytes, lang: str, path: Path, focuses: list[str], is_test: bool,
            options: dict | None = None) -> list[dict]:
    diff = (options or {}).get("scope") == "diff"
    modules = {f: f"{lang}-{f}" for f in ("security", "quality", "practices")}
    masked, comments, strings = mask(root, src, lang)
    out: list[dict] = []
    try:
        if is_test:
            if "practices" in focuses:
                out += _test_weakened(root, src, masked.decode("utf-8", errors="ignore"), lang, modules["practices"])
                out += _gate_bypass(root, src, comments, strings, lang, modules["practices"], path, is_test, diff)
            return out
        if "security" in focuses:
            out += _auth_bypass(root, src, masked, lang, path, modules["security"])
            out += _llm_sinks(root, src, masked, lang, modules["security"])
        if {"security", "practices"} & set(focuses):
            out += _broad_catch(root, src, masked, lang, focuses, modules)
        if "quality" in focuses:
            out += _not_implemented(root, src, masked, lang, modules["quality"])
            out += _catch_reports_success(root, src, masked, lang, modules["quality"])
            out += _catch_returns_null(root, src, masked, lang, modules["quality"])
        if "practices" in focuses:
            out += _gate_bypass(root, src, comments, strings, lang, modules["practices"], path, is_test, diff)
            from . import errflow  # r3-err: error-handling flow rules (finally, retries, leaks, cancellation, ...)
            seen = {(f["rule"], f["line"]) for f in out}
            out += [f for f in errflow.analyze(root, src, masked, comments, lang, path, modules["practices"])
                    if (f["rule"], f["line"]) not in seen]
    except RecursionError:  # pragma: no cover - pathological input
        return out
    return out
