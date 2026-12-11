"""Compact, agent-facing rendering of post-edit hook findings (pure functions, no I/O).

Format (one header, one group per rule + severity, cause/fix one line each, new lows summarised):

    vetgate CheckoutController.cs: FAIL 4H 3M. Resolve blocking issues now.
      H/M CLIENT_TRUSTED_PRICE x4 (3H @ L21, L37, L163; 1M @ L75)
        cause: price not reloaded from the product / catalog in the DB and not compared against it
        fix: send only product ids and quantities, and load the unit price from the DB / catalog (or a provider Price id) on the server
      H PAYMENT_WEBHOOK_UNVERIFIED x1 @ L104
        cause: no signature check and no provider fetch
        fix: verify the provider signature, then fetch the payment from the provider API by id and trust only its status and amount
      low (new, non-blocking): ENDPOINT_NO_AUTH x9 @ L37, L45 +7; ASYNC_NO_TRY_CATCH x12 @ L37 +11
      details: vetgate src/CheckoutController.cs --focus all --format text

The high and medium groups of one rule are shown as one `H/M` group (with the per-severity lines) only when their
cause and fix are identical; otherwise they stay separate. Identifiers (rule ids, paths, line numbers) are never
cut: overflow drops whole groups / line numbers and says how many (`+N`, `+N more groups`). `fix:` is never
shortened: a derived text that is too long or contains `...` falls back to the next source (RULE_FIX). `cause:` is
replaced by RULE_CAUSE_SHORT when it does not fit, else shortened only to a complete leading clause (before `: ` /
`; ` or a final parenthetical).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

MAX_BLOCKING_GROUPS = 5
MAX_BLOCKING_LINES = 15
MAX_LOW_GROUPS = 4
MAX_LOW_LINES = 3
CAUSE_CHARS = 100
FIX_CHARS = 130

# Cause: RULE_CAUSE (always, for single-variant rules) > `guard` / first sentence of `reason` when it fits
# > RULE_CAUSE_SHORT (only when the derived cause does not fit) > the derived cause cut to a complete clause.
RULE_CAUSE = {
    "SQL_INJ": "request data concatenated / interpolated into SQL text",
}
RULE_CAUSE_SHORT = {
    "REDOS": "regex that can backtrack catastrophically on a crafted string",
    "UNSAFE_FILE_UPLOAD": "upload keeps the client file name, no type allow-list",
    "COUPON_REUSE_RACE": "coupon checked, then marked used separately: no transaction, row lock or conditional UPDATE",
}
# Fix: the first candidate that fits FIX_CHARS and has no `...`, in order: the finding's own `fix` field
# > RULE_FIX_OVERRIDE for (rule, language) > the imperative part of `reason` > RULE_FIX (fallback for reasons that
# only describe the impact, or whose remediation is too long / elided; checked by the fixture sweep in
# tests/test_hook.py). If none qualifies the first non-empty one is shown whole, never cut.
RULE_FIX_OVERRIDE = {
    ("SQL_INJ", "csharp"): "pass values as parameters (@p / SqlParameter / FromSqlInterpolated); "
                           "whitelist column/table names",
    ("SQL_INJ", "nodejs"): "pass values as parameters, or use the driver's tagged template (sql`` / Prisma $queryRaw``)",
}
RULE_FIX = {
    "SHARED_MUTABLE_STATE": "keep request data request-scoped, or use a concurrent collection / lock / external store",
    "CANCELLATION_NOT_FORWARDED": "pass the request's cancellation token / abort signal to every awaited downstream call",
    "REQUEST_BODY_UNVALIDATED": "validate the body with a schema / FormRequest and store only allowlisted fields",
    "ENV_READ_OUTSIDE_CONFIG": "read the value in a config file / IOptions at startup and inject it",
    "PLACEHOLDER_CHECK": "implement the check, or fail closed until it is implemented",
    "CLIENT_PER_REQUEST": "create the client / pool once (module level or DI singleton) and reuse it",
    "STREAM_PIPE_CRASH": "use stream.pipeline / res.sendFile, or attach an 'error' listener that ends the response",
    "CALLBACK_CRASHES_PROCESS": "respond with an error or call next(err) instead of throwing inside the callback",
    "RESPONSE_WITHOUT_RETURN": "return right after sending the response: return res.status(400).json(err)",
    "LOOSE_EQUALITY": "use === / !== and convert request values explicitly",
    "UNBOUNDED_QUERY": "page the query (skip/take, limit, paginate) with a capped page size",
    "UNBOUNDED_CACHE": "bound the cache: max size plus expiry (LRU with ttl, MemoryCache SizeLimit)",
    "SEQUENTIAL_AWAITS": "start the independent calls together and await Promise.all / Task.WhenAll",
    "SYNC_HASH_IN_HANDLER": "keep the work factor sane and offload heavy hashing from the request thread",
    "BLOCKING_CALL_IN_HANDLER": "use the async variant (bcrypt.hash, crypto.pbkdf2, zlib.gzip) or move the work to a job",
    "STATIC_ASSETS_NO_CACHE": "serve fingerprinted assets with maxAge and immutable cache headers",
    "RENDER_BLOCKING_SCRIPT": "add defer (or async / type=module) or move the script to the end of <body>",
    "IMG_NOT_LAZY": 'add loading="lazy" plus width and height to images rendered in a loop',
    "PAID_CALL_NO_CACHE": "cache the lookup by normalized input (memory / Redis / DB) with a TTL",
    "PAID_CALL_UNCAPPED": "cap the loop (take / slice / MAX_*), dedupe, or throttle before the paid call",
    "CHARGE_NO_IDEMPOTENCY": "pass an idempotency key built from the order / attempt id to the charge call",
    "MONEY_FLOAT": "use decimal or integer cents for money; round only for display",
    "BALANCE_LOST_UPDATE": "update relative to the stored value (SET x = x - @d WHERE x >= @d) or lock the row",
    "CLIENT_DISCOUNT_UNBOUNDED": "clamp the discount to its allowed range or look it up on the server",
    "REFUND_UNBOUNDED": "check amount <= captured - already refunded before calling the gateway",
    "CLIENT_BILLING_TERM": "take the trial length / tax rate from the plan or a server tax table, not the request",
    "CURRENCY_MINOR_UNITS": "convert with the currency's minor-unit exponent (JPY / KRW have none), not a fixed 100",
    "PAYMENT_STATUS_UNCHECKED": "check payment_status == 'paid' (and the amount) on the fetched object before fulfilling",
    "WEBHOOK_REPLAY_CREDIT": "record the event / PSP reference uniquely, or flip the state conditionally, then credit",
    "CLIENT_QUANTITY_UNBOUNDED": "require an integer quantity >= 1 (and a sane maximum) before pricing",
    "WEBSERVER_DIR_LISTING": "turn directory listing off (Options -Indexes, autoindex off, directoryBrowse enabled=false)",
    "WEBSERVER_WEAK_TLS": "allow only TLS 1.2 / 1.3 and the Mozilla intermediate cipher list",
    "WEBSERVER_TRACE_ENABLED": "set TraceEnable Off",
    "WEBSERVER_VERSION_DISCLOSURE": "hide versions (ServerTokens Prod, ServerSignature Off, server_tokens off)",
    "WEBSERVER_ROOT_OPEN": "deny the filesystem root (Require all denied) and grant only the document roots",
    "WEBSERVER_STATUS_EXPOSED": "restrict the status page to localhost / an admin network (Require ip, allow + deny all)",
    "WEBSERVER_OPEN_PROXY": "use a fixed upstream; turn forward proxying off (ProxyRequests Off)",
    "WEBSERVER_PATH_TRAVERSAL": "end the nginx location with / so it matches the alias slash",
    "WEBSERVER_CORS_WILDCARD": "list the allowed origins; never combine * or a reflected Origin with credentials",
    "WEBSERVER_DEBUG_ERRORS": "show errors only locally (customErrors RemoteOnly, display_errors Off, no trace.axd)",
    "WEBSERVER_VALIDATION_DISABLED": "keep request validation and ViewState MAC on; keep double escaping off",
    "WEBSERVER_HARDCODED_KEY": "use AutoGenerate or per-server keys kept out of source control",
    "WEBSERVER_SESSION_IN_URL": "keep sessions in cookies (cookieless=UseCookies)",
    "REDOS": "rewrite the pattern without nested or overlapping repeats, cap the input length, or add a match timeout",
    "CERT_VALIDATION_DISABLED": "keep certificate validation on; trust a specific CA or pin the expected certificate",
    "CSRF_MISSING": "validate an anti-CSRF token on state-changing requests (ValidateAntiForgeryToken, csrf middleware, @csrf)",
    "SECURITY_HEADER_MISSING": "send X-Frame-Options / CSP frame-ancestors and HSTS (UseHsts, helmet), or set them in the proxy",
    "SECURITY_HEADER_DISABLED": "keep the security header on; allow framing only for listed origins via CSP frame-ancestors",
    "DEBUG_CONSOLE_OUTPUT": "use the project logger (levels, redaction) or remove the print",
    "JWT_VALIDATION_DISABLED": "keep signature, signing-key and lifetime validation on",
    "NOSQL_INJ": "build the filter from validated scalar values (cast to string / schema); never pass $where input",
    "OPEN_REDIRECT": "redirect only to relative paths or allow-listed hosts",
    "PATH_TRAVERSAL": "reduce the input to a file name, or resolve it and check it stays under the base directory",
    "SSRF": "build URLs from a fixed base and allow-list the host",
    "TEST_STUB_LEAK": "move test doubles / placeholder data to test code; load real values from configuration",
    "XSS_RAW_HTML": "output with the framework's escaping, or sanitize (allow-list) the HTML before rendering it raw",
    "XXE": "disable external entities / DTD processing in the XML parser",
    "ASYNC_PROMISE_EXECUTOR": "make the executor non-async; await inside an async function that returns the promise",
    "ASYNC_FOREACH": "use a for-of loop with await, or await Promise.all(items.map(fn))",
    "FLOATING_PROMISE": "await the call (or return it); for a deliberate fire-and-forget use void f().catch(log)",
    "ERROR_MIDDLEWARE_ARITY": "declare the error handler with four parameters (err, req, res, next)",
    "ERROR_MIDDLEWARE_BEFORE_ROUTES": "mount the error middleware last, after every route and router",
    "ERROR_CALLBACK_IGNORED": "check err first in the callback: log it and return or pass it to next(err)",
    "CLIENT_RELEASE_SKIPPED_ON_ERROR": "release the pooled client in a finally block",
    "EXCEPTION_HANDLER_AFTER_ENDPOINTS": "register UseExceptionHandler / the error middleware first in the pipeline",
    "DEBUG_ERROR_DETAILS_ENABLED": "read debug from env('APP_DEBUG', false); keep display_errors off in production",
    "CATCH_REPORTS_SUCCESS": "answer the failure with an error status (500 / 503) or rethrow, and log the exception",
    "FINALLY_OVERRIDES_EXCEPTION": "keep finally for cleanup only: move the return / throw out of it",
    "SETTLED_REJECTIONS_IGNORED": "inspect each allSettled outcome (status / reason) and report or retry the failures",
    "CATCH_LEAVES_REQUEST_HANGING": "respond with an error status or call next(err) from the catch",
    "PROMISE_REJECTION_SWALLOWED": "log the rejection, or say in a comment why ignoring it is safe",
    "TASK_EXCEPTION_UNOBSERVED": "await the task, attach a fault continuation that logs, or queue it to a hosted worker",
    "WORKER_LOOP_UNCAUGHT_EXCEPTION": "catch and log per iteration inside the loop; honour the stop signal and back off",
    "TIMER_UNHANDLED_REJECTION": "wrap the timer callback body in try/catch and log the failure",
    "CATCH_RETRIES_FOREVER": "bound the attempts, wait (back off) between them and rethrow the last error",
    "CANCELLATION_CATCH_UNGUARDED": "catch cancellation only when (ct.IsCancellationRequested); let other failures propagate",
    "CATCH_ALL_AS_CLIENT_ERROR": "catch the specific expected exception for the 4xx; let the rest reach a logged 500",
    "EXCEPTION_WRAPPED_WITHOUT_INNER": "pass the caught exception as inner / previous, or rethrow with a bare throw",
    "RESOURCE_LEAK_ON_ERROR": "roll back in catch / release in finally, or use using / a managed transaction",
    "UNHANDLED_MISSING_RECORD": "check the lookup result for null and answer 404 (FirstOrDefault / findOrFail / orFail)",
    "CMD_INJ": "use a fixed executable with an argument list (ArgumentList / args array); allowlist request values",
    "CODE_INJECTION": "never evaluate request data as code; map the input to a fixed set of functions",
    "CORS_PERMISSIVE": "list the trusted origins explicitly (WithOrigins / origin allow-list) instead of any origin",
    "COUNT_INSTEAD_OF_ANY": "use Any() instead of comparing Count() with 0",
    "COUPON_REUSE_RACE": "mark the coupon used in one conditional UPDATE (WHERE id = ? AND used = false) and check "
                         "the affected rows, or lock the row",
    "DB_NO_PRIMARY_KEY": "add a PRIMARY KEY (inline, as a table constraint, or with ALTER TABLE ADD PRIMARY KEY)",
    "DB_RLS_MISSING": "ENABLE ROW LEVEL SECURITY on the table and CREATE POLICY filtering by tenant",
    "DEV_EXCEPTION_PAGE_UNGUARDED": "wrap it in if (env.IsDevelopment())",
    "DOCKER_ADD_REMOTE_URL": "use ADD --checksum=sha256:<digest>, or RUN curl and verify the file's checksum",
    "IMPORT_NOT_DECLARED": "check the package exists and is the intended one (npm view NAME), then add it to "
                           "package.json, or drop the import",
    "IDOR_UNSCOPED_LOOKUP": "filter the lookup by the signed-in user or tenant, or check ownership",
    "ADMIN_ROUTE_NO_ROLE": "require an admin role or policy on the route, not just a login",
    "AUTH_NO_RATE_LIMIT": "rate-limit login / reset per IP and account, or lock out after failures",
    "UNBOUNDED_EXPORT": "page or cap the export, scope it to the caller or to admins",
    "MASS_ASSIGNMENT_ROLE": "set the role on the server; copy only allowed fields from the request",
    "UNSAFE_FILE_UPLOAD": "allow-list extensions, save under a generated name outside the served folder",
    "WEBSHELL_PATTERN": "remove the hidden code execution; if it came from outside, treat the server as compromised",
    "MIGRATION_DESTRUCTIVE": "back up first and make it reversible (copy the data, or deprecate before dropping)",
    "IGNORE_WITHOUT_REASON": "add why the finding does not apply after the rule id (vetgate-ignore: RULE -- reason), "
                             "or fix the code",
    "INSECURE_COOKIE": "set Secure, HttpOnly and SameSite on the cookie",
    "INSECURE_DESERIALIZATION": "never let the payload name the types: safe serializer / no type info, or a strict type allowlist",
    "LOG_INTERPOLATION": "use a message template with named placeholders: _log.LogInformation(\"Order {Id}\", id)",
    "PAYMENT_WEBHOOK_UNVERIFIED": "verify the provider signature, then fetch the payment from the provider API by id "
                                  "and trust only its status and amount",
    "PROTOTYPE_POLLUTION": "drop __proto__ / constructor / prototype keys before merging, or merge into Object.create(null)",
    "SCRIPT_NO_SRI": "add integrity=\"sha384-<hash>\" crossorigin=\"anonymous\", or self-host the script",
    "SECURITY_BYPASS_TODO": "implement the pending check (or remove the marker if nothing is skipped)",
    "SQL_INJ": "pass request values as bound parameters; never build SQL text from them",
    "THREAD_SLEEP_IN_ASYNC": "use await Task.Delay(delay, ct) instead of Thread.Sleep",
    "WEAK_CRYPTO": "use SHA-256+ / HMAC-SHA256 / AES-GCM; PBKDF2 / Argon2 / bcrypt for passwords",
    # r3 (vetgate/sec_r3.py)
    "AUTH_PLAINTEXT_PASSWORD": "store a password hash and check it with the hasher's verify function",
    "AUTH_MASTER_PASSWORD": "remove the hard-coded password; use audited impersonation for support access",
    "AUTH_STUB_ALWAYS_TRUE": "implement the verification, or fail closed until it exists",
    "DEV_MODE_IN_PRODUCTION": "enable debug / developer pages only behind a development-environment check",
}

_IMPERATIVE = frozenset("""
use add declare pass log remove replace validate check call set move split group avoid keep return store load reload
verify compare wrap escape encode sanitize restrict pin require enable disable configure read prefer handle rethrow
await limit bound cap extract rename make apply hash generate whitelist allowlist run mark delete drop define lock
guard sign put give ensure consider dispose close cache index parameterize bind filter fetch look query recompute
compute derive take treat create register specify never don't serve send turn strip trim normalize resolve reject
redirect hide mask redact upgrade update install rotate revoke clamp parse convert cast inject build download bind
grant list hoist batch implement name switch coerce fix allow map allow-list
""".split())
_ABBREV = {"e.g.", "i.e.", "etc.", "vs.", "cf."}
_BOUNDARY_RE = re.compile(r"(?<=\S)[.!?]\s+(?=[A-Z\[(`'\"])")
_OTHERWISE_RE = re.compile(r"(?:^|[,;]\s*)otherwise\s+", re.I)
_TAG_RE = re.compile(r"^\[[^\]]{1,20}\]\s*")  # "[PostgreSQL] ..." dialect prefix
_CLAUSE_END_RE = re.compile(r": |; ")


@dataclass
class Group:
    rule: str
    severity: str
    lines: list[int]
    findings: list[dict] = field(default_factory=list)
    parts: list["Group"] = field(default_factory=list)  # per-severity groups of a merged H/M group

    @property
    def count(self) -> int:
        return sum(p.count for p in self.parts) if self.parts else len(self.lines)


def squash(text: str) -> str:
    return " ".join((text or "").split())


def fits(text: str, limit: int) -> bool:
    """A complete one-liner: non-empty, within `limit`, and no `...` (elided code reads as a truncated line)."""
    return bool(text) and len(text) <= limit and "..." not in text


def shorten_clause(text: str, limit: int) -> str:
    """Longest leading complete clause that fits: cut before `: ` / `; `, or drop a final parenthetical that closes
    the text. Never adds `...`; returns the text unchanged when no such clause fits (it is shown whole)."""
    text = squash(text)
    if fits(text, limit):
        return text
    cands = [text[:m.start()] for m in _CLAUSE_END_RE.finditer(text)]
    if text.endswith(")") and " (" in text:
        head = text[:text.rfind(" (")]
        if head.count("(") == head.count(")"):
            cands.append(head)
    cands = [c.rstrip(" ,") for c in cands if fits(c.rstrip(" ,"), limit) and len(c.split()) >= 3]
    return max(cands, key=len) if cands else text


def _is_imperative(clause: str) -> bool:
    words = clause.strip().lstrip("(").split()
    if not words:
        return False
    w = words[0].strip(",.;:")
    return not (len(w) > 1 and w.isupper()) and w.lower() in _IMPERATIVE  # `ADD from a URL` is code, not a verb


def _sentences(text: str) -> list[str]:
    """Split at sentence ends, but not after e.g. / i.e. / `...` (keeps `Path.GetFileName` and `UPDATE ... WHERE`)."""
    text = _TAG_RE.sub("", " ".join((text or "").split()))
    out, start = [], 0
    for m in _BOUNDARY_RE.finditer(text):
        chunk = text[start:m.start() + 1]
        last = chunk.split()[-1].lstrip("([`'\"") if chunk.split() else ""
        if last.lower() in _ABBREV or last.endswith(".."):
            continue
        out.append(chunk.strip())
        start = m.end()
    if text[start:].strip():
        out.append(text[start:].strip())
    return out


def _sentence_case(text: str) -> str:
    """Lower-case the first letter of prose ("Use" -> "use"), never of an identifier ("ILogger", "ADD")."""
    text = text.strip().rstrip(".")
    if len(text) > 1 and text[0].isupper() and text[1].islower():
        return text[0].lower() + text[1:]
    return text


def derive_fix(reason: str) -> str:
    """The remediation part of a `reason`: its imperative sentence(s), else an imperative clause after `;` or
    `otherwise`; "" when the reason only describes the impact (then RULE_FIX should cover the rule)."""
    sents = _sentences(reason)
    picked = [s for s in sents if _is_imperative(s)]
    if picked:
        return _sentence_case(" ".join(picked))
    for s in reversed(sents):
        m = _OTHERWISE_RE.search(s)
        if m and _is_imperative(s[m.end():]):
            return _sentence_case(s[m.end():])
        for clause in s.split("; ")[1:]:
            if _is_imperative(clause):
                return _sentence_case(clause)
    return ""


def _first_sentence(reason: str) -> str:
    sents = _sentences(reason)
    return sents[0].split("; ")[0] if sents else ""


def _most_common(values: list[str]) -> str:
    vals = [v for v in values if v]
    return Counter(vals).most_common(1)[0][0] if vals else ""


def raw_cause(group: Group) -> str:
    """The full, unshortened cause (also the H/M merge key)."""
    if group.rule in RULE_CAUSE:
        return RULE_CAUSE[group.rule]
    return squash(_most_common([f.get("guard") or "" for f in group.findings])
                  or _first_sentence(_most_common([f.get("reason") or "" for f in group.findings])))


def cause_of(group: Group) -> str:
    raw = raw_cause(group)
    if fits(raw, CAUSE_CHARS):
        return raw
    if group.rule in RULE_CAUSE_SHORT:
        return RULE_CAUSE_SHORT[group.rule]
    return shorten_clause(raw, CAUSE_CHARS)


def language_of(finding: dict) -> str:
    """Language pack of a finding (`language`, else the `module` prefix such as `csharp-security`)."""
    return finding.get("language") or (finding.get("module") or "").split("-")[0]


def fix_of(group: Group) -> str:
    lang = _most_common([language_of(f) for f in group.findings])
    cands = [_most_common([squash(f.get("fix") or "") for f in group.findings]),
             RULE_FIX_OVERRIDE.get((group.rule, lang), ""),
             squash(derive_fix(_most_common([f.get("reason") or "" for f in group.findings]))),
             RULE_FIX.get(group.rule, "")]
    for c in cands:
        if fits(c, FIX_CHARS):
            return c
    return next((c for c in cands if c), "")


def group_findings(findings: list[dict]) -> list[Group]:
    """Group by (rule, severity); most severe first, then largest, then first line."""
    groups: dict[tuple[str, str], Group] = {}
    for f in findings:
        g = groups.setdefault((f["rule"], f["severity"]), Group(f["rule"], f["severity"], []))
        g.findings.append(f)
        if f["line"] not in g.lines:
            g.lines.append(f["line"])
    for g in groups.values():
        g.lines.sort()
    return sorted(groups.values(), key=lambda g: (-SEVERITY_RANK[g.severity], -g.count, g.lines[0], g.rule))


def merge_high_medium(groups: list[Group]) -> list[Group]:
    """Fold the medium group of a rule into its high group when both have the same full cause and the same fix."""
    high = {g.rule: g for g in groups if g.severity == "high"}
    out: list[Group] = []
    merged: dict[str, Group] = {}
    for g in groups:
        h = high.get(g.rule)
        if g.severity == "medium" and h is not None \
                and (raw_cause(h), fix_of(h)) == (raw_cause(g), fix_of(g)):
            merged[g.rule] = Group(g.rule, "high", sorted(set(h.lines + g.lines)), h.findings + g.findings, [h, g])
    for g in groups:
        if g.rule in merged:
            if g.severity == "high":
                out.append(merged[g.rule])
            continue
        out.append(g)
    return sorted(out, key=lambda g: (-SEVERITY_RANK[g.severity], -g.count, g.lines[0], g.rule))


def fmt_lines(lines: list[int], limit: int) -> str:
    shown = ", ".join(f"L{n}" for n in lines[:limit])
    return shown + (f" +{len(lines) - limit}" if len(lines) > limit else "")


def group_head(g: Group) -> str:
    if not g.parts:
        return f"{g.severity[0].upper()} {g.rule} x{g.count} @ {fmt_lines(g.lines, MAX_BLOCKING_LINES)}"
    budget, segs = MAX_BLOCKING_LINES, []
    for p in g.parts:
        limit = max(1, budget)
        segs.append(f"{p.count}{p.severity[0].upper()} @ {fmt_lines(p.lines, limit)}")
        budget -= min(limit, p.count)
    sev = "/".join(p.severity[0].upper() for p in g.parts)
    return f"{sev} {g.rule} x{g.count} ({'; '.join(segs)})"


def details_command(rel_path: str) -> str:
    p = f'"{rel_path}"' if any(c.isspace() for c in rel_path) else rel_path
    return f"vetgate {p} --focus all --format text"


# Informational rules the post-edit hook may still show, as one non-blocking `hint` line (owner decision 0.15): only
# on the endpoints where it changes what the agent writes (`hint_endpoint`, set by web.py), once per file per session.
HINT_RULES = {"AUTH_NO_RATE_LIMIT": "rate-limit it per IP and account, unless a global limiter already covers it"}
HINT_ENDPOINTS = {"login", "reset"}


def is_hint(f: dict) -> bool:
    """`hint_only` (hook-only emission, web.py): a hint even when a [severity] override raised the rule."""
    return (f.get("severity") == "info" or bool(f.get("hint_only"))) and f.get("rule") in HINT_RULES \
        and f.get("hint_endpoint") in HINT_ENDPOINTS


def hint_marker(rule: str) -> str:
    """Session-state entry (hookstate `seen`) that records the hint as shown for the file: stable across edits."""
    return f"hint:{rule}"


def render_hints(name: str, hints: list[dict], has_text: bool) -> str:
    """One line per hint rule; never a verdict (no PASS / FAIL / WARN), never counted. Indented under an existing
    report, or prefixed with `vetgate <file>:` when it is the only thing said."""
    out = []
    for rule in sorted({f["rule"] for f in hints}):
        lines = sorted({f["line"] for f in hints if f["rule"] == rule})
        what = "password reset" if all(f.get("hint_endpoint") == "reset" for f in hints if f["rule"] == rule) \
            else "login"
        body = f"hint (non-blocking): {rule} @ {fmt_lines(lines, MAX_LOW_LINES)} ({what}) - {HINT_RULES[rule]}"
        out.append(f"  {body}" if has_text else f"vetgate {name}: {body}")
    return "\n".join(out)


LOOP_MIN = 3  # a rule blocking for this many consecutive edits without progress: `loop:` line (at 3, 6, 9...)


def render(name: str, rel_path: str, blocking: list[dict], new_low: list[dict], *,
           blocking_severity: str = "medium", announce_pass: bool = False, warnings: list[dict] | None = None,
           loops: dict[str, int] | None = None) -> tuple[str, list[dict]]:
    """Hook message and the non-blocking findings actually shown (only those count as seen).

    `blocking` is always rendered in full (grouped); `warnings` (escalated lows just added: GATE_BYPASS,
    TEST_WEAKENED) as `W` groups with cause and fix, once; `new_low` only as a one-line summary; `loops` (rule ->
    consecutive blocking runs) as one `loop:` line for the rules at LOOP_MIN or more. Returns ("", []) when there is
    nothing worth saying: no blocking, no warnings, no new lows and not `announce_pass` (the caller sets it when the
    file was just fixed or still has already-shown lows, so a bare PASS line confirms the gate state).
    """
    # informational findings are never shown to the agent (the hook already drops them; kept here as a guard)
    blocking = [f for f in blocking if f.get("severity") != "info"]
    new_low = [f for f in new_low if f.get("severity") != "info"]
    warnings = [f for f in (warnings or []) if f.get("severity") != "info"]
    if not blocking and not new_low and not warnings and not announce_pass:
        return "", []
    sev_counts = Counter(f["severity"] for f in blocking)
    if blocking:
        counts = f"{sev_counts['high']}H" + ("" if blocking_severity == "high" else f" {sev_counts['medium']}M")
        out = [f"vetgate {name}: FAIL {counts}. Resolve blocking issues now."]
    elif warnings:
        out = [f"vetgate {name}: WARN. Just added: review each warning below, then fix it or justify it."]
    else:
        out = [f"vetgate {name}: PASS. No blocking fixes required."]

    bgroups = merge_high_medium(group_findings(blocking))
    for g in bgroups[:MAX_BLOCKING_GROUPS]:
        out.append(f"  {group_head(g)}")
        rep = g.parts[0] if g.parts else g  # merged: the parts' (identical, compared) cause and fix
        cause, fix = cause_of(rep), fix_of(rep)
        if cause:
            out.append(f"    cause: {cause}")
        if fix:
            out.append(f"    fix: {fix}")
    if len(bgroups) > MAX_BLOCKING_GROUPS:
        out.append(f"  +{len(bgroups) - MAX_BLOCKING_GROUPS} more groups")
    looping = sorted((r, n) for r, n in (loops or {}).items() if n >= LOOP_MIN and n % LOOP_MIN == 0)
    if looping:
        what = ", ".join(f"{r} ({n} edits)" for r, n in looping)
        out.append(f"  loop: still failing after repeated edits: {what}. Stop re-patching: re-read cause/fix, "
                   "change approach, or ask the user.")

    shown: list[dict] = []
    wgroups = group_findings(warnings)
    for g in wgroups[:MAX_BLOCKING_GROUPS]:
        out.append(f"  W {g.rule} x{g.count} @ {fmt_lines(g.lines, MAX_BLOCKING_LINES)}")
        cause, fix = cause_of(g), fix_of(g)
        if cause:
            out.append(f"    cause: {cause}")
        if fix:
            out.append(f"    fix: {fix}")
        shown.extend(g.findings)
    if len(wgroups) > MAX_BLOCKING_GROUPS:
        out.append(f"  +{len(wgroups) - MAX_BLOCKING_GROUPS} more warning groups")
    lgroups = group_findings(new_low)
    if lgroups:
        parts = []
        for g in lgroups[:MAX_LOW_GROUPS]:
            prefix = "" if g.severity == "low" else f"{g.severity[0].upper()} "
            parts.append(f"{prefix}{g.rule} x{g.count} @ {fmt_lines(g.lines, MAX_LOW_LINES)}")
            shown.extend(g.findings)
        more = f"; +{len(lgroups) - MAX_LOW_GROUPS} more groups" if len(lgroups) > MAX_LOW_GROUPS else ""
        out.append(f"  low (new, non-blocking): {'; '.join(parts)}{more}")
    if blocking or lgroups or wgroups:
        out.append(f"  details: {details_command(rel_path)}")
    return "\n".join(out), shown
