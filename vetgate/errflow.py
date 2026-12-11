"""Error-handling flow rules (r3-err), shared by the C#, Node.js / TypeScript and PHP packs. All low, focus practices.

They run on the pack's tree-sitter root next to agentic.py (same masking, non-test files only).

FINALLY_OVERRIDES_EXCEPTION   `return` / `throw` directly in a finally block while an exception can be in flight: the
                              original error is discarded (or replaced) and the caller never sees it
SETTLED_REJECTIONS_IGNORED    (Node) `Promise.allSettled(...)` whose result is dropped or read without `.status` /
                              `.reason`: rejected operations count as done
CATCH_REPORTS_SUCCESS         (widening of the agentic.py rule) a broad catch with no rethrow that answers exactly what
                              the success path answers (`Ok()` / `Ok()`, `true` / `true`, the same 2xx payload, the
                              same `with('success', ..)` redirect)
CATCH_LEAVES_REQUEST_HANGING  (Node) a catch in a `(req, res)` handler that neither responds, forwards (next), nor
                              rethrows, with no response after the try either: the client waits until it times out
PROMISE_REJECTION_SWALLOWED   (Node, server code) `.catch(() => {})` with no reason given next to it
TASK_EXCEPTION_UNOBSERVED     (C#) `_ = SendAsync(..)` discards a task whose failure nobody observes (callee in the same
                              file with a body-wide try/catch, or a ContinueWith, is quiet)
WORKER_LOOP_UNCAUGHT_EXCEPTION an endless / stop-flag loop doing awaited (C#, Node) or called (PHP) work with no
                              try/catch inside and no exit: the first failure ends the worker for good
TIMER_UNHANDLED_REJECTION     (Node) `setInterval(async () => { await .. })` / cron callback with an await outside any
                              try/catch: every failing tick is an unhandled rejection (process exit on Node >= 15)
CATCH_RETRIES_FOREVER         `while (true) { try { ..; break/return } catch { log } }`: a retry with no limit and no
                              delay spins forever on a persistent failure
CANCELLATION_CATCH_UNGUARDED  (C#) OperationCanceledException / TaskCanceledException caught with no
                              `when (token.IsCancellationRequested)` and answered as an HTTP result (a timeout becomes
                              "client closed"); catch-all answered with 499 (C#, Node)
CATCH_ALL_AS_CLIENT_ERROR     broad catch around a data / remote call answered 400 / 404 / 409 / 422 with no type test:
                              an outage is reported as "not found" / "invalid"
EXCEPTION_WRAPPED_WITHOUT_INNER (C#, PHP) catch that throws a new exception built without the caught one (no inner /
                              previous) and does not log it: the original trace is gone
RESOURCE_LEAK_ON_ERROR        transaction begun with no rollback anywhere in the function (pg BEGIN, unmanaged
                              Sequelize / knex transaction, Laravel / PDO beginTransaction, ADO.NET BeginTransaction
                              without using); a lock / semaphore released outside finally; a C# connection / stream
                              closed explicitly outside finally / using; PHP fopen closed outside finally
"""
from __future__ import annotations

import re

from .agentic import (CATCH_TYPES, FUNCTION_TYPES, THROW_TYPES, _catch_is_broad, _catch_types, _line, _text, _walk,
                      enclosing_fn)
from .core import make_finding, short

NESTED = {
    "csharp": FUNCTION_TYPES["csharp"] | {"lambda_expression", "anonymous_method_expression"},
    "nodejs": FUNCTION_TYPES["nodejs"] | {"class_declaration", "class"},
    "php": FUNCTION_TYPES["php"] | {"class_declaration"},
}
BLOCKS = {"block", "statement_block", "compound_statement"}
LOOP_TYPES = {"while_statement", "for_statement", "do_statement"}
RETURN_TYPES = {"return_statement"}


def _f(rule, line, module, **kw):
    return make_finding(rule, line, severity="low", **kw) | {"module": module}


def _local(node, lang):
    """Descendants of `node` without entering nested functions / lambdas (the nested node itself is yielded)."""
    stack = list(reversed(node.children))
    while stack:
        n = stack.pop()
        yield n
        if n.type in NESTED[lang]:
            continue
        stack.extend(reversed(n.children))


def _block(n):
    if n is None:
        return None
    b = n.child_by_field_name("body")
    if b is not None:
        return b
    return next((c for c in n.children if c.type in BLOCKS), None)


def _try_body(t):
    return _block(t)


def _catches(t):
    return [c for c in t.children if c.type in CATCH_TYPES]


def _has(node, lang, types) -> bool:
    return node is not None and any(x.type in types for x in _local(node, lang))


def _catch_var(c, src, lang) -> str:
    if lang == "csharp":
        decl = next((x for x in c.children if x.type == "catch_declaration"), None)
        nm = decl.child_by_field_name("name") if decl is not None else None
    elif lang == "nodejs":
        nm = c.child_by_field_name("parameter")
    else:
        nm = c.child_by_field_name("name")
    return _text(src, nm).strip() if nm is not None else ""


def _within(node, ancestor) -> bool:
    p = node
    while p is not None:
        if p.id == ancestor.id:
            return True
        p = p.parent
    return False


def _in_finally(node, stop) -> bool:
    p = node.parent
    while p is not None and (stop is None or p.id != stop.id):
        if p.type == "finally_clause":
            return True
        p = p.parent
    return False


FIXTURE_MARK_RE = re.compile(r"^(?://|#|/\*)\s*(?:EXPECT|SAFE)\s*:")


def _reason_comment(cm, src) -> bool:
    """A comment that can explain the code next to it (vetgate's own fixture markers do not)."""
    return not FIXTURE_MARK_RE.match(_text(src, cm).strip())


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s)


def _fn_params(fn, src) -> list[str]:
    ps = fn.child_by_field_name("parameters") if fn is not None else None
    if ps is None:
        one = fn.child_by_field_name("parameter") if fn is not None else None
        return [_text(src, one)] if one is not None else []
    out = []
    for c in ps.named_children:
        if c.type == "comment":
            continue
        pat = c.child_by_field_name("pattern") or c.child_by_field_name("name") or c
        out.append(_text(src, pat).strip())
    return out


# ------------------------------------------------------------------ FINALLY_OVERRIDES_EXCEPTION

def _finally_overrides(root, src, lang, module):
    out = []
    for f in _walk(root, {"finally_clause"}):
        t = f.parent
        if t is None or t.type != "try_statement":
            continue
        cs = _catches(t)
        # every exception already swallowed by a broad catch that never throws: nothing in flight to override
        if cs and any(_catch_is_broad(c, src, lang) for c in cs) and \
                not any(_has(_block(c), lang, THROW_TYPES) for c in cs):
            continue
        body = _block(f)
        if body is None:
            continue
        for x in _local(body, lang):
            if x.type not in RETURN_TYPES and x.type not in THROW_TYPES:
                continue
            if x.type in RETURN_TYPES and lang == "csharp":
                continue
            # a throw handled by a try/catch nested inside the finally does not escape
            p, guarded = x.parent, False
            while p is not None and p.id != body.id:
                if p.type == "try_statement" and _catches(p) and _try_body(p) is not None and _within(x, _try_body(p)):
                    guarded = True
                    break
                p = p.parent
            if guarded:
                continue
            what = "return" if x.type in RETURN_TYPES else "throw"
            out.append(_f("FINALLY_OVERRIDES_EXCEPTION", _line(x), module, source=f"{what} inside finally",
                          guard="finally does more than clean up",
                          sink="the exception raised in the try block",
                          reason=f"A {what} in finally runs while an exception may be propagating and discards it "
                                 "(or replaces it): the caller gets a normal result or a different error and the real "
                                 "failure is lost. Keep finally for cleanup only."))
            break
    return out


# ------------------------------------------------------------------ SETTLED_REJECTIONS_IGNORED

INSPECT_RE = re.compile(r"\.\s*status\b|\.\s*reason\b|\brejected\b|\bfulfilled\b|\bstatus\s*[:}]")


def _settled_ignored(root, src, lang, module):
    if lang != "nodejs":
        return []
    out = []
    for call in _walk(root, {"call_expression"}):
        fn = call.child_by_field_name("function")
        if fn is None or not _norm(_text(src, fn)).endswith("Promise.allSettled"):
            continue
        node, p = call, call.parent
        while p is not None and p.type in {"await_expression", "parenthesized_expression"}:
            node, p = p, p.parent
        if p is None:
            continue
        scope = enclosing_fn(call, lang) or root
        rest = _text(src, scope)[call.end_byte - scope.start_byte:]
        dropped = False
        if p.type == "expression_statement":
            dropped = True
        elif p.type == "variable_declarator":
            nm = p.child_by_field_name("name")
            name = _text(src, nm) if nm is not None and nm.type == "identifier" else ""
            if not name:
                continue
            if INSPECT_RE.search(rest) or re.search(rf"\breturn\s+{re.escape(name)}\s*(?:;|$|\}})|[(,]\s*{re.escape(name)}\s*[,)]|"
                                                    rf"\.\.\.\s*{re.escape(name)}\b", rest):
                continue
            dropped = True
        elif p.type == "member_expression" and _text(src, p.child_by_field_name("property") or p).endswith("then"):
            cb = p.parent
            if cb is not None and cb.type == "call_expression" and not INSPECT_RE.search(_text(src, cb)):
                dropped = True
        if dropped:
            out.append(_f("SETTLED_REJECTIONS_IGNORED", _line(call), module, source="Promise.allSettled(...)",
                          guard="no outcome is checked for status 'rejected'",
                          sink="partial failure reported as success",
                          reason="allSettled never throws: a rejected operation is only visible in its outcome "
                                 "object. Inspect each result (status / reason), log or retry the failures and report "
                                 "them to the caller."))
    return out


# ------------------------------------------------------------------ CATCH_REPORTS_SUCCESS (mirror of the success path)

IDEMPOTENT_CATCH_RE = re.compile(r"(?i)duplicate|conflict|already|unique|concurrency|notfound|not_found")
CS_SUCCESS_RE = re.compile(r"^(?:Ok|NoContent|Created\w*|Accepted\w*|(?:Typed)?Results\.(?:Ok|NoContent|Created\w*|"
                           r"Accepted\w*)|newOk(?:Object)?Result|true|Task\.FromResult\(true\))(?:\(|$)")
JS_SUCCESS_RE = re.compile(r"^(?:\w+\.)?(?:res|response|reply)\.(?:json|send|end|sendStatus|redirect|render)\(|^true$")
PHP_SUCCESS_RE = re.compile(r"(?i)^(?:response\(\)->(?:json|noContent)\(|response\(|redirect\(|back\(|"
                            r"newJsonResponse\(|true$)")
FAILURE_WORD_RE = re.compile(r"(?i)\berror|\bfail|\binvalid|\bfalse\b|\bdenied|\bwarning|\bdanger|\bnull\b|"
                             r"\bundefined\b|\bdefault\b")
ERROR_STATUS_TXT_RE = re.compile(r"[(,]\s*[45]\d\d\s*[),]|status(?:Code)?\s*[:=(]\s*[45]\d\d")


ACTION_NAME_RE = re.compile(r"(?i)^_?(?:try)?(?:send|save|charge|pay|create|update|delete|remove|sync|import|upload|"
                            r"publish|store|persist|submit|notify|write|commit|enqueue|queue|deliver|place|register|"
                            r"subscribe|transfer|refund|book|reserve|insert|post|email|mail|dispatch|push)")


def _fn_name(fn, src) -> str:
    from .agentic import fn_name
    return fn_name(fn, src)


LOG_CALL_RE = re.compile(r"(?i)(?:await\s+)?(?:[\w$.]*\b(?:log|logger|logging|console)\w*\s*(?:\.|::|->)|"
                         r"_?logger\w*\s*(?:\.|->)|Log::|report\s*\(|error_log\s*\(|Sentry|captureException)")


def _answer_norm(expr_text: str) -> str:
    s = _norm(expr_text)
    s = re.sub(r"^return", "", s)
    s = re.sub(r"^await", "", s)
    s = s.rstrip(";")
    s = re.sub(r"\.status\(2\d\d\)", "", s)
    s = re.sub(r",20[0-4]\)$", ")", s)
    return s


def _answers(node, src, lang, after: int = -1) -> list[tuple[str, object]]:
    """(normalized answer, node) for return values and Express response calls in `node` (local)."""
    out = []
    for x in _local(node, lang):
        if x.start_byte < after:
            continue
        if x.type in RETURN_TYPES:
            v = next((c for c in x.named_children if c.type != "comment"), None)
            if v is not None:
                out.append((_answer_norm(_text(src, v)), x))
        elif lang == "nodejs" and x.type == "expression_statement":
            e = x.named_children[0] if x.named_children else None
            if e is not None and e.type in {"call_expression", "await_expression"}:
                out.append((_answer_norm(_text(src, e)), x))
    return out


def _is_success(ans: str, lang: str) -> bool:
    if FAILURE_WORD_RE.search(ans) or ERROR_STATUS_TXT_RE.search(ans):
        return False
    rx = {"csharp": CS_SUCCESS_RE, "nodejs": JS_SUCCESS_RE, "php": PHP_SUCCESS_RE}[lang]
    return bool(rx.search(ans))


def _catch_mirrors_success(root, src, lang, module, comments):
    out = []
    for c in _walk(root, CATCH_TYPES):
        t, body = c.parent, _block(c)
        if body is None or t is None or t.type != "try_statement" or not _catch_is_broad(c, src, lang):
            continue
        if _has(body, lang, THROW_TYPES):
            continue
        head = _text(src, c)[:body.start_byte - c.start_byte]
        if IDEMPOTENT_CATCH_RE.search(head):
            continue
        if any(cm.start_byte > body.start_byte and cm.end_byte < body.end_byte and cm.start_point[0] > body.start_point[0]
               and _reason_comment(cm, src) for cm in comments):
            continue  # a reason given inside the catch
        mine = [(a, n) for a, n in _answers(body, src, lang) if _is_success(a, lang)]
        if not mine:
            continue
        fn = enclosing_fn(c, lang)
        tb = _try_body(t)
        ok = {a for a, _ in _answers(tb, src, lang)} if tb is not None else set()
        if fn is not None and _block(fn) is not None:
            ok |= {a for a, _ in _answers(_block(fn), src, lang, after=t.end_byte)}
        hit = next(((a, n) for a, n in mine if a in ok), None)
        if hit is None:
            continue
        if hit[0] in {"true", "Task.FromResult(true)"} and \
                not ACTION_NAME_RE.match(_fn_name(fn, src) if fn is not None else ""):
            continue  # a plain boolean answer (IsRebootRequired, RunCycle): true is not a success claim there
        # the catch also tells the client about the failure (an error event written to a stream, a flash message):
        # failure words in any statement other than the answer and log calls
        others = [x for x in body.named_children if x.type != "comment" and x.id != hit[1].id and
                  not LOG_CALL_RE.match(_text(src, x).lstrip())]
        if any(FAILURE_WORD_RE.search(_text(src, x)) for x in others):
            continue
        out.append(_f("CATCH_REPORTS_SUCCESS", _line(hit[1]), module, source=f"catch answers {short(hit[0], 50)}",
                      guard="the failure path answers exactly what the success path answers",
                      sink="caller / client state",
                      reason="The caller cannot tell the operation failed: the catch returns the same success result "
                             "as the normal path. Return an error status / false / a failure result, or rethrow, "
                             "and log the exception."))
    return out


# ------------------------------------------------------------------ CATCH_LEAVES_REQUEST_HANGING (Node)

def _catch_hangs(root, src, masked, lang, module):
    if lang != "nodejs":
        return []
    out = []
    for c in _walk(root, CATCH_TYPES):
        fn, t, body = enclosing_fn(c, lang), c.parent, _block(c)
        if fn is None or body is None or t is None or t.type != "try_statement":
            continue
        ps = _fn_params(fn, src)
        if len(ps) < 2 or ps[0] not in {"req", "request"} or ps[1] not in {"res", "response"}:
            continue
        res_name = ps[1]
        nxt = ps[2] if len(ps) > 2 else "next"
        stmts = [x for x in body.named_children if x.type != "comment"]
        if not stmts or (len(stmts) == 1 and _norm(_text(src, stmts[0])) in {"return;", "return"}):
            continue  # empty catch: EMPTY_CATCH_BLOCK
        btxt = masked[body.start_byte:body.end_byte].decode("utf-8", "ignore")
        if re.search(rf"\b{re.escape(res_name)}\b|\b{re.escape(nxt)}\b|\bthrow\b", btxt):
            continue
        tb = _try_body(t)
        if tb is None or not re.search(rf"\b{re.escape(res_name)}\s*\.",
                                       masked[tb.start_byte:tb.end_byte].decode("utf-8", "ignore")):
            continue
        fb = _block(fn)
        after = masked[t.end_byte:fb.end_byte].decode("utf-8", "ignore") if fb is not None else ""
        if re.search(rf"\b{re.escape(res_name)}\b|\b{re.escape(nxt)}\b", after):
            continue
        out.append(_f("CATCH_LEAVES_REQUEST_HANGING", _line(c), module, source="catch with no response",
                      guard="the catch neither responds, calls next(err) nor rethrows",
                      sink="HTTP response never sent",
                      reason="The error is caught and dropped inside a request handler: the client waits until "
                             "it times out and the failure is invisible to the error middleware. Respond with an "
                             "error status or call next(err)."))
    return out


# ------------------------------------------------------------------ PROMISE_REJECTION_SWALLOWED (Node)

SERVER_HINT_RE = re.compile(rb"""require\(\s*['"](?:express|pg|mysql2?|mongoose|sequelize|knex|ioredis|redis|"""
                            rb"""fs|node:\w+|@prisma/client)['"]|from\s+['"](?:express|pg|mysql2?|mongoose|sequelize|"""
                            rb"""knex|ioredis|redis|fs|node:\w+|@prisma/client|next/server)['"]|\b(?:req|res)\s*\.""")
NOOP_RE = re.compile(r"^(?:\(\s*\w*\s*\)|\w+)\s*=>\s*(?:\{\s*\}|null|undefined|void\s*0|\{\s*return\s*;?\s*\})$|"
                     r"^function\s*\w*\s*\(\s*\w*\s*\)\s*\{\s*\}$|^(?:_\.)?noop$")


def _promise_swallowed(root, src, masked, lang, module, path, comments):
    if lang != "nodejs" or not SERVER_HINT_RE.search(src):
        return []
    from .agentic import _client_only
    if _client_only(path, src, lang):
        return []
    lines = src.decode("utf-8", "ignore").split("\n")
    reasons = [cm for cm in comments if _reason_comment(cm, src)]
    comment_lines = {cm.start_point[0] for cm in reasons} | {cm.end_point[0] for cm in reasons}
    out = []
    for call in _walk(root, {"call_expression"}):
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            continue
        prop = fn.child_by_field_name("property")
        if prop is None or _text(src, prop) != "catch":
            continue
        args = call.child_by_field_name("arguments")
        a = [x for x in (args.named_children if args is not None else []) if x.type != "comment"]
        if len(a) != 1:
            continue
        if any(_reason_comment(x, src) for x in _walk(a[0], {"comment"})):
            continue
        if not NOOP_RE.match(" ".join(_text(src, a[0]).split())):
            continue
        ln = prop.start_point[0]  # the `.catch` token: a chain can start many lines above it
        if {ln, ln - 1} & comment_lines:
            continue  # reason written next to it
        stmt = call.parent
        while stmt is not None and stmt.type not in {"expression_statement", "lexical_declaration",
                                                    "variable_declaration", "return_statement"}:
            stmt = stmt.parent
        if stmt is not None and stmt.start_point[0] - 1 in comment_lines:
            continue
        _ = lines
        out.append(_f("PROMISE_REJECTION_SWALLOWED", ln + 1, module, source=f".catch({short(_text(src, a[0]), 30)})",
                      guard="rejection handler that does nothing, no reason given",
                      sink="failure of the awaited operation",
                      reason="The rejection is silenced: nobody logs it and nobody is told the operation failed. "
                             "Log it (and handle it), or say in a comment why it is safe to ignore."))
    return out


# ------------------------------------------------------------------ TASK_EXCEPTION_UNOBSERVED (C#)

def _body_wide_try(method, src) -> bool:
    body = _block(method)
    if body is None:
        return False
    stmts = [x for x in body.named_children if x.type != "comment"]
    return len(stmts) >= 1 and stmts[-1].type == "try_statement" and \
        any(c.type == "catch_clause" for c in stmts[-1].children) and \
        all(s.type in {"try_statement", "local_declaration_statement"} for s in stmts)


LOGGISH_RE = re.compile(r"(?i)log|audit|telemetry|track|metric|trace")


def _task_unobserved(root, src, lang, module):
    if lang != "csharp":
        return []
    methods = {}
    for m in _walk(root, {"method_declaration", "local_function_statement"}):
        nm = m.child_by_field_name("name")
        if nm is not None:
            methods.setdefault(_text(src, nm), m)
    out = []
    for a in _walk(root, {"assignment_expression"}):
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if left is None or right is None or _text(src, left).strip() != "_" or right.type != "invocation_expression":
            continue
        if a.parent is None or a.parent.type != "expression_statement":
            continue
        fn = right.child_by_field_name("function")
        name_node = fn.child_by_field_name("name") if fn is not None and fn.type == "member_access_expression" else fn
        name = _text(src, name_node).split("<")[0].strip() if name_node is not None else ""
        if not name.endswith("Async") or name in {"Run", "StartNew"}:
            continue
        if LOGGISH_RE.search(name):
            continue  # best-effort logging / audit / telemetry write
        callee = methods.get(name)
        if callee is not None and _body_wide_try(callee, src):
            continue
        out.append(_f("TASK_EXCEPTION_UNOBSERVED", _line(a), module, source=f"_ = {short(_text(src, right), 50)}",
                      guard="task discarded: no await, no ContinueWith, no try/catch in the callee",
                      sink="exceptions of the background operation",
                      reason="A discarded task's exception is never observed: the failure is silent (no log, no "
                             "retry) and the work may be cut off on shutdown. Await it, attach a fault "
                             "continuation that logs, or hand it to a hosted background queue."))
    return out


# ------------------------------------------------------------------ WORKER_LOOP_UNCAUGHT_EXCEPTION / CATCH_RETRIES_FOREVER

STOP_FLAG_RE = re.compile(r"(?i)^!?\s*[\w$.>()-]*(?:IsCancellationRequested|stop\w*|running|shutdown\w*|"
                          r"shuttingDown|cancel\w*|aborted|alive|active|keepGoing)(?:\(\))?$")
DELAY_RE = re.compile(r"(?i)\b(?:Delay|Sleep|sleep|usleep|setTimeout|wait\w*|backoff\w*|delay\w*|pause)\s*\(|"
                      r"\bnew\s+Promise\b")
COUNTER_RE = re.compile(r"(?i)\b\w*(?:attempt|retr|tries|tried|count|max)\w*\b|\+\+|--|\+=\s*1\b")
WORK_SKIP_PHP = {"sleep", "usleep", "echo", "print", "printf", "info", "line", "comment", "time", "microtime"}


def _cond_text(loop, src) -> str | None:
    """Condition text of an endless or stop-flag loop: "" for `for (;;)`, None when the loop is bounded."""
    cond = loop.child_by_field_name("condition")
    if loop.type == "for_statement":
        if cond is None or cond.type == "empty_statement" or _norm(_text(src, cond)) in {";", ""}:
            init = loop.child_by_field_name("initializer") or loop.child_by_field_name("initialize")
            if init is not None and _norm(_text(src, init)) not in {";", ""}:
                return None
            return "" if not [c for c in loop.named_children if c.type not in BLOCKS and c.type not in
                              {"empty_statement", "comment"}] else None
        return None
    if cond is None:
        return None
    return _norm(_text(src, cond)).strip("()")


def _endless(ctext: str | None) -> bool:
    return ctext is not None and ctext.lower() in {"", "true", "1"}


def _exits(loop, body, lang) -> bool:
    for x in _local(body, lang):
        if x.type in RETURN_TYPES or x.type in {"yield_statement"}:
            return True
        if x.type == "break_statement":
            p = x.parent
            while p is not None and p.id != loop.id and p.type not in LOOP_TYPES | {"switch_statement",
                                                                                   "switch_section",
                                                                                   "switch_block"}:
                p = p.parent
            if p is not None and p.id == loop.id:
                return True
    return False


def _safe_helpers(root, src, lang) -> set[str]:
    """Same-file functions whose body is one try/catch (they handle their own failures)."""
    out = set()
    for fn in _walk(root, FUNCTION_TYPES[lang]):
        b = _block(fn)
        if b is None or b.type not in BLOCKS:
            continue
        stmts = [x for x in b.named_children if x.type != "comment"]
        if stmts and stmts[-1].type == "try_statement" and _catches(stmts[-1]) and \
                all(x.type in {"try_statement", "local_declaration_statement", "lexical_declaration",
                               "variable_declaration"} for x in stmts):
            from .agentic import fn_name
            nm = fn_name(fn, src)
            if nm:
                out.add(nm)
    return out


def _await_risky(x, src, safe: set[str]) -> bool:
    """An await whose callee is not a same-file self-catching helper."""
    if any(c.type == "new_expression" and _text(src, c).startswith("new Promise") for c in x.named_children):
        return False  # `await new Promise(r => setTimeout(r, ms))`: a delay
    call = next((c for c in x.named_children if c.type in {"call_expression", "invocation_expression"}), None)
    if call is None:
        return True
    fn = call.child_by_field_name("function")
    name = _text(src, fn).split(".")[-1].strip() if fn is not None else ""
    return name not in safe


def _has_work(body, src, lang, safe: set[str] = frozenset()) -> bool:
    if lang in {"csharp", "nodejs"}:
        return any(x.type == "await_expression" and _await_risky(x, src, safe) for x in _local(body, lang))
    for x in _local(body, lang):
        if x.type in {"member_call_expression", "scoped_call_expression"}:
            nm = x.child_by_field_name("name")
            if nm is not None and _text(src, nm).lower() not in WORK_SKIP_PHP:
                return True
    return False


def _covered(node, fn_body, lang) -> bool:
    """`node` sits in the body of a try statement that has a catch (below fn_body)."""
    p, child = node.parent, node
    while p is not None and p.id != fn_body.id:
        if p.type == "try_statement" and _catches(p) and _try_body(p) is not None and _try_body(p).id == child.id:
            return True
        child, p = p, p.parent
    return False


def _loops(root, src, masked, lang, module):
    out = []
    safe = _safe_helpers(root, src, lang)
    for loop in _walk(root, LOOP_TYPES):
        body = loop.child_by_field_name("body") or next((c for c in loop.named_children if c.type in BLOCKS), None)
        if body is None or body.type not in BLOCKS:
            continue
        ctext = _cond_text(loop, src)
        if ctext is None or not (_endless(ctext) or STOP_FLAG_RE.match(ctext)):
            continue
        tries = [x for x in _local(body, lang) if x.type == "try_statement" and _catches(x)]
        if not tries:
            if not _exits(loop, body, lang) and _has_work(body, src, lang, safe):
                out.append(_f("WORKER_LOOP_UNCAUGHT_EXCEPTION", _line(loop), module,
                              source=f"loop while ({short(ctext or 'forever', 40)}) with no try/catch",
                              guard="no per-iteration error handling",
                              sink="the background worker / consumer",
                              reason="One failing iteration throws out of the loop and the worker stops for good "
                                     "(a hosted service stops, a consumer stops consuming), usually without anyone "
                                     "noticing. Catch and log per iteration, honour the stop signal, back off."))
            continue
        if not _endless(ctext) or COUNTER_RE.search(_text(src, loop.child_by_field_name("condition") or body)[:0]):
            continue
        for t in tries:
            tb = _try_body(t)
            if tb is None or not any(x.type in RETURN_TYPES | {"break_statement"} for x in _local(tb, lang)):
                continue  # not a retry: success does not leave the loop
            loop_txt = masked[body.start_byte:body.end_byte].decode("utf-8", "ignore")
            if COUNTER_RE.search(loop_txt):
                continue
            for c in _catches(t):
                cb = _block(c)
                if cb is None:
                    continue
                ctxt = _text(src, cb)
                if _has(cb, lang, THROW_TYPES | RETURN_TYPES | {"break_statement"}) or DELAY_RE.search(ctxt):
                    continue
                if DELAY_RE.search(_text(src, body)[t.end_byte - body.start_byte:]):
                    continue
                out.append(_f("CATCH_RETRIES_FOREVER", _line(c), module, source="retry loop catch",
                              guard="no attempt limit, no delay, no rethrow",
                              sink="CPU / downstream service / logs",
                              reason="A persistent failure (bad credentials, host down) makes this loop retry "
                                     "immediately and forever: a hot spin that floods logs and the dependency. Bound "
                                     "the attempts, back off between them and rethrow the last error."))
    return out


TIMER_CALLS = {"setInterval", "schedule", "scheduleJob", "CronJob"}


def _timers(root, src, lang, module):
    if lang != "nodejs":
        return []
    out = []
    for call in _walk(root, {"call_expression", "new_expression"}):
        fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        name = _text(src, fn).split(".")[-1] if fn is not None else ""
        if name not in TIMER_CALLS:
            continue
        if name == "schedule" and not re.search(r"(?i)cron|schedul|agenda", _text(src, fn)):
            continue
        args = call.child_by_field_name("arguments")
        cb = next((a for a in (args.named_children if args is not None else [])
                   if a.type in {"arrow_function", "function_expression", "function"}), None)
        if cb is None or not _text(src, cb).lstrip().startswith("async"):
            continue
        body = _block(cb)
        if body is None or body.type not in BLOCKS:
            continue
        safe = _safe_helpers(root, src, lang)
        awaits = [x for x in _local(body, lang) if x.type == "await_expression" and _await_risky(x, src, safe)]
        if not awaits or all(_covered(x, body, lang) for x in awaits):
            continue
        out.append(_f("TIMER_UNHANDLED_REJECTION", _line(call), module, source=f"{name}(async () => ...)",
                      guard="await outside any try/catch in a timer callback",
                      sink="process (unhandled rejection)",
                      reason="The timer ignores the promise its callback returns: a failing tick is an unhandled "
                             "rejection, which terminates Node >= 15 by default, and the job silently stops. Wrap "
                             "the body in try/catch and log."))
    return out


# ------------------------------------------------------------------ CANCELLATION_CATCH_UNGUARDED

CANCEL_TYPES_RE = re.compile(r"^(?:System\.)?(?:Threading\.)?(?:Tasks\.)?(?:OperationCanceledException|"
                             r"TaskCanceledException)$")
CANCEL_CHECK_RE = re.compile(r"IsCancellationRequested|RequestAborted|\bis\s+(?:Operation|Task)CanceledException|"
                             r"CancellationToken")
CS_HTTP_ANSWER_RE = re.compile(r"\breturn\s+(?:StatusCode|Ok|NoContent|Accepted|(?:Typed)?Results\.|"
                               r"new\s+(?:Ok|NotFound|BadRequest|Object|Json|Content|Empty|Status\w*|NoContent|"
                               r"Unauthorized|Conflict|Accepted)\w*Result\b|"
                               r"Problem|Content|Json|BadRequest|NotFound)\b|\bStatusCode\s*=")
JS_ABORT_CHECK_RE = re.compile(r"(?i)aborted|AbortError|\.name\b|\.code\b|instanceof|destroyed|closed|ECONNRESET")


def _cancellation(root, src, masked, lang, module):
    if lang not in {"csharp", "nodejs"}:
        return []
    out = []
    for c in _walk(root, CATCH_TYPES):
        body = _block(c)
        if body is None or _has(body, lang, THROW_TYPES):
            continue
        btxt = masked[body.start_byte:body.end_byte].decode("utf-8", "ignore")
        head = masked[c.start_byte:body.start_byte].decode("utf-8", "ignore")
        if lang == "csharp":
            types = _catch_types(c, src, lang)
            if types and CANCEL_TYPES_RE.match(types[0]):
                if any(_reason_comment(x, src) for x in _walk(body, {"comment"})):
                    continue  # explained (budget / shutdown path)
                if CANCEL_CHECK_RE.search(head) or CANCEL_CHECK_RE.search(btxt) or not CS_HTTP_ANSWER_RE.search(btxt):
                    continue
                why = f"catch ({types[0]}) with no when (token.IsCancellationRequested)"
            elif _catch_is_broad(c, src, lang) and re.search(r"\b499\b", btxt) and not CANCEL_CHECK_RE.search(btxt):
                why = "catch-all answered with 499 (client closed request)"
            else:
                continue
        else:
            if not re.search(r"\b499\b", btxt) or JS_ABORT_CHECK_RE.search(btxt) or re.search(r"\bif\s*\(", btxt):
                continue
            why = "catch-all answered with 499 (client closed request)"
        out.append(_f("CANCELLATION_CATCH_UNGUARDED", _line(c), module, source=why,
                      guard="cancellation not checked against the request's own token / abort signal",
                      sink="HTTP status and error logs",
                      reason="Timeouts and real faults also surface here (HttpClient timeouts throw "
                             "TaskCanceledException), so they are answered as 'client closed request' and never "
                             "logged as errors. Catch cancellation only when the request was actually aborted "
                             "(when (ct.IsCancellationRequested)) and let other failures propagate."))
    return out


# ------------------------------------------------------------------ CATCH_ALL_AS_CLIENT_ERROR

CS_CLIENT_ERR_RE = re.compile(r"\b(?:NotFound|BadRequest|Conflict|UnprocessableEntity|ValidationProblem)\s*\(|"
                              r"StatusCode\s*\(\s*(?:400|404|409|410|422)\b|(?:Typed)?Results\.(?:NotFound|BadRequest|"
                              r"Conflict|UnprocessableEntity|ValidationProblem)\b|Status(?:400BadRequest|404NotFound|"
                              r"409Conflict|422UnprocessableEntity)")
JS_CLIENT_ERR_RE = re.compile(r"\b(?:status|sendStatus)\s*\(\s*(?:400|404|409|410|422)\b|statusCode\s*=\s*(?:400|404|409|"
                              r"410|422)\b|\bstatus\s*:\s*(?:400|404|409|410|422)\b")
PHP_CLIENT_ERR_RE = re.compile(r",\s*(?:400|404|409|410|422)\s*\)|\babort\s*\(\s*(?:400|404|409|410|422)\b|"
                               r"HTTP_(?:NOT_FOUND|BAD_REQUEST|CONFLICT|UNPROCESSABLE_ENTITY)")
TYPE_TEST_RE = {
    "csharp": re.compile(r"\bis\s+[A-Z]|\bswitch\b|GetType\(\)"),
    "nodejs": re.compile(r"instanceof|\b{var}\s*\??\.\s*(?:name|code|status|statusCode|kind|type|errno)\b"),
    "php": re.compile(r"instanceof|getCode\s*\(|get_class\s*\("),
}
DATA_CALL_RE = re.compile(r"\.\s*(?:query|execute\w*|Query\w*|Execute\w*|Find\w*|find\w*|First\w*|Single\w*|first\w*|"
                          r"ToList\w*|findOrFail|firstOrFail|get\w*Async|Get\w*Async|Send\w*Async|Save\w*|save\w*|"
                          r"create|update|delete|insert|request|fetch\w*|with)\s*[(<]|\bfetch\s*\(|\baxios\b|"
                          r"::\s*(?:find\w*|where|with|query|create|first\w*)\s*\(")


def _catch_all_client_error(root, src, masked, lang, module):
    from .errdetail import parse_only_try
    rx = {"csharp": CS_CLIENT_ERR_RE, "nodejs": JS_CLIENT_ERR_RE, "php": PHP_CLIENT_ERR_RE}[lang]
    out = []
    for c in _walk(root, CATCH_TYPES):
        t, body = c.parent, _block(c)
        if body is None or t is None or t.type != "try_statement" or not _catch_is_broad(c, src, lang):
            continue
        if lang == "csharp" and any(x.type == "catch_filter_clause" for x in c.children):
            continue
        if _has(body, lang, THROW_TYPES):
            continue
        btxt = masked[body.start_byte:body.end_byte].decode("utf-8", "ignore")
        m = rx.search(btxt)
        tt = TYPE_TEST_RE[lang]
        if lang == "nodejs":
            tt = re.compile(tt.pattern.replace("{var}", re.escape(_catch_var(c, src, lang) or "err")))
        if m is None or tt.search(btxt):
            continue
        tb = _try_body(t)
        if tb is None:
            continue
        ttxt = masked[tb.start_byte:tb.end_byte].decode("utf-8", "ignore")
        if not DATA_CALL_RE.search(ttxt) or parse_only_try(c, src):
            continue
        out.append(_f("CATCH_ALL_AS_CLIENT_ERROR", _line(c), module, source=f"catch-all answers {short(m.group(0), 30)}",
                      guard="every exception mapped to a client error, no type test",
                      sink="HTTP status / monitoring",
                      reason="Database outages, timeouts and bugs are reported as 'not found' / 'invalid' (4xx): "
                             "clients act on a wrong answer and server errors never show up in error monitoring. "
                             "Catch the specific expected exception for the 4xx, and let the rest reach a logged "
                             "500 handler."))
    return out


# ------------------------------------------------------------------ EXCEPTION_WRAPPED_WITHOUT_INNER (C#, PHP)

TRANSLATION_TYPE_RE = re.compile(r"(?i)http|status|notfound|badrequest|validation|unauthori[sz]|forbidden|conflict|"
                                 r"argument|abort|response|problem|rpc|invalidinput|usererror|clienterror|"
                                 r"unprocessable|precondition|authentication|authorization|denied")


FORMAT_EXC_RE = re.compile(r"(?i)json|format|parse|xml|yaml|csv|invalidcast|overflow|cryptographic|base64|decode")


def _wrapped_without_inner(root, src, lang, module):
    if lang not in {"csharp", "php"}:
        return []
    out = []
    for c in _walk(root, CATCH_TYPES):
        body = _block(c)
        if body is None:
            continue
        if any(x.type == "catch_filter_clause" for x in c.children):
            continue  # `catch (X) when (..)`: a deliberate, narrowed translation
        if any(x.type == "comment" and _reason_comment(x, src) for x in _walk(body, {"comment"})):
            continue  # the translation is explained
        if any(FORMAT_EXC_RE.search(t) for t in _catch_types(c, src, lang)):
            continue  # malformed input: the parser's stack adds nothing to "invalid data"
        var = _catch_var(c, src, lang)
        var_re = re.compile(rf"(?<![\w$]){re.escape(var)}(?![\w]|\s*(?:\.|->|\?\.|\?->))") if var else None
        for th in _local(body, lang):
            if th.type not in THROW_TYPES:
                continue
            newx = next((x for x in th.named_children if x.type == "object_creation_expression"), None)
            if newx is None:
                continue
            tnode = newx.child_by_field_name("type") or next((x for x in newx.named_children
                                                              if x.type in {"name", "qualified_name", "identifier",
                                                                            "generic_name"}), None)
            tname = _text(src, tnode) if tnode is not None else ""
            if TRANSLATION_TYPE_RE.search(tname):
                continue
            ntxt = _text(src, newx)
            if var_re is not None and var_re.search(ntxt):
                continue  # inner / previous kept
            # logged elsewhere in the catch: the original trace survives in the logs
            others = _text(src, body).replace(ntxt, "")
            if var_re is not None and var_re.search(others):
                continue
            types = _catch_types(c, src, lang)
            out.append(_f("EXCEPTION_WRAPPED_WITHOUT_INNER", _line(th), module,
                          source=f"throw new {short(tname, 40)}(...) in catch ({short(' | '.join(types) or 'all', 40)})",
                          guard="the caught exception is not passed as inner / previous and not logged",
                          sink="stack trace of the original failure",
                          reason="Wrapping without the original exception throws away its type, message and stack: "
                                 "the logs show only where it was rethrown. Pass it on (new X(\"..\", ex) / "
                                 "new X('..', 0, $e)) or use a bare throw."))
            break
    return out


# ------------------------------------------------------------------ RESOURCE_LEAK_ON_ERROR

JS_BEGIN_RE = re.compile(r"""\.\s*query\s*\(\s*['"`]\s*(?:BEGIN|START\s+TRANSACTION)\b""", re.I)
ROLLBACK_RE = re.compile(r"(?i)rollback|abortTransaction|\.abort\s*\(")
TX_FACTORY_RE = re.compile(r"(?:\.|::|->)\s*(?:transaction|startTransaction|beginTransaction)\s*\(\s*(?:\{[^}]*\})?\s*\)$")
CS_DISPOSABLE_RE = re.compile(r"^(?:\w+\.)*(?:Sql|Npgsql|MySql|Oracle|Sqlite|Odbc|OleDb|Db)?(?:Connection|DataReader)$|"
                              r"^(?:\w+\.)*(?:FileStream|StreamWriter|StreamReader|BinaryWriter|BinaryReader)$")
ACQUIRE_RELEASE = {
    "csharp": [(re.compile(r"^(?P<x>[\w.]+)\.Wait(?:Async)?\("), "{x}.Release("),
               (re.compile(r"^Monitor\.Enter\((?P<x>[\w.]+)"), "Monitor.Exit("),
               (re.compile(r"^(?P<x>[\w.]+)\.Enter(?P<k>Read|Write|UpgradeableRead)Lock\("), "{x}.Exit{k}Lock("),
               (re.compile(r"^(?P<x>[\w.]+)\.WaitOne\("), "{x}.ReleaseMutex(")],
    "nodejs": [(re.compile(r"^(?P<x>[\w$.]+)\.(?:acquire|lock)\("), "{x}.release(")],
    "php": [(re.compile(r"^flock\((?P<x>\$\w+),LOCK_EX"), "flock({x},LOCK_UN")],
}


def _leak(rule_line, module, what, guard):
    return _f("RESOURCE_LEAK_ON_ERROR", rule_line, module, source=what, guard=guard,
              sink="connection / lock / transaction left open after an exception",
              reason="When anything in between throws, the cleanup line never runs: the transaction stays open "
                     "holding locks, the pooled connection / lock is never returned, and the next requests hang "
                     "or fail. Roll back in catch / release in finally, or use using / a managed transaction.")


def _resource_leaks(root, src, masked, lang, module):
    out = []
    fns = list(_walk(root, FUNCTION_TYPES[lang]))
    for fn in fns:
        fb = _block(fn)
        if fb is None or fb.type not in BLOCKS:
            continue
        raw = _text(src, fb)
        local = list(_local(fb, lang))
        # transactions with no rollback anywhere in the function
        if not ROLLBACK_RE.search(raw):
            begin = None
            for x in local:
                if x.type not in {"call_expression", "invocation_expression", "member_call_expression",
                                  "scoped_call_expression"}:
                    continue
                xt = _norm(_text(src, x))
                if lang == "nodejs" and JS_BEGIN_RE.search(_text(src, x)) and re.search(r"(?i)commit", raw):
                    cat = next((c for c in local if c.type in CATCH_TYPES), None)
                    begin = (cat if cat is not None else x, "query('BEGIN') with no ROLLBACK")
                    break
                if TX_FACTORY_RE.search(xt) and re.search(r"(?i)commit", raw):
                    args = x.child_by_field_name("arguments")
                    if args is not None and any(a.type in NESTED[lang] for a in args.named_children):
                        continue  # managed: transaction(async t => ..) commits / rolls back itself
                    if lang == "csharp":
                        decl = x.parent
                        while decl is not None and decl.type not in {"local_declaration_statement",
                                                                     "using_statement", "expression_statement"}:
                            decl = decl.parent
                        if decl is None or decl.type == "using_statement" or \
                                any(k.type == "using" or _text(src, k) == "using" for k in decl.children):
                            continue
                    if lang == "nodejs" and x.parent is not None and x.parent.type == "expression_statement" and \
                            "startTransaction" not in xt:
                        continue
                    begin = (x, f"{short(_text(src, x), 40)} with no rollback")
                    break
            if begin is not None:
                out.append(_leak(_line(begin[0]), module, begin[1], "no rollback on the error path"))
                continue
        # acquire / release where the release is not in a finally block
        done = False
        for pat, rel in ACQUIRE_RELEASE.get(lang, []):
            for x in local:
                if x.type not in {"invocation_expression", "call_expression", "function_call_expression"}:
                    continue
                m = pat.match(_norm(_text(src, x))[:200])
                if m is None:
                    continue
                if x.parent is not None and x.parent.type == "await_expression":
                    x = x.parent
                gd = m.groupdict()
                needle = rel.format(**{k: v or "" for k, v in gd.items()})
                rels = [y for y in local if y.type in {"invocation_expression", "call_expression",
                                                       "function_call_expression"}
                        and _norm(_text(src, y)).startswith(needle) and y.start_byte > x.end_byte]
                if lang == "nodejs" and not rels:
                    # const release = await mutex.acquire(); ... release();
                    d = x.parent
                    if d is not None and d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                        nm = _text(src, d.child_by_field_name("name"))
                        rels = [y for y in local if y.type == "call_expression" and
                                _norm(_text(src, y)) == f"{nm}()" and y.start_byte > x.end_byte]
                if rels and not any(_in_finally(y, fb) for y in rels):
                    out.append(_leak(_line(x), module, f"{short(_text(src, x), 40)} released outside finally",
                                     "release skipped when the guarded code throws"))
                    done = True
                    break
            if done:
                break
        if done:
            continue
        # C# connection / stream declared without using and closed explicitly outside finally
        if lang == "csharp":
            for d in local:
                if d.type != "local_declaration_statement" or any(_text(src, k) == "using" for k in d.children):
                    continue
                v = next((x for x in _walk(d, {"variable_declarator"})), None)
                newx = next((x for x in _walk(d, {"object_creation_expression"})), None)
                if v is None or newx is None:
                    continue
                tnode = newx.child_by_field_name("type")
                if tnode is None or not CS_DISPOSABLE_RE.match(_text(src, tnode)):
                    continue
                nm = _text(src, v.child_by_field_name("name") or v.named_children[0])
                closes = [y for y in local if y.type == "invocation_expression" and
                          re.match(rf"^{re.escape(nm)}\.(?:Close|Dispose)\(", _norm(_text(src, y)))]
                if closes and not any(_in_finally(y, fb) for y in closes):
                    out.append(_leak(_line(d), module, f"{nm} = new {_text(src, tnode)}(..) closed outside finally",
                                     "no using / finally: Close() skipped when a call in between throws"))
                    break
        if lang == "php":
            for x in local:
                if x.type != "assignment_expression":
                    continue
                left, right = x.child_by_field_name("left"), x.child_by_field_name("right")
                if right is None or right.type != "function_call_expression" or \
                        not _norm(_text(src, right)).startswith("fopen("):
                    continue
                nm = _text(src, left)
                closes = [y for y in local if y.type == "function_call_expression" and
                          _norm(_text(src, y)).startswith(f"fclose({nm})")]
                if not closes or any(_in_finally(y, fb) for y in closes):
                    continue
                between = src[x.end_byte:closes[0].start_byte].decode("utf-8", "ignore")
                if re.search(r"\$this\s*->\s*\w+\s*\(|\bself::|\bstatic::|\bthrow\b|::\w+\s*\(", between):
                    out.append(_leak(_line(x), module, f"{nm} = fopen(..) closed outside finally",
                                     "fclose skipped when a call in between throws"))
                    break
    return out


# ------------------------------------------------------------------ Express `errorhandler()` outside development

ENV_COND_RE = re.compile(r"(?i)NODE_ENV|development|\bisDev\w*|get\(\s*['\"]env['\"]\s*\)|\bdev\b|\benv\b")


def _errorhandler_pkg(root, src, lang, module):
    if lang != "nodejs" or b"errorhandler" not in src:
        return []
    names = set(re.findall(rb"""(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['"]errorhandler['"]\s*\)|"""
                           rb"""import\s+([\w$]+)\s+from\s+['"]errorhandler['"]""", src))
    names = {(a or b).decode() for a, b in names}
    out = []
    for call in _walk(root, {"call_expression"}):
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "member_expression" or _text(src, fn.child_by_field_name("property") or fn) != "use":
            continue
        args = call.child_by_field_name("arguments")
        a = [x for x in (args.named_children if args is not None else []) if x.type == "call_expression"]
        if not any(_text(src, x.child_by_field_name("function")) in names for x in a):
            continue
        p, guarded = call.parent, False
        while p is not None:
            if p.type in {"if_statement", "ternary_expression"}:
                cond = p.child_by_field_name("condition")
                if cond is not None and ENV_COND_RE.search(_text(src, cond)):
                    guarded = True
                    break
            p = p.parent
        if guarded:
            continue
        out.append(_f("DEBUG_ERROR_DETAILS_ENABLED", _line(call), module, source="app.use(errorhandler())",
                      guard="development error handler mounted with no NODE_ENV check",
                      sink="error responses with stack traces",
                      reason="errorhandler is meant for development only: it sends the full stack trace and error "
                             "object to the client. Mount it only when NODE_ENV === 'development'."))
    return out


# ------------------------------------------------------------------ UNHANDLED_MISSING_RECORD

JS_FIND_RE = re.compile(r"\.\s*(?:findById|findOne|findByPk|findUnique|findFirst)\s*\(")
PHP_FIND_RE = re.compile(r"(?:::|->)\s*(?:find|first)\s*\(")
CS_THROWING_LOOKUP = {"First", "Single", "FirstAsync", "SingleAsync"}


def _null_checked(txt: str, var: str) -> bool:
    v = re.escape(var)
    return bool(re.search(rf"!\s*{v}\b|\b{v}\s*(?:===?|!==?|\?\?|&&|\|\||\?(?!\s*[.-]))|"
                          rf"(?:===?|!==?)\s*{v}\b|if\s*\(\s*{v}\s*\)|is_null\(\s*{v}|empty\(\s*{v}|"
                          rf"abort_(?:if|unless)\(|\b{v}\s+is\s+(?:not\s+)?null|orFail|rejectOnNotFound|"
                          rf"\b{v}\s*(?:\?\.|\?->)", txt))


def _missing_record(root, src, lang, module):
    out = []
    if lang in {"nodejs", "php"}:
        decl_types = {"variable_declarator"} if lang == "nodejs" else {"assignment_expression"}
        for d in _walk(root, decl_types):
            name_n = d.child_by_field_name("name") or d.child_by_field_name("left")
            val = d.child_by_field_name("value") or d.child_by_field_name("right")
            if name_n is None or val is None:
                continue
            vtxt = _text(src, val)
            if lang == "nodejs":
                if val.type != "await_expression" or not JS_FIND_RE.search(vtxt) or \
                        not re.search(r"\breq\.|\bparams\b|\bid\b", vtxt) or re.search(r"orFail|rejectOnNotFound", vtxt):
                    continue
            elif not PHP_FIND_RE.search(vtxt) or not re.search(r"\$\w*id\b|\$request|\$\w+\)", vtxt, re.I):
                continue
            var = _text(src, name_n).strip()
            stmt = d
            while stmt.parent is not None and stmt.parent.type not in BLOCKS:
                stmt = stmt.parent
            if stmt.parent is None:
                continue
            sibs = [x for x in stmt.parent.named_children if x.start_byte >= stmt.end_byte and x.type != "comment"]
            v = re.escape(var)
            for x in sibs:
                xt = _text(src, x)
                if _null_checked(xt, var):
                    break
                m = re.search(rf"(?<![\w$]){v}\s*(?:\.|->)\s*\w", xt)
                if m:
                    line = x.start_point[0] + 1 + xt[:m.start()].count("\n")
                    out.append(_f("UNHANDLED_MISSING_RECORD", line, module, source=f"{var} dereferenced after "
                                  f"{short(' '.join(vtxt.split()), 40)}",
                                  guard="lookup can return null; no not-found check before use",
                                  sink="HTTP status (500 instead of 404)",
                                  reason="A missing record (wrong or deleted id) makes the next line throw a null / "
                                         "type error, answered as a generic 500 and logged as a server fault. Check "
                                         "for null and answer 404 (findOrFail / orFail / an explicit check)."))
                    break
                if re.search(rf"(?<![\w$]){v}\b", xt):
                    break  # passed on / reassigned: not followed further
        return out
    # C#: .First / .Single on a lookup keyed by an action parameter
    for inv in _walk(root, {"invocation_expression"}):
        fn = inv.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            continue
        nm = fn.child_by_field_name("name")
        if nm is None or _text(src, nm) not in CS_THROWING_LOOKUP or fn.child_by_field_name("expression") is None or \
                fn.child_by_field_name("expression").type != "member_access_expression":
            continue
        args = inv.child_by_field_name("arguments")
        lam = next((x for x in _walk(args, {"lambda_expression"})), None) if args is not None else None
        if lam is None:
            continue
        host = inv.parent
        while host is not None and host.type not in {"method_declaration", "lambda_expression"} or \
                (host is not None and host.id == lam.id):
            host = host.parent
        if host is None:
            continue
        if host.type == "method_declaration":
            attrs = " ".join(_text(src, a) for a in host.children if a.type == "attribute_list")
            if not re.search(r"\bHttp(?:Get|Post|Put|Patch|Delete)\b|\bRoute\b", attrs):
                continue
        else:
            call = host.parent.parent if host.parent is not None else None
            if call is None or call.type != "invocation_expression" or \
                    not re.search(r"\.Map(?:Get|Post|Put|Patch|Delete)$", _text(src, call.child_by_field_name("function"))):
                continue
        params = set()
        ps = host.child_by_field_name("parameters")
        for prm in (ps.named_children if ps is not None else []):
            pn = prm.child_by_field_name("name")
            if pn is not None:
                params.add(_text(src, pn))
        ltxt = _text(src, lam)
        if not any(re.search(rf"\b{re.escape(p)}\b", ltxt) for p in params):
            continue
        p, tried = inv.parent, False
        while p is not None and p.id != host.id:
            if p.type == "try_statement":
                tried = True
                break
            p = p.parent
        if tried:
            continue
        out.append(_f("UNHANDLED_MISSING_RECORD", _line(inv), module, source=f".{_text(src, nm)}(...) keyed by a "
                      "request value", guard="throws InvalidOperationException when no row matches",
                      sink="HTTP status (500 instead of 404)",
                      reason="A missing record (wrong or deleted id) throws and becomes a generic 500 logged as a "
                             "server fault. Use FirstOrDefault / FindAsync and answer NotFound() when it is null."))
    return out


# ------------------------------------------------------------------ entry

def analyze(root, src: bytes, masked: bytes, comments: list, lang: str, path, module: str) -> list[dict]:
    out: list[dict] = []
    out += _finally_overrides(root, src, lang, module)
    out += _settled_ignored(root, src, lang, module)
    out += _catch_mirrors_success(root, src, lang, module, comments)
    out += _catch_hangs(root, src, masked, lang, module)
    out += _promise_swallowed(root, src, masked, lang, module, path, comments)
    out += _task_unobserved(root, src, lang, module)
    out += _loops(root, src, masked, lang, module)
    out += _timers(root, src, lang, module)
    out += _cancellation(root, src, masked, lang, module)
    out += _catch_all_client_error(root, src, masked, lang, module)
    out += _wrapped_without_inner(root, src, lang, module)
    out += _resource_leaks(root, src, masked, lang, module)
    out += _errorhandler_pkg(root, src, lang, module)
    out += _missing_record(root, src, lang, module)
    return out
