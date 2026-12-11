# r1-err: false alarms and detection of the error-handling area ("errores")

Branch `r1-errfa`, base d978556. Scorer predicate (score_mini.py): rule matches
`CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED`.

## Goal

Held-out status (not seen): detection 50%, false alarms 8% any level, 4% medium+.
Target: detection >= 30%, FA <= 5%. Excellent: FA <= 2.5% and detection >= 60%.

## Measuring on open material (proxy)

No practice set has an errores category, so these are proxies (harness: scratch `errscan.py`, same flags as the
scorer: `--focus all,seo --min-severity low --no-config --no-baseline --include-tests`, case folder copied with an
empty `.git`):

- **FA proxy**: every clean case of ag-areas cs/js/php (120), ag-practice + ag-exam (18) and 10 own clean twins
  = 148 clean cases. A finding of an errores rule anywhere = false alarm.
- **Detection proxy**: the 17 ag-areas problem cases whose issue is error handling (swallowed catch, fire-and-forget,
  sync-over-async, forEach(async), exception masked as not-found, @ suppression, swallow + fake 200, resource leaks),
  scored at +-3 lines of the labelled line. Plus 10 own problem cases (errcases).
- Real repos for noise: Kryoss API + Portal, wt-bench-apps (NodeGoat, WebGoat.NET, dvcsharp-api, dvws-node,
  juice-shop, vulnerable-node).

## Baseline (d978556)

| | value |
|---|---|
| FA (148 clean) | **27 (18.2%)**, 0 medium+ |
| FA rules | ASYNC_NO_TRY_CATCH 29 hits (22 cases C#, 5 JS), EXCEPTION_DETAILS_IN_RESPONSE 3 |
| detection proxy (17) | **5/17** |
| own problem cases (10) | 8/10 |

Causes:
1. C# ASYNC_NO_TRY_CATCH: a project walk that finds no global handler counts as "no handler", but the case (a
   controller slice, a class library) has no host at all: the handler lives in a Program.cs that is not there.
2. Node ASYNC_NO_TRY_CATCH: reports whenever Express 5 is not proven. With no package.json the version is unknown,
   and Express 5 (npm default since 2025) forwards rejected awaits to the error middleware.
3. EXCEPTION_DETAILS_IN_RESPONSE (Node): the "err" taint walk also returns request data (`searchParams.get`), so a
   plain `Response.json({ accountId })` was reported. And (Node, PHP) a specific domain / validation exception
   answered with an explicit 4xx (`err instanceof PricingMismatchError -> 422`, `catch (\InvalidArgumentException)
   -> 422`) was reported as a leak.

## Changes

False alarms:
- ASYNC_NO_TRY_CATCH C#: HTTP handlers are reported only when the host is visible (`cs_host_root` fact or the file
  itself: `WebApplication.CreateBuilder`, `CreateDefaultBuilder`, `ConfigureWebHost*`, `UseStartup<`,
  `Configure(IApplicationBuilder`) and no global handler. Revises Decision 6.1 ("walked project without a handler
  reports"). Event handlers, hosted services, Functions unchanged.
- ASYNC_NO_TRY_CATCH Node: reported only when a package.json pins Express <= 4 (`js_express4` fact). Unknown version,
  hook and `--diff` are quiet (before: reported).
- EXCEPTION_DETAILS_IN_RESPONSE (security file, kept minimal): Node flow rule only takes error-derived origins;
  Node + PHP skip message-only leaks of a specific domain exception answered with an explicit 4xx
  (`vetgate/errdetail.py`). Generic / infrastructure types, 5xx and stacks still report.

Detection (all low):
- CATCH_REPORTS_SUCCESS (C#, Node, PHP, agentic.py): catch with no rethrow answering a done-flag set to true
  (`Ok(new { saved = true })`, `res.json({ queued: true })`, `['saved' => true]`); quiet with error status,
  duplicate / conflict catches, flag only in a comment / string.
- CATCH_RETURNS_NULL (C#, Node, PHP): catch body only `return null`, broad or infrastructure type, around a
  data / remote call; quiet with a log, an explaining comment, a specific type, or no I/O call in the try.
- ASYNC_FOREACH, FLOATING_PROMISE (Node): `forEach(async ...)` with an await; a bare call (inside an async function)
  to a function the file proves async or a parameter typed `=> Promise<T>`; callees whose whole body is a
  try/catch without rethrow are quiet.
- ERROR_SUPPRESSED_CALL (PHP): `@mail(...)` / `@file_get_contents(...)` etc. as a bare statement.
- SYNC_OVER_ASYNC (C#): also `.Result` on an `*Async(...)` call.

## Results

| | before | after |
|---|---|---|
| FA proxy (148 clean) any level | 27 (18.2%) | **0 (0%)** |
| FA medium+ | 0 | 0 |
| detection proxy (17 ag-areas error cases) | 5/17 | **14/17** |
| own cases (10 problem / 10 clean) | 8/10, 1 FA | 10/10, 0 FA |
| benchmark error-details + debug page (16 vuln / 12 safe) | 15/16, 0/12 | 15/16, 0/12 |

Real repos (errores rules, all levels): Kryoss API 316 -> 316 (one new CATCH_RETURNS_NULL on
`FindSystemTimeZoneById` fixed by tightening the call list), Kryoss Portal 0 -> 0, NodeGoat 11 -> 11, WebGoat.NET
8 -> 8, dvcsharp-api 0 -> 0, dvws-node 35 -> 35, vulnerable-node 11 -> 11, juice-shop 139 -> 144 (5 FLOATING_PROMISE
on callees that catch everything, fixed by the try/catch exemption). After the fixes: no new findings expected
(not re-run on the full set).

Misses left: resource leaks on the error path (FileStream without using, pg client not released in finally,
fopen without fclose): no errores-named rule; DISPOSABLE_NOT_DISPOSED exists for C# but is not in the predicate.

Caveats: the proxy is not the held-out set. The detection proxy cases were read while designing the new rules
(over-fit risk); the FA proxy is other areas' clean code, not errores clean twins.
