# r3-err: error handling ("errores"), round 3 (blind)

Branch `r3-err`, base 65c92cc (r2-err). Only input: the abstract spec (15 problem kinds + clean traps). No test
set seen. Scorer predicate: rule id matches `CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED`.

## Own corpus

`tests/r3err_cases.py`: 68 problem cases (all 15 kinds, C# / Express 4-5 / Laravel, idiomatic variants) and 38
clean twins (one per trap in the spec). Harness `tools/r3err_eval.py` scans each case as its own project with the
scorer's flags (`--focus all,seo --min-severity low --no-config --no-baseline --include-tests`): a problem case is
caught when an area rule fires in the marked file within +-3 lines; a clean case fails on any area finding.

## Baseline (65c92cc): problem 29/68, clean 36/38

| kind | caught | gaps |
|---|---|---|
| 1 details to client | 7/7 | FA: PHP detail behind `config('app.debug')` |
| 2 debug mode | 3/6 | C# `DetailedErrorsKey "true"`, Laravel `env('APP_DEBUG', true)`, Node `errorhandler()` unguarded |
| 3 async no handler | 2/3 | Express 4 handler exported from a controller module (`exports.create = async (req, res)`) |
| 4 handler registration | 4/4 | - |
| 5 swallowed | 2/4 | Node catch in a route that only logs (client hangs); `.catch(() => {})` |
| 6 fire-and-forget | 3/5 | C# `_ = SendAsync()` / `Task.Run(...)` in a request; FA: async void event handler with own try/catch |
| 7 trace lost | 1/3 | C# wrap without inner, PHP new exception without previous |
| 8 callback err | 2/2 | - |
| 9 loop dies | 2/6 (C# by luck) | Node setInterval(async) / while(true) worker / retry with no limit, PHP while(true) worker |
| 10 cancellation | 0/3 | unguarded OCE catch -> 499, catch-all answered as cancellation (C#, Node) |
| 11 expected vs unexpected | 0/6 | catch-all mapped to 404, `.First()` on request id (500 for missing record), find() result dereferenced |
| 12 aggregate outcomes | 0/2 | allSettled result dropped / values read without status |
| 13 finally overrides | 0/3 | return in finally (Node, PHP), throw in finally (C#) |
| 14 resources on error path | 1/7 | tx without rollback (pg, Sequelize, Laravel), SemaphoreSlim release outside finally, SqlConnection closed outside finally, fopen/fclose |
| 15 failure as success | 1/6 | C# `return Ok()` / `return true` in catch, Node `status(200).send`, Laravel `with('success')`, `['status' => 'ok']` |

## Plan per kind (all low)

1. Laravel guard: detail behind `config('app.debug')` / `app()->hasDebugModeEnabled()` / `app()->isLocal()` / env check is quiet.
2. Extend DEV_EXCEPTION_PAGE_UNGUARDED (C# detailed-errors setting / circuit DetailedErrors = true, unguarded);
   DEBUG_ERROR_DETAILS_ENABLED: `env('APP_DEBUG', true)`; Node: `app.use(errorhandler())` with no NODE_ENV check.
3. Node ASYNC_NO_TRY_CATCH: exported `(req, res)` async handlers in Express 4 projects.
5. CATCH_LEAVES_REQUEST_HANGING (Node): catch in a (req, res) handler that neither responds, forwards, rethrows nor
   returns; `.catch(() => {})` as EMPTY_CATCH_BLOCK.
6. TASK_EXCEPTION_UNOBSERVED (C#): `_ = FooAsync()` / bare `Task.Run(...)` in a controller / endpoint with no
   continuation, no try/catch inside. ASYNC_VOID quiet for `(object sender, XEventArgs e)` with a body-wide try/catch.
7. EXCEPTION_WRAPPED_WITHOUT_INNER (C#, PHP): catch that throws a new exception not built from the caught one;
   quiet for HTTP / not-found / validation translations and specific catches answered with domain types?
9. WORKER_LOOP_UNCAUGHT_EXCEPTION: infinite / token loop with awaited work and no try/catch inside (C# hosted
   service, Node while / setInterval(async), PHP while(true) in a command). CATCH_RETRIES_FOREVER: infinite loop
   whose catch neither throws, breaks, counts nor waits.
10. CANCELLATION_CATCH_UNGUARDED (C#, Node): OCE / TCE caught without `when (...IsCancellationRequested)` and
    answered as cancellation; catch-all answered with 499.
11. CATCH_ALL_AS_CLIENT_ERROR: broad catch around a data / remote call answered 404 / 400 with no type check.
    UNHANDLED_MISSING_RECORD: `.First/.Single(...)` on a request id in an action (C#), find result dereferenced
    without a null check (Node findById / findOne, Laravel `::find`).
12. SETTLED_REJECTIONS_IGNORED (Node): allSettled result unused or used without `.status` / `.reason`.
13. FINALLY_OVERRIDES_EXCEPTION: return / throw directly in a finally block (not inside nested functions).
14. RESOURCE_LEAK_ON_ERROR: transaction begun with no rollback on the error path (pg BEGIN, Sequelize
    `transaction()` unmanaged, Laravel `DB::beginTransaction`), lock / semaphore released outside finally, C#
    connection closed explicitly outside finally / using, PHP fopen closed outside finally with throwing calls in
    between.
15. CATCH_REPORTS_SUCCESS widened: bare `Ok()` / `NoContent()` / `return true` in a catch with no rethrow (C#),
    `status(200)` / plain send (Node), `with('success', ...)` / `'status' => 'ok'` (PHP).

## Implementation

New module `vetgate/errflow.py` (called from agentic.py, non-test files, focus practices, all low): FINALLY_OVERRIDES_EXCEPTION,
SETTLED_REJECTIONS_IGNORED, CATCH_REPORTS_SUCCESS (success-mirror widening), CATCH_LEAVES_REQUEST_HANGING,
PROMISE_REJECTION_SWALLOWED, TASK_EXCEPTION_UNOBSERVED, WORKER_LOOP_UNCAUGHT_EXCEPTION, TIMER_UNHANDLED_REJECTION,
CATCH_RETRIES_FOREVER, CANCELLATION_CATCH_UNGUARDED, CATCH_ALL_AS_CLIENT_ERROR, EXCEPTION_WRAPPED_WITHOUT_INNER,
RESOURCE_LEAK_ON_ERROR, UNHANDLED_MISSING_RECORD, DEBUG_ERROR_DETAILS_ENABLED for Node `errorhandler()`.
Pack changes: ASYNC_VOID (qualified EventArgs = event handler; event handler with an await outside try/catch is
reported, Task.Delay / Yield excepted), DEV_EXCEPTION_PAGE_UNGUARDED (DetailedErrorsKey "true"),
DEBUG_ERROR_DETAILS_ENABLED (`env('APP_DEBUG', true)`), ASYNC_NO_TRY_CATCH Node (exported `(req, res)` handlers;
new project fact `js_async_wrapper`), EXCEPTION_DETAILS_IN_RESPONSE PHP (detail read only under a debug check).

Discriminators chosen over keyword lists: success mirror (catch answers what the success path answers); loop
exit / stop-flag + no per-iteration catch; retry = try leaves on success, catch has no limit / delay / exit;
wrapped exception = caught object unreachable afterwards (not an argument, not logged); catch-all 4xx = no type
test of the caught error + a data / remote call in the try; cancellation = no request-token check in filter or body
and an HTTP answer.

## Results

| | base 65c92cc | r3-err |
|---|---|---|
| own corpus problem (70) | 30 (cs12 was already an EMPTY_CATCH hit) | **69** (miss: cs06-task-run, see questions) |
| own corpus clean (50) | 48 | **50** |
| held-out batch problem (47), run 1 = blind number | 19 (40%) | **35 (74%)** |
| held-out batch problem (47), run 2 (after the advisor pass) | | 36 (node-k05-b fixed after seeing its row: `.catch` reported at the chain start, 7 lines off; not blind) |
| held-out batch clean (46) | 42 (4 FA) | **43 (3 FA, 6.5%)** |

Held-out batch: written by a fresh agent from the spec only (tests/r3err_holdout_cases.py); its code was not read.
The 3 remaining false alarms are all Node EXCEPTION_DETAILS_IN_RESPONSE (one medium), a pre-existing flow not
touched this round. Misses left by kind: k15 x3 (C#, Node, PHP: the success-mirror test fits my own cases, 6/6 vs
0/3), k6 x2 (Node, C#), k2 (Node), k5 (PHP), k9 (PHP), k11 (C#), k12 (C#), k14 (C#).

Real repos (errores-area findings, `--focus all --min-severity low --include-tests`, diffed per finding):
- Kryoss API 319 -> 320, Portal 0 -> 0. First pass gave +16; fixed by general exemptions (logging / audit discards are
  best-effort, a filtered or commented wrap is a deliberate translation, parse / format exception types, `true` is a
  success claim only in action-named methods, ASP.NET result types only, a bare `await` is not a data call). The one
  left: GeoIpService wraps a TaskCanceledException into GeoIpLookupException without inner (true, low).
- wt-bench-apps: juice-shop 139 -> 145, dvws-node 35 -> 37, WebGoat.NET 8 -> 9, NodeGoat 13, vulnerable-node 11,
  dvcsharp-api 0 unchanged. All 9 new reviewed as true per the spec: broad catch answering 400 / 404 around DB writes
  (6), findOne result dereferenced (likeProductReviews), `app.use(errorhandler())` unguarded (server.ts), StreamReader
  closed outside finally (IOHelper). A juice-shop SSE catch that writes an error event was a false mirror on the first
  pass, fixed (failure written elsewhere in the catch = quiet).
- PHP: no Laravel app among the allowed repos, so PHP rules have no real-code noise check.

## Tests

`python -m pytest -q -p no:cacheprovider` on the final tree: 1422 passed, 1042 subtests passed. tests/test_r3_err.py: 118 corpus cases (in-process). run_fixtures.py:
all green (new fixtures nodejs/csharp/php `error_flow_fixture`). Tools: tools/r3err_eval.py (`--holdout` for the
second batch, `VG_ROOT` to run another checkout), tools/r3err_noise.py + r3err_noisediff.py, tools/r3err_ast.py.

## Shared files touched (other r3 agents run in parallel)

vetgate/languages/php/leakflow.py (security pack, PHP EXCEPTION_DETAILS_IN_RESPONSE guard only), vetgate/projectfacts.py
(new fact js_async_wrapper), vetgate/agentic.py (errflow hook-in, 4 lines), vetgate/hookfmt.py (RULE_FIX hints),
docs/rules/{csharp,nodejs,php}.md, CHANGELOG.md. Rule code special-cases vetgate's own fixture markers (`EXPECT:` /
`SAFE:` comments do not count as a reason comment).

## False-alarm risk ranking (disable first if needed)

1. UNHANDLED_MISSING_RECORD (null-deref heuristics, time-boxed)  2. CATCH_ALL_AS_CLIENT_ERROR (6 of 9 bench hits)
3. EXCEPTION_WRAPPED_WITHOUT_INNER (7 Kryoss hits before exemptions)  4. TASK_EXCEPTION_UNOBSERVED
5. CATCH_REPORTS_SUCCESS mirror  6. RESOURCE_LEAK_ON_ERROR  then the rest (narrow shapes).

## Open (not done this round)

- k15: relax the mirror to "success-class answer in a broad catch around a write / send" with fallback / degraded twins.
- Node EXCEPTION_DETAILS_IN_RESPONSE: 3 held-out FAs; add guard-shape twins (env flag in a variable, `!== 'production'`,
  conditional spread, `err.expose`, separate handler file) and fix in errdetail.py.
- k6: bare `FooAsync();` in async C# methods; Node un-awaited known promise APIs (fetch, axios, mailer) and imported
  services: check FLOATING_PROMISE, extend only if real repos stay clean.
- Real-repo rescan not repeated after the last pass (.catch line, safe-helper / delay exemptions only remove or move
  findings).

## Questions for advisor

- Kind 6 `Task.Run(...)` discarded (cs06-task-run) is reported as FIRE_AND_FORGET_TASK, an existing rule whose id is
  outside the area vocabulary. Not renamed (would be gaming); should it be renamed, or emit TASK_EXCEPTION_UNOBSERVED?
- PHP rules got no real-repo noise check (no Laravel app among the allowed repos); kept narrow.
