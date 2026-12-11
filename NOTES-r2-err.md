# r2-err: error handling ("errores"), round 2

Branch `r2-err`, base r1-integ 856ce04. Scorer: `score_mini.py` (rule matches
`CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED`, +-3 lines; FA = such a finding anywhere in a
clean errores case, any level).

Data: s240 practice set (48 errores cases). Split to limit over-fitting:
TUNE = numeric id suffix odd (code read), CHECK = even (code and case.json reasons never read, only the scorer
numbers and per-case result rows: status, rule@line). CHECK was measured twice, with two symmetry rules
added in between.

## Baseline (856ce04)

| half | detection | FA any level | FA medium+ |
|---|---|---|---|
| all | 13/24 (54%) | 2/24 (8%) | 1 |
| TUNE | 8/13 | 1/11 | 1 |
| CHECK | 5/11 | 1/13 | 0 |

## Goal

FA <= 5% (excellent <= 2.5%), detection >= 60% (excellent >= 70%), CHECK half is the honest number.
No new noise on Kryoss (read-only) and wt-bench-apps; no regression on ag-areas / ag-practice / ag-exam.

## TUNE gaps and their general cause

| case | gap | general fix |
|---|---|---|
| cs-011 | error middleware registered after `MapControllers()` | EXCEPTION_HANDLER_AFTER_ENDPOINTS (C#) |
| node-003 | error middleware declared `(err, req, res)` | ERROR_MIDDLEWARE_ARITY (Node) |
| node-007 | `catch (err) { return; }` in a route | EMPTY_CATCH_BLOCK also takes a body of only `return;` |
| node-009 | fire-and-forget call to an async function imported from another file | FLOATING_PROMISE follows the import |
| php-001 | Laravel `config/app.php` `'debug' => true` | DEBUG_ERROR_DETAILS_ENABLED (PHP) |
| node-015 (FA) | stack under `NODE_ENV === 'development'`, message only on the `< 500` branch | EXCEPTION_DETAILS_IN_RESPONSE exemption |

Added from symmetry / r1 gap list (not from CHECK): ERROR_MIDDLEWARE_BEFORE_ROUTES (Node twin of cs-011),
ERROR_CALLBACK_IGNORED (twin of the clean node-019 that checks `err`), CLIENT_RELEASE_SKIPPED_ON_ERROR (r1 gap: pg
client released outside finally), C# / PHP mirror of the `catch { return; }` widening.

## Results (s240 errores)

| | detection | FA any level | FA medium+ |
|---|---|---|---|
| TUNE before -> after | 8/13 -> 13/13 | 1/11 -> 0/11 | 1 -> 0 |
| **CHECK before -> after** | **5/11 -> 7/11 (64%)** | **1/13 -> 1/13 (7.7%, low)** | 0 -> 0 |
| all | 13/24 (54%) -> 20/24 (83%) | 2/24 (8%) -> 1/24 (4%) | 1 -> 0 |

CHECK gains come from ERROR_MIDDLEWARE_BEFORE_ROUTES and ERROR_CALLBACK_IGNORED, the two rules written from symmetry,
not from TUNE code. TUNE 13/13 is tuned and proves nothing. Measured CHECK twice (after the TUNE fixes, after the
symmetry rules) and stopped. The remaining CHECK FA (one low EXCEPTION_DETAILS_IN_RESPONSE) was not looked at.
s240 all areas: det 52 -> 59 of 120, FA 17 -> 16 of 120, FA medium+ 1 -> 0.

Other sets (errores-rule findings; ag sets with the scorer's flags, real repos with --focus all --min-severity low):
- ag-areas cs/js/php + ag-practice + ag-exam: 138 clean cases FA 0 -> 0; 120 problem cases, errores finding at
  +-3 of the location 14 -> 15 (no case lost).
- Kryoss API 255 -> 255, Kryoss Portal 0 -> 0 (read-only scan).
- wt-bench-apps: NodeGoat 2 -> 4 (+2 ERROR_CALLBACK_IGNORED, both real: `(err, users) => callback(null, users)`
  drops a DB error, and a DB error is treated as "not admin"); WebGoat.NET 8, dvcsharp-api 0, dvws-node 35,
  juice-shop 17, vulnerable-node 11 unchanged. Two `catch { return; }` around JSON.parse / eval seen on the first pass
  are quiet after the parse-only-try exemption. With --include-tests (as r1): NodeGoat 11 -> 13 (the same two; two
  more in test/ files are quiet after gating ERROR_CALLBACK_IGNORED off test paths), juice-shop 139 -> 139, others
  unchanged.
- Not re-run on its own: the r1 error-details benchmark (15/16, 0/12). Stand-ins: no ag-set detection lost, no
  bench-app finding removed.
- No observed hit anywhere (unvalidated): CLIENT_RELEASE_SKIPPED_ON_ERROR, the C# / PHP `return;` mirrors, the
  ini_set branch of DEBUG_ERROR_DETAILS_ENABLED.

## Doubts

- EXCEPTION_HANDLER_AFTER_ENDPOINTS: under .NET 6+ `WebApplication` the endpoint middleware is appended at the end
  of the pipeline, so middleware registered after `MapControllers()` may still wrap controller exceptions; what is
  certainly outside it is the middleware registered before it (and endpoints in UseEndpoints / Startup pipelines).
  The message says that; kept low. Kryoss: no hit.
- DEBUG_ERROR_DETAILS_ENABLED may overlap a seguridad rule for APP_DEBUG if the r2-seg branch adds one.
- `catch { return; }` as EMPTY_CATCH_BLOCK: quiet for parse-only try blocks and (C#) cancellation catches; it is
  still reported for best-effort code that is deliberate.
- ERROR_MIDDLEWARE_ARITY for a handler in its own module needs the name to look like a handler
  (`errorHandler`, `errorMiddleware`) and the function exported and not called in that file.

## Tests

Full suite `python -m pytest -q -p no:cacheprovider`: 1302 passed, 1038 subtests passed. `run_fixtures.py`: all green.
New: tests/test_r2_err.py (cross-file FLOATING_PROMISE, exported / imported error middleware, Laravel debug flag,
non-JS import does not crash), fixtures nodejs/error_middleware_fixture.js, error_details_guarded_fixture.js,
error_callback_fixture.js, csharp/exception_handler_order_fixture.cs, php/debug_error_details_fixture.php.
