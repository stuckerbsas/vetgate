# r1-seg: security false alarms on clean code (any level)

Branch r1-segfa from d978556. Written before any code change; results appended at the end.

## Goal

Cut security-area findings (score_mini "seguridad" map: module `*-security` minus payment rules, plus
SECRET/TLS/CERT/SENSITIVE/EVAL/STUB/... rule names) on clean code, any severity, without dropping detection
more than 1 point. Held-out status (not visible here): 240-set FA 58% any level, vibecoding set 43%.

## Measurement (practice material only)

- The Antigravity sets (ag-practice, ag-exam, ag-areas cs/js/php) have a manifest.jsonl, no case.json, so
  score_mini cannot read them directly. `secfa.py` (scratchpad) scans each case the way score_mini does
  (own temp dir + empty .git, `--focus all,seo --min-severity low --no-config --no-baseline --include-tests`)
  and counts clean cases with any security-area finding. ag-practice / ag-exam hold only safe security cases
  (18); ag-areas holds 120 clean cases of other areas (security findings there are just as false).
- `benchmark/score.py` (CWE match, default level warning) plus `--min-level note`.
- `benchmini.py` (scratchpad): score_mini-style det_area (security finding within +-3 lines of the labelled
  line) on the benchmark's vulnerable cases, and fa_area on its safe cases. This is the closest proxy of the
  held-out scorer; score.py at warning level cannot see changes to low rules.

## Baseline (d978556)

| Measure | Value |
|---|---|
| ag-practice safe (12) sec-FA any level | 4 (33%) |
| ag-exam safe (6) | 3 (50%) |
| ag-areas-cs clean (40) | 12 (30%) |
| ag-areas-js clean (40) | 11 (27%) |
| ag-areas-php clean (40) | 4 (10%) |
| **AG total clean (138)** | **34 (24.6%)** |
| benchmark score.py (warning) | detection 73% (349/476), FA 2/366 |
| benchmark score.py (note) | detection 95% (451/476), FA 10/366 |
| benchmini det_area / fa_area | 86.1% (410/476) / 21.3% (78/366) |

Rules behind the AG false alarms (cases): ENDPOINT_NO_AUTH low 27, EXCEPTION_DETAILS_IN_RESPONSE low 3,
SQL_INJ low 2, LOG_SENSITIVE_DATA medium 2, PATH_TRAVERSAL high 1.
Benchmark safe cases: ENDPOINT_NO_AUTH 63, CSRF_MISSING 17, then singletons.

Dropping ENDPOINT_NO_AUTH entirely: benchmini det_area 86.1 -> 81.9 (20 cases; 10 of them are payment
cases that do not count as security, 7 CWE-306, 3 incidental), fa_area 21.3 -> 9.3. So wholesale removal
is out; the rule needs a predicate that knows when the access policy is decided outside the scanned code.

Floor: `cs-cwe306-01` (vulnerable) and `ag1-cs-001` (clean) have the same shape (bare [ApiController], no
auth anywhere, no Program.cs). No honest predicate separates them.

## Plan

1. ENDPOINT_NO_AUTH (C#, Node): the policy of an ASP.NET Core app / Express router is set at the composition
   root (FallbackPolicy, MapControllers().RequireAuthorization(), global AuthorizeFilter; app.use(auth, router)).
   - stay silent when a completed project walk proves a global authorization policy (C#);
   - stay silent when a completed walk proves the composition root is not in the scanned code and the project
     shows no authentication at all (policy unknowable, like the existing "custom base controller" skip);
   - hook / --diff and non-git paths keep today's behaviour.
2. Then CSRF_MISSING on benchmark safe cases, and the medium/high hits on clean PHP (LOG_SENSITIVE_DATA,
   PATH_TRAVERSAL).
3. EXCEPTION_DETAILS_IN_RESPONSE is error-handling territory (other agent): left alone.

## Changes

1. **ENDPOINT_NO_AUTH (C#, Node)**, new facts in `projectfacts.py` (`cs_global_authz`, `cs_app_root`,
   `cs_auth_used`, `js_app_root`, `js_auth_used`) and `proves_absent()` (silent only on a completed walk of a git
   project; the analyzed file's own text counts as evidence too).
   - C# controller action: quiet when the project sets a global policy (FallbackPolicy,
     `MapControllers().RequireAuthorization()`, global AuthorizeFilter): a real false positive in full apps.
   - C# controller action: quiet when the scan holds neither the composition root (Program.cs / Startup.cs /
     host builder) nor any sign of authentication ([Authorize], AddAuthentication, AddJwtBearer, ...): the policy
     is decided in code that is not there (same reasoning as the existing custom-base-controller skip).
     Azure Functions keep reporting (AuthorizationLevel is local to the trigger).
   - Node router module: quiet when the project has no app file (express(), listen(), Koa, Fastify, Nest, Hono)
     and no auth-looking code: the mount (where auth middleware usually goes) is not in the scan; also quiet when
     some file mounts auth middleware with `.use(...)` (`js_global_auth`; `authRouter` / `authorsRouter` do not count).
   - Composition root includes legacy ASP.NET (HttpApplication, GlobalConfiguration, OWIN IAppBuilder, web.config),
     generic host builders and `WebApplication.Create(`. Checked on the real apps in wt-bench-apps and KryossApi:
     none is read as a slice.
   - Hook / `--diff` / non-git: unchanged (keeps reporting).
2. **SQL_INJ low (Node)**: a value declared once as `const x = TABLE.get(k)` / `TABLE[k]` from a `const` Map /
   object literal of string literals is one of those literals; such parts no longer raise the "dynamic SQL" low.
3. **LOG_SENSITIVE_DATA (PHP)**: a non-secret named key picked out of a whole request-body read
   (`$payload['memberId']` from `getContent()`/`all()`/`$_POST`) is that field only, not "the body that may
   hold a password". Secret keys and the whole body still report.
4. **PATH_TRAVERSAL etc. (PHP taint)**: `preg_replace('/[^0-9\-]/', '', $x)` (delete everything outside a word
   class, exactly three arguments) clears path / quoted SQL / xss / regex / ldap; unquoted SQL and cmd only when
   the class keeps digits only (letters are column names, `--` a comment, '-' an option).
5. Not changed: CSRF_MISSING. It is the top residual on benchmark safe cases (dropping it: fa_area 11.5 -> 7.1%)
   but costs 10 security detections (92.3 -> 90.0%: cs/js/php CWE-352 and 4 incidentals) and never fired on the
   practice clean cases; EXCEPTION_DETAILS_IN_RESPONSE (error area,
   other agent).

## After

Headline (what score_mini counts: security findings on security-category clean cases):
practice + exam safe 7/18 -> 0/18; benchmark safe (fa_area) 78/366 (21.3%) -> 42/366 (11.5%).
The 138-case AG total below includes clean cases of other areas: supporting evidence only.

| Measure | Before | After |
|---|---|---|
| ag-practice safe (12) | 4 (33%) | 0 (0%) |
| ag-exam safe (6) | 3 (50%) | 0 (0%) |
| ag-areas-cs clean (40) | 12 (30%) | 0 (0%) |
| ag-areas-js clean (40) | 11 (27%) | 2 (5%) |
| ag-areas-php clean (40) | 4 (10%) | 1 (2%) |
| **AG total clean (138)** | **34 (24.6%)** | **3 (2.2%)** (all EXCEPTION_DETAILS_IN_RESPONSE) |
| benchmark score.py (warning) | 73% (349/476), FA 2/366 | unchanged, 0 cases changed |
| benchmark score.py (note) | 95% (451/476), FA 10/366 | 94% (449/476), FA 9/366 |
| benchmini det_area all / security-only | 86.1% / 93.0% (399/429) | 84.5% / 92.3% (396/429) |
| benchmini fa_area | 21.3% (78/366) | 11.5% (42/366) |

Lost at note level: cs-cwe306-01, cs-cwe306-04 (bare controllers, no startup file, no auth anywhere: the floor
case). Security-only det_area lost cs-cwe306-01, js-cwe1321-04, js-cwe532-04 (the last two were incidental
ENDPOINT_NO_AUTH hits on router modules). The other benchmini det_area drop is payment cases (not security).

Tests: run_fixtures.py all green (3 new fixtures), tests/test_projectfacts.py +12 cases, full suite
`pytest -q -p no:cacheprovider`: 1281 passed, 1010 subtests passed (8m55s).

## Doubts

- Held-out mini-projects with a "missing auth" problem in a lone controller / router (no startup file, no auth
  anywhere) are now silent: same shape as the clean ones, no honest way to separate them.
- Incidental det_area credit from ENDPOINT_NO_AUTH landing next to other bugs on handler lines is partly gone
  (benchmark: 2 security cases). The held-out 240 set may lose a bit more than the benchmark suggests.
- Remaining practice false alarms are EXCEPTION_DETAILS_IN_RESPONSE (error area, not touched).
- CSRF_MISSING still fires on partial MVC projects (benchmark safe cases); left as is.
- Not measured: full apps with a visible root and no auth still fire on every endpoint, and every practice clean
  case is a slice with no startup file. The vibecoding set (full apps) may move less than the practice numbers.
- PHP: a non-secret key of the body that itself holds a nested secret object (`$payload['user']`) is now clean.
