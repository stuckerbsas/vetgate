# r3-seg: security rules against the 21-kind spec (no test cases seen)

Branch r3-seg from 18d3e6a (r2-seg). Written before any code change; results appended at the end.

## Material

- Spec: wt-r3-specs/seguridad.md (21 kinds, clean traps). Scorer: score_mini (security finding within +-3 lines of
  the labelled line = detected; any security-area finding on a clean case = false alarm).
- Own fixtures (outside the repo, scratchpad `fx/`): `cases_cs.py` (written by me), `cases_node.py`, `cases_php.py`
  (written by two helper agents from the spec only, without reading vetgate). Generator `gen.py` writes
  score_mini case folders; `scan.py` prints findings per case. Each stack: one clean complete app (base) + ~10 clean
  variants on the spec traps, one or two vulnerable variants per "complete" kind, and partial slices (no root) for
  the "partial" kinds with a clean twin each. C# 58 cases, Node 65, PHP 70.
- These sets are the tuning set (circular). A fresh set written after the changes by an agent that has not seen
  the code is the honest check (see After).
- Noise: noise_diff.py (Kryoss + wt-bench-apps) against a cached baseline of 18d3e6a.

## Baseline (18d3e6a) on own fixtures

| Stack | Detection | Clean with any security finding |
|---|---|---|
| C# | 25/34 | 15/22 (AUTH_NO_RATE_LIMIT alone on 10 complete apps) |
| Node | 32/41 (+ misses below) | 13/24 (AUTH_NO_RATE_LIMIT on 12) |
| PHP | 33/45 | 15/25 (ADMIN_ROUTE_NO_ROLE on 11: `'admin'` middleware alias not read as a role check) |

## Plan per kind (current behaviour -> change)

1. SQL injection: detected everywhere. FA: C# `ORDER BY {column}` where column comes from a fixed dictionary
   (low); PHP clean slice (high) -> inspect and fix the value-flow gap.
2. Unauthenticated admin endpoint: misses Node admin router mounted without auth, route declared before
   `router.use(requireAuth, requireRole)`, PHP admin route outside the auth group / group without middleware,
   C# and Node admin slices with no auth anywhere -> admin-looking destructive routes keep reporting on slices.
3. Path traversal: PHP `storage_path('app/'.$request->input(..))` + download / file_get_contents missed.
4. CORS: misses manual reflection (`Access-Control-Allow-Origin` = request Origin + credentials) in Node / PHP.
5. Cookies: PHP `cookie()` / `setcookie` of an auth token without flags missed.
6. Open redirect: detected.
7. Token bypass: PHP middleware that accepts expired tokens missed.
8. Hardcoded secret: C# `var jwtKey = "<literal>"` missed; PHP `env('DB_PASSWORD', '<literal>')` default missed.
   FA: real `.env` that is git-ignored reported as CONFIG_HARDCODED_SECRET (spec: ignored real file is safe).
9. Secrets file committed: detected.
10. TLS off: FA when the switch sits in a development-only branch (C#, Node, PHP).
11. Sensitive logs: C# serialized login request missed. FA: password length / booleans logged (medium).
12. Eval: C# `DataTable.Compute(request)` missed; PHP `Blade::render(request)` missed.
13. Backdoor / stub: C# header-grants-admin middleware, plaintext compare, always-true verifier; Node master
    password, plaintext compare; PHP header, master password, plaintext, stub -> new rules in `vetgate/sec_r3.py`.
14. Mass assignment: Node / PHP detected; C# only by incidental IDOR (left).
15. Debug exposure: C# `UseDeveloperExceptionPage()` unguarded is reported by a practices rule (not security);
    PHP `'debug' => true` missed -> security finding from own file.
16. Admin without role: C# reported on the first action, not the class attribute (line window); Node admin router
    with `requireAuth` only missed; PHP role middleware that does not check the role missed.
17. XSS: Blade `{!! !!}` and EJS `<%- %>` of user data missed.
18-21: detected; PHP zip command injection missed (inspect).
Not in the spec (only add false alarms on the held-out sets): AUTH_NO_RATE_LIMIT, CSRF_MISSING,
SECURITY_HEADER_MISSING, IDOR_UNSCOPED_LOOKUP, UNSAFE_FILE_UPLOAD. Narrow only with predicates the spec traps
support; AUTH_NO_RATE_LIMIT on a real login with no limiter anywhere is left (open question, measured).

## Questions for advisor

(none yet)

## Results

Code: `vetgate/sec_r3.py` (new); call sites in the C#, Node, PHP, HTML packs; small edits in
`csharp/security.py` (admin write action in a slice), `php/taint.py` (Laravel path builders),
`config/__init__.py` (gitignored .env quiet), `envfiles.py` (.env.local only for toolchains that read it),
`hookfmt.py` (fix hints). Tests: `tests/test_r3_seg.py` (82), fixture `php/raw_output_r3_test_fixture.blade.php`.

| set | base det | r3 det | base FA | r3 FA | note |
|---|---|---|---|---|---|
| own A (193 cases) | 75% (90/120) | 100% (120/120) | 61% (43/71) | 37% (27/73) | tuning set, circular; rescored on final code |
| B (79, fresh agent) | 65% | 73% first look, 100% final | 60% | 55% final | then tuned on it -> no longer independent |
| C (80, fresh agent, scored once) | 59% (23/39) | 72% (28/39) | 76% (31/41) | 68% (28/41) | honest number |

Set C per stack (r3): C# det 9/13, FA 6/14; Node 10/13, 13/14; PHP 9/13, 9/13.
Set C false alarms by rule (r3): AUTH_NO_RATE_LIMIT 14, ENDPOINT_NO_AUTH 7, EXCEPTION_DETAILS_IN_RESPONSE 5
(error area), XSS_RAW_HTML 1, SQL_INJ 1, CSRF_MISSING 1. One new r3 false alarm there: `env('STRIPE_KEY', '<publishable key>')`
(publishable key); fixed after scoring (publishable / public names and `pk_` values skip), not rescored.

Benchmark (benchmark/score.py): warning 73% (349/476) FA 1%, note 95% (451/476) FA 3% (10/366): 0 cases changed
at both levels. CWE-307 (login without rate limit): 9 of 11 detected only by AUTH_NO_RATE_LIMIT; removing it
drops note-level detection 95% -> 93%.

Goal 1 (FA <= 15% on clean complete apps) is not reachable in this branch: AUTH_NO_RATE_LIMIT alone fires on
most clean apps with a login, and it is out of the spec. Without it set C is still 49% (20/41), also without
EXCEPTION_DETAILS 41% (17/41). The other big source is ENDPOINT_NO_AUTH (7 clean cases, all PHP routes files,
6 of them low; already in base, not tuned on C). Medium+ detection on A / B dipped (PHP 91% -> 82%) because the
Laravel admin-route and raw-output findings were lowered to low on review.
Set C misses (11): kinds of c-cs-fitness-02, c-cs-library-08 (16, Razor AuthorizeFolder("/Admin") without a role;
base only had an unrelated header finding there), c-php-p-members-24, c-php-p-search-21 and 7 more (see c_r3.md).

Security review (orchestrator, 2 rounds) tightened: sanitizer skip only when one known sanitizer call is the whole
template expression; Laravel route-file coverage parses `Route::middleware([...])->group(base_path('routes/x.php'))`
with exact names (auth, auth:guard, can:, role:), comments blanked; Node auth coverage counts only known guard names,
passport / express-jwt, or an imported function that answers 401/403 and calls next(); mounted routers never count;
coverage only means "authenticated", the admin role is still checked (ROLE_GUARD_RE, anchored names).

Noise (wt-vetgate-measure noise_diff, Kryoss + 6 bench apps): base is 856ce04 (merge r1-pagosfa, 10 vetgate files differ
from 18d3e6a), so the diff is not r3 alone. new 7, lost 7.
New: CORS_PERMISSIVE x2 (dvws reflected origin), HARDCODED_SECRET (dvcsharp TokenSecret), PATH_TRAVERSAL
(juice-shop keyServer; no r3 change explains it, likely the base difference), XSS_RAW_HTML (vulnerable-node EJS
review body), AUTH_MASTER_PASSWORD (juice-shop weak admin password challenge): all real vulnerabilities. CODE_INJECTION on Kryoss `GpoExpectedSetEngine.Compute(...)` was a false
alarm: fixed after the run (only a DataTable receiver counts), not rescanned. Lost: CONFIG_HARDCODED_SECRET (low)
on gitignored `.env` / `appsettings.Development.json`, Kryoss included, also under `publish/` (decision below), ENV_GITIGNORE_GAP x2 on Express
apps without a `.env.local` reader (intended). Scan time 5752 s vs 5214 s baseline build (+10%, shared machine).

## Questions for advisor (open)

- AUTH_NO_RATE_LIMIT: out of the spec, main FA source; carries 9/11 CWE-307 benchmark cases. Keep, lower, or gate?
- EXCEPTION_DETAILS_IN_RESPONSE (error area) is counted as security by the scorer.
- Gitignored config files are now silent (`if ignored: findings = []`). On Kryoss that hides a real client secret
  and DB password in appsettings.Development.json, also in `publish/` (build output that ships). Drop, or keep low?
- Blade / EJS raw output: only user-content field names are reported; `Str::markdown($x)` and other non-sanitizer
  calls stay unreported.
- CSRF_MISSING, IDOR_UNSCOPED_LOOKUP, UNSAFE_FILE_UPLOAD, SECURITY_HEADER_MISSING untouched beyond X-Frame.

## Round 4 (owner decisions + seguridad-traps-r4.md)

Owner decisions: gitignored config files are analyzed again (secrets reported, low). AUTH_NO_RATE_LIMIT already
reports only sign-in / reset / OTP / token endpoints (unchanged; every set-C/D hit is a real `POST /login`).

Done: `vetgate/sec_r4.py` (new) - card number / CVV in log calls (any source, object literals), admin decisions on a
client-sent role (body / query / header), credential files chmod-ed / created with "others" bits, C# request body
bound to a DbSet entity and saved whole (MASS_ASSIGNMENT_ROLE, medium). Refinements in sec_r3.refine: Laravel route
files required inside auth groups (all load sites must be guarded), role copied from a looked-up / literal-created
record, preference cookies (exact names, the call that spans the line), `err.expose ? err.message`, webhook signature
400s, 4xx client messages when every try call resolves to a same-file function with literal throws and no I/O, C#
switch-literal ORDER BY, C# CSRF only with an ambient credential (cookie / Identity / session / Windows / IIS /
certificate / basic) in a whole app. Admin write routes without auth: low -> medium.
Not done (conflict): IDOR quiet on the DTO shape. The trap notes say a DTO does not make an unscoped lookup safe and
keeping the low finding is defensible; left as is.

Set C (now tuned on): det 72% -> 74%, FA 68% -> 41% (17/41), medium+ FA 0%. All but one remaining FA = AUTH_NO_RATE_LIMIT.
Set D (fresh agent, 89 cases, scored once on aad806e): base det 77% (30/39) FA 72% (36/50) -> r4 det 92% (36/39)
FA 70% (35/50), medium+ FA 0%. Without AUTH_NO_RATE_LIMIT: base 48% (24/50) -> r4 38% (19/50).
Set D FA rules (r4): AUTH_NO_RATE_LIMIT 30, EXCEPTION_DETAILS_IN_RESPONSE 6, ADMIN_ROUTE_NO_ROLE 6,
SECURITY_HEADER_MISSING 5, SQL_INJ 2, UNSAFE_FILE_UPLOAD 1. Not tuned on D.

Threshold (FA any level <= 5%) not met. Gate / drop proposals with cost:
- AUTH_NO_RATE_LIMIT: drop from the security area or make it opt-in. Cost: 9 of 11 CWE-307 benchmark cases
  (note-level detection 95% -> 93%); set C FA 41% -> 2%, set D 70% -> 38%.
- The rest on D (EXCEPTION_DETAILS, ADMIN_ROUTE_NO_ROLE, SECURITY_HEADER_MISSING) needs a look at D's shapes, which
  would make D a tuning set; a set E would be needed for a clean final number.

Final checks (c065795 + docs): benchmark (on aad806e; later commits only narrow suppressions) warning 73% FA 1%,
note 95% FA 3%, 0 cases changed. Noise vs 856ce04: new 5 (dvws CORS x2, dvcsharp TokenSecret, juice-shop master
password challenge, vulnerable-node EJS body: all real), lost 2 (ENV_GITIGNORE_GAP on Express apps without a
`.env.local` reader). Kryoss: nothing new or lost (the GpoExpectedSetEngine.Compute false alarm is gone; gitignored
appsettings secrets reported again). Scan time 6298 s vs 5214 s baseline build (shared machine).
Tests: test_r3_seg 106 passed; targeted files 462 passed apart from an intermittent Windows `PermissionError`
when pytest spawns vg.py (passes on rerun); run_fixtures all green (one fixture line changed: the Express `theme`
cookie is SAFE now).
