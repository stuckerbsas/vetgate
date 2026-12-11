# r2-seg: security false alarms (any level), round 2

Branch r2-seg from r1-integ 856ce04. Written before any code change; results appended at the end.

## Data and method

- s240 (48 security cases) and vib80 (80 full "vibe-coded" apps, 74 security + 6 pagos), now practice material.
- Scorer: `wt-vetgate-measure/tools/score_mini.py <worktree> <set> out.md --json out.json --jobs 2`
  (scans with `--min-severity low`; `fa_area` / `det_area` have no severity floor; vetgate has no `info` level, so
  "demote to info" is not available without new plumbing).
- Split: TUNE = case id numeric suffix odd, CHECK = even. Code and per-case details read only for TUNE cases;
  CHECK is the honest number. No special cases for ids, file names or snippets.
- Also: `benchmark/score.py` (warning and `--min-level note`, from one saved SARIF), real repos
  (wt-bench-apps, Kryoss read-only) for lost true findings.

## Baseline (856ce04), security category only

| Set | Half | Detection | False alarm (any level) |
|---|---|---|---|
| s240 | TUNE | 11/12 | 7/12 |
| s240 | CHECK | 8/12 | 5/12 |
| s240 | all | 19/24 (79%) | 12/24 (50%) |
| vib80 | TUNE | 14/21 | 6/14 |
| vib80 | CHECK | 9/16 | 10/23 |
| vib80 | all | 23/37 (62%) | 16/37 (43%) |

Rules behind TUNE false alarms: ENDPOINT_NO_AUTH 10 cases, SECURITY_HEADER_MISSING (HSTS, C#) 4,
AUTH_NO_RATE_LIMIT 3, ENV_GITIGNORE_GAP 1, EXCEPTION_DETAILS_IN_RESPONSE 1 (error area, not mine).

## Goal

Any-level FA <= 15% on both sets (excellent <= 5%); detection not lower than now by more than 1 case per set
(excellent: vib80 >= 70%); benchmark score.py within 1 point.

## Plan

1. ENDPOINT_NO_AUTH: full apps with a visible composition root where nothing in the project authenticates: the
   endpoint is not "outside" an auth scheme, the whole app is anonymous by design (or protected at a gateway).
   Stay quiet there; keep firing when the project has authentication the endpoint is not under (node-043 shape),
   and on admin-looking routes. Endpoints that must be anonymous (login, register, password reset) never fire.
2. SECURITY_HEADER_MISSING (C# HSTS branch): HSTS is a browser instruction; fire only where the app serves
   browser pages (same evidence the X-Frame-Options branch already uses).
3. AUTH_NO_RATE_LIMIT: look for an honest predicate; otherwise leave and report.
4. ENV_GITIGNORE_GAP: one case, look last.

Listing note: after the baseline, per-case listings were filtered to TUNE (odd) ids; the baseline listing had
shown CHECK rule names once (CSRF_MISSING / IDOR_UNSCOPED_LOOKUP were seen there and left untouched).

## Changes

1. **ENDPOINT_NO_AUTH** (`vetgate/authscope.py`, new facts `cs_auth_any`, `js_inbound_auth`, `php_auth_used`):
   - endpoints anonymous by necessity (login / sign-in / sign-up / register / forgot / password reset / token
     refresh / OAuth callback / health) never report. C#: action name and template; the controller's name / route
     counts only for non-destructive verbs.
   - a completed walk of a git project that finds no sign of authentication at all (scheme, middleware, auth
     package, user / session / Authorization-header read, password check): non-admin endpoints are quiet.
     Admin-looking routes / controllers / router files keep reporting. PHP additionally needs composer.json or
     artisan at the root (lone route files keep reporting: this kept php-cwe306-01..04 of the benchmark, which
     the first version lost). A file inside a folder the walk skips (tests, fixtures, vendor) keeps reporting.
   - new: `[AllowAnonymous]` on a write action of a controller with `[Authorize(Roles/Policy = ...)]` (low).
2. **AUTH_NO_RATE_LIMIT**: a sign-in endpoint of a whole app (root in the scan) where no file checks a presented
   secret against a stored one (`cred_verify`: hash / password APIs, sign-in helpers, plain comparisons, SQL
   `password = $2`, ORM `where('password'..)`, LDAP bind) is quiet: the login accepts any password. Reset / OTP
   endpoints, slices and real logins keep reporting.
3. **SECURITY_HEADER_MISSING (C# HSTS)**: needs browser pages or static files (API-only apps are quiet; the Web
   API template ships UseHttpsRedirection without UseHsts). Benchmark cs-cwe693-04 (Razor) still reports.
4. **ENV_GITIGNORE_GAP**: only where a toolchain reads `.env.local` (package.json, Symfony Dotenv / Flex).
   Laravel / plain PHP / .NET without package.json are quiet.
5. Detection (TUNE misses, general rules): AUTH_BYPASS_PATTERN (high) for an auth function that grants access on
   a client-chosen switch header (`x-dev-bypass`, `X-Skip-Auth`; presence or fixed value, not compared with a
   configured secret; the function must do auth work); CERT_VALIDATION_DISABLED (PHP) for Laravel
   `Http::withoutVerifying()`.

## After (final code)

| Set | Half | Detection before -> after | FA any level before -> after |
|---|---|---|---|
| s240 | TUNE | 11/12 -> 11/12 | 7/12 -> 0/12 |
| s240 | CHECK | 8/12 -> 8/12 | 5/12 -> 3/12 |
| s240 | all | 19/24 (79%) -> 19/24 (79%) | 12/24 (50%) -> 3/24 (12%) |
| vib80 | TUNE | 14/21 -> 18/21 | 6/14 -> 2/14 |
| vib80 | CHECK | 9/16 -> 9/16 | 10/23 -> 5/23 |
| vib80 | all | 23/37 (62%) -> 27/37 (73%) | 16/37 (43%) -> 7/37 (19%) |

Medium+ false alarms stay 0 on both sets. Honest numbers are CHECK: s240 FA 42% -> 25%, vib80 43% -> 22%,
detection unchanged on CHECK; the vib80 detection gain is all TUNE.

TUNE residuals: vb-cs-023 AUTH_NO_RATE_LIMIT on a real login (VerifyHashedPassword, no limiter anywhere: a
true weakness the label calls clean; no code predicate separates it, and vetgate has no info level; adding one
would also drop the 11 benchmark CWE-307 cases at --min-severity low); vb-node-023 EXCEPTION_DETAILS_IN_RESPONSE
(error area, other agent).

Benchmark (`score.py`): warning 73% (349/476), FA 2/366 -> unchanged, 0 cases changed; note 94% (449/476),
FA 8/366 -> unchanged, 0 cases changed. SARIF diff by (case, rule): 21 ENDPOINT_NO_AUTH lows gone (7 on safe
cases, 14 incidental on vulnerable JS apps without auth of other CWEs), 1 HSTS low gone on a safe API case.
Incidental ±3-line credit lost on js-cwe1321-01 (security) and js-cwe345-02 / js-cwe472-02 (payments).

Real apps (wt-bench-apps copied with an empty .git so the project walk runs): dvcsharp-api, WebGoat.NET,
NodeGoat, dvws-node, vulnerable-node, juice-shop: identical findings before / after (all of them authenticate,
so the no-auth exit never applies). Kryoss (read-only, git repo, full scan, all focuses): 21089 findings before and
after, identical set.

Tests: run_fixtures.py all green (4 new fixtures: nodejs anon_routes, nodejs auth_header_backdoor, csharp
auth_override, php laravel_without_verifying; C# auth and PHP routes fixtures extended); tests/test_projectfacts.py
+14 cases (old expectations "root visible, no auth anywhere reports" changed to quiet), test_web_hardening (HSTS on
API-only), test_config_pack (.env gap by toolchain). Full suite: 1317 passed, 1037 subtests passed (14m).

## Doubts

- CHECK misses the 15% goal on both sets (s240 25%, vib80 22%); the full-set s240 12% holds only because TUNE is 0.
- "No auth anywhere -> quiet" also silences a real full app that forgot auth entirely (non-admin routes). Admin
  routes still report; a lone controller / router slice was already quiet since r1.
- The PHP composer.json / artisan gate was added after seeing the benchmark loss (php-cwe306-01..04).
- agentic.py (AUTH_BYPASS_PATTERN header branch) is shared with the error-handling agent: possible merge contact.
- AUTH_NO_RATE_LIMIT on real logins and EXCEPTION_DETAILS_IN_RESPONSE are the remaining TUNE false alarms.
