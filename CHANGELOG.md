# Changelog

## 0.15.0 (2026-12-11)
- Test files (each pack's is_test_file; 0.15, r4-testsecret, `vetgate/testsecret.py`). Default (no `--include-tests` / `include_tests`): CLI, pre-commit, post-edit and Bash hooks report ONLY real-shaped credentials in test files (HARDCODED_SECRET whose lines hold a provider key, private key block, JWT with a real-looking signature, credentialed URL / connection string to a non-local host, Azure account key or a 32+ char high-entropy token), at their own severity; every other rule is quiet there. Before, the CLI skipped test files on directory / `--diff` / `--files-from` scans and fully analyzed them when named explicitly or edited (hook). `--include-tests` still scans tests fully, with one change: fixture passwords / PINs / OTPs and dummy values sent to the code under test are no longer HARDCODED_SECRET; other non-real-shaped secrets there are low. Measured: a Node test file with `password: 'clave-segura-1'` request data blocked the hook with 4-18 HIGH findings.
- New lowest severity `info` (informational, 0.15): shown in the full report (text `[INFO]`, json `"severity": "info"`, SARIF level `note` with `properties.severity = "info"`) whenever low findings are; counted apart (`info_findings`, not in `total_findings`); never changes the exit code; never shown by the post-edit / Bash hooks or in `--format compact`. `AUTH_NO_RATE_LIMIT` is now `info` (was low); detection unchanged. `--min-severity` and `.vetgate.toml` accept `info`.
- Post-edit hook hint (0.15): `AUTH_NO_RATE_LIMIT` stays `info` (not counted, never blocking, exit code unaffected), but on a login or password forgot / reset endpoint the post-edit hook shows it as one line `hint (non-blocking): AUTH_NO_RATE_LIMIT @ Ln (login|password reset) - rate-limit it per IP and account, unless a global limiter already covers it`, after the report and never changing its PASS / FAIL / WARN line; once per file per session (hook session state). OTP / 2FA / token endpoints stay hidden. The hook has no project walk, so for this hint the global-limiter check is skipped (a limiter package in package.json, or a limiter in the file, still silences it). Bash hook, pre-commit, `--format compact` and exit codes unchanged.
- Security, round 4 (r4-seg, NOTES-r3-seg.md, `vetgate/sec_r4.py`). New: card number / CVV in log calls, admin decisions on a client-sent role (AUTH_BYPASS_PATTERN), SECRET_FILE_PERMISSIONS (credential files readable or writable by every local user), C# MASS_ASSIGNMENT_ROLE for a request body bound to a DbSet entity and saved whole. Admin write / delete routes without authentication are medium. Fewer false alarms: Laravel route files loaded only inside auth groups, a role copied from a stored record, preference cookies, client-safe error messages (`err.expose`, webhook signature 400s, literal validation messages on 4xx), C# switch-literal ORDER BY, C# CSRF_MISSING only where a browser credential exists (cookie, Identity, session, Windows / IIS, certificate, basic). Git-ignored config files are analyzed again (secrets reported at low).
- Security, round 3 (r3-seg, NOTES-r3-seg.md, `vetgate/sec_r3.py`). New: AUTH_PLAINTEXT_PASSWORD, AUTH_MASTER_PASSWORD, AUTH_STUB_ALWAYS_TRUE (verify / check methods that return true); more idioms for AUTH_BYPASS_PATTERN (header sets the user), JWT_VALIDATION_DISABLED (decode in the catch of verify), CORS_PERMISSIVE (reflected origin with credentials, Laravel catch-all pattern), HARDCODED_SECRET (C# secret-named literals, SymmetricSecurityKey, Laravel `env('X_SECRET', '<real default>')`), DEV_MODE_IN_PRODUCTION, LOG_SENSITIVE_DATA (whole login body / serialized credentials), CODE_INJECTION (DataTable.Compute, Blade::render), XSS_RAW_HTML (Blade `{!! $x->body !!}` / EJS `<%- c.body %>`, low), ENDPOINT_NO_AUTH / ADMIN_ROUTE_NO_ROLE for Express admin mounts and Laravel admin routes, routes before `router.use(auth)`. Fewer false alarms: dev-only cert / cookie settings, logs of `.length` / booleans, SQL built from literal allow-lists (C#, PHP, Node), Laravel validation rule strings, controllers declaring their own middleware, MVC apps with antiforgery (X-Frame).
- Security false alarms, round 2 (r2-seg, NOTES-r2-seg.md). ENDPOINT_NO_AUTH (C#, Node, PHP): sign-in / sign-up / password-reset / token-refresh / health endpoints are anonymous by necessity and never report; in a walked git project where nothing authenticates (no auth scheme, middleware or package, no user / session / Authorization-header read, no password check) non-admin endpoints are quiet (PHP: only with composer.json / artisan at the root); admin-looking routes and controllers still report. New: [AllowAnonymous] on a write action of a controller restricted by `[Authorize(Roles/Policy = ...)]` (low). AUTH_NO_RATE_LIMIT: a sign-in endpoint of a whole app (root in the scan) where nothing checks a password against a stored value is quiet (reset / OTP endpoints keep reporting). SECURITY_HEADER_MISSING (C#): the HSTS check needs browser pages or static files (API-only apps are quiet, as the Web API template). ENV_GITIGNORE_GAP: only where a toolchain reads `.env.local` (package.json, Symfony Dotenv); Laravel / plain PHP / .NET are quiet. AUTH_BYPASS_PATTERN (high): an auth branch that grants access on a client-chosen switch header (`x-dev-bypass`, `X-Skip-Auth`). CERT_VALIDATION_DISABLED (PHP): Laravel `Http::withoutVerifying()`.
- Error handling (r3-err, NOTES-r3-err.md, `vetgate/errflow.py`). New (low, focus practices, C# / Node / PHP where they apply): FINALLY_OVERRIDES_EXCEPTION, SETTLED_REJECTIONS_IGNORED, CATCH_LEAVES_REQUEST_HANGING, PROMISE_REJECTION_SWALLOWED, TASK_EXCEPTION_UNOBSERVED, WORKER_LOOP_UNCAUGHT_EXCEPTION, TIMER_UNHANDLED_REJECTION, CATCH_RETRIES_FOREVER, CANCELLATION_CATCH_UNGUARDED, CATCH_ALL_AS_CLIENT_ERROR, EXCEPTION_WRAPPED_WITHOUT_INNER, RESOURCE_LEAK_ON_ERROR, UNHANDLED_MISSING_RECORD. CATCH_REPORTS_SUCCESS also takes a broad catch that answers exactly what the success path answers. ASYNC_VOID: qualified `*EventArgs` handlers are event handlers; an event handler awaiting outside try/catch is reported. DEV_EXCEPTION_PAGE_UNGUARDED: `UseSetting(DetailedErrorsKey, "true")`. DEBUG_ERROR_DETAILS_ENABLED: `env('APP_DEBUG', true)`, Node `app.use(errorhandler())` outside development. ASYNC_NO_TRY_CATCH (Node): `async (req, res)` handlers defined in controller modules of Express 4 projects with no async wrapper anywhere. EXCEPTION_DETAILS_IN_RESPONSE (PHP): quiet when the detail is only read under a debug check.
- Error handling (r2-err, NOTES-r2-err.md). New (low): ERROR_MIDDLEWARE_ARITY, ERROR_MIDDLEWARE_BEFORE_ROUTES, ERROR_CALLBACK_IGNORED (not in test files), CLIENT_RELEASE_SKIPPED_ON_ERROR (Node), EXCEPTION_HANDLER_AFTER_ENDPOINTS (C#), DEBUG_ERROR_DETAILS_ENABLED (PHP: Laravel `'debug' => true` literal, unconditional `ini_set('display_errors', '1')`). FLOATING_PROMISE follows the callee into the imported project file. EMPTY_CATCH_BLOCK also takes a catch whose body is only `return;` (not when the try only parses / decodes, such as `JSON.parse`, `int.Parse`, `json_decode`; C#: not for cancellation catches). EXCEPTION_DETAILS_IN_RESPONSE (Node flow) is quiet when every stack read is dev-only and every message read is on the 4xx branch of a status test (`status >= 500 ? 'Internal' : err.message`, `err.expose`).
- Error handling (r1-err, NOTES-r1-err.md). Fewer false alarms: ASYNC_NO_TRY_CATCH reports C# HTTP handlers only when the scanned tree holds the host (`WebApplication.CreateBuilder`, `UseStartup`, `Configure(IApplicationBuilder)`) and no global handler: a class library or a slice of an app is quiet. Express handlers are reported only when a `package.json` pins Express 4 (unknown version, hook and `--diff` are quiet: Express 5 forwards rejected awaits). EXCEPTION_DETAILS_IN_RESPONSE (Node) no longer takes request data (`searchParams.get`) for an error, and (Node, PHP) a specific domain / validation exception answered with an explicit 4xx (`err instanceof PricingMismatchError` -> 422, `catch (\InvalidArgumentException)` -> 422) is quiet; generic / infrastructure types, 5xx and stacks still report. New (low): ASYNC_FOREACH and FLOATING_PROMISE (Node), CATCH_REPORTS_SUCCESS and CATCH_RETURNS_NULL (C#, Node, PHP), ERROR_SUPPRESSED_CALL (PHP); SYNC_OVER_ASYNC also reads `.Result` on an `*Async(...)` call.
- ENDPOINT_NO_AUTH (C#, Node): quiet when the access policy is set outside the file. C# controller actions: a global policy anywhere in the project (`FallbackPolicy`, `MapControllers().RequireAuthorization()`, a global `AuthorizeFilter`), or a walked git project that holds neither the composition root (Program.cs / Startup.cs / host builder) nor any authentication (`[Authorize]`, `AddAuthentication`, `AddJwtBearer`, ...). Express-style router modules: auth middleware mounted with `.use(...)` somewhere in the project, or no app file (`express()`, `listen()`, Koa, Fastify, Nest, Hono) and no auth-looking code in the project. Azure Functions, hook and `--diff` scope keep reporting.
- SQL_INJ (JS, low): a value taken from a `const` Map / object literal of string literals (`SORT_COLUMNS.get(key)`) is one of those literals, not dynamic SQL.
- LOG_SENSITIVE_DATA (PHP): a non-secret named key read out of the whole request body (`$payload['memberId']` from `getContent()`) is that field only.
- PHP taint: `preg_replace('/[^a-z0-9_]/', '', $x)` (keeps only word characters) clears path, quoted SQL, XSS, regex and LDAP sinks; unquoted SQL and command sinks only for a digits-only class.
- Money and paid resources (C#, JS/TS, PHP; low, focus practices): MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE, CLIENT_DISCOUNT_UNBOUNDED (`vetgate/money.py`, docs/rules/payments.md).
- Money rules on the syntax tree (6.20 v1, `vetgate/money_ast.py`): function bodies, member calls, `* 100` and `(1 - discount)` come from the tree-sitter tree the pack already built. Comments and strings no longer fire, C# `100M` and generic calls are read, a declaration is not a call, `enrollmentService` is not an LLM client. Same fixture findings; regex fallback without a clean tree.
- CLIENT_TRUSTED_PRICE: a payment-gateway charge / capture call is a sink in any endpoint (medium); `fare` is a money word; a `typeof x !== 'number'` check no longer counts as a price comparison; TS object types on a declaration (`items: Array<{ price: number }> = req.body.items`) no longer hide the request.
- PAYMENT_WEBHOOK_UNVERIFIED: a webhook secret that is only declared / exported no longer silences the rule; it must reach a call.
- COUPON_REUSE_RACE: a bare `catch (DbUpdateException)` is no longer taken as a race guard.
- PAID_API_UNBOUNDED: JS honours a cap only where it bounds the loop (`.slice(0, MAX)` on the list, `i < MAX`, a break on a max) and a `xCache.has/get` lookup guarding the call; `max_tokens` / `MAX_RETRIES` elsewhere no longer silence it. PHP recognises the Laravel facade `OpenAI::chat()->create()`.
- BROAD_CATCH_SILENT_RETURN: log lines before the `return true` in the catch no longer hide it.
- C#: a route template with braces (`[HttpPost("{id:guid}/x")]`) no longer hides `async` from ASYNC_NO_TRY_CATCH, SYNC_IO_IN_HANDLER and the async checks of practices.
- ASYNC_NO_TRY_CATCH: HTTP handlers stay quiet when the project handles their errors at framework level: C# controller actions / `[Http*]` / minimal-API handlers when some file mentions `UseExceptionHandler`, `AddExceptionHandler` / `IExceptionHandler`, `AddProblemDetails` / `UseProblemDetails`, an exception filter or an `*Exception*` middleware; Express routes when `package.json` pins Express 5 or any file uses `express-async-errors` / `express-promise-router` / `@awaitjs/express`. Event handlers, hosted services and Azure Functions are still reported. C# HTTP handlers without project context (hook, `--diff`, a lone file) stay quiet; a walked project without a handler reports. Express without context keeps reporting. Fixed: C# actions whose route template holds a `{` (`[HttpPost("{id}/x")]`) were never checked.
- Duplicate-helper brake in git worktrees: a worktree with no index of its own (e.g. outside the main checkout's folder) uses the main checkout's `.vetgate/dupes.db` read-only (`git rev-parse --git-common-dir`), with the worktree's changed files (committed on its branch, uncommitted or untracked) layered on top; `dupes check` too. Every brake decision on a code file (deny / repeat / pass / skip with its reason, e.g. `no index`) goes to the main checkout's `.vetgate/dupes-log.jsonl` when that folder exists (never created), and `dupes stats` shows them, so "0 stops" tells "nothing to brake" from "did not run".
- Bash hooks (`vetgate init`): edits made by shell commands (`sed -i`, `node -e`, heredocs, `tee`, `>`) now get the post-edit gate. A PreToolUse Bash hook records the start time; PostToolUse / PostToolUseFailure Bash run one `git status` and check the dirty / untracked source files written since (node_modules, build output, lockfiles, generated files skipped; max 10 per command), with the Edit hook's report and session memory, plus a duplicate-helper warning (after the fact: it cannot block). Existing installs: re-run `vetgate init`. Measured: in a Sonnet run most edits went through Bash and the gate spoke in 6 of 20 sessions. Read-only commands (`ls`, `cat`, `grep`, `git log/status/diff` ... with no redirection to a file, heredoc or substitution) skip both hooks: ~50 ms each, the interpreter start only.
- `vetgate rules usage <report.json...> [--known ids.txt]`: hits per rule id across JSON reports, one column per report; `--known` also lists rule ids with 0 hits (to find rules that never fire on real code).
- Post-edit hook: no bare `PASS` line when the file only has lows already shown; PASS now only confirms that a blocking finding was fixed (measured: 10 of 57 hook messages in a local-model run were bare PASS lines).
- Graph: `q` batches share one ceiling (1600 tokens) so several queries do not dump ~10K chars at once; the `none` rescan waits 2 s between clean scans (MCP p95); `table` says `ui0(? N UI calls unconfirmed...)` so a zero is not read as proof of no UI; CLI validation errors (empty TARGET, --depth 0) exit 2.
- Graph (C#): extension method calls (`x.F()` -> `static F(this T x)`) resolve by the receiver's type, its bases and interfaces, also for library types (`DateTime`) and `new Foo(...).F()`; overloads by `this` type pick the right one. Before, a typed receiver dropped the call as external.
- Graph: an empty answer (`none`) first re-scans the tree (stat only) and re-indexes files edited or created since the last update, so a just-written symbol is found without `vetgate graph update`; with too many changes it says `!stale` instead.
- `route` / `table`: when several match, code snippets are off by default (a note says how to turn them on), so the list of matches fits; one match keeps them. `--ctx N` always wins.
- Graph MCP server: optional `root` on every tool (and on `search`) picks the repo to query, so one server answers for several repos. A folder inside the repo works; a repo without a graph says how to build one.

## 0.14.0 (2026-12-07)
Code graph: C# calls that went through test doubles and helper-built objects now resolve. On a private .NET repository, ambiguous call references drop 34%. On a blind set of 170 calls the previous graph left ambiguous, it now links 88% of those that have a target in the project, and 96% of the links it makes are right.

**Graph**
- C# test doubles: `Mock<T>`, `Substitute.For<T>`, `Mock.Of<T>` type the variable as `T`; `m.Setup(x => x.F())` / `m.Verify(...)`, `m.Object.F()` and `m.Received().F()` call `F` on `T`.
- C# helpers: `var x = Helper()`, `var x = await HelperAsync()`, `var (a, b) = Build()` and `Helper(...).F()` take the helper's declared return type (`Task<T>`, tuple elements, `Mock<T>`); `object`, `dynamic` and generic returns stay unknown. Bare calls reach `using static` class members.
- A bare type name no longer matches a same-named type nested in another file's class.
- `path` honours `--depth` (it stopped at 9 hops) and says when it hit the limit; `%` / `_` are literal in `where`, `table` and other name lookups; an empty target and `--depth` below 1 are refused, also through MCP (`depth: 0` ran with the default).
- Compact column lists, the legend after truncation, and `none` with a hint for close names (`table` offers only close matches).

## 0.13.0 (2026-12-07)
Two things in one release: deeper security analysis (cross-file taint, PostgreSQL), and a set of local, deterministic tools that help a coding agent work in a repo for less, installed with one command.

**Setup**
- `vetgate init [repo]`: builds the code graph and the duplicate-helper index, installs git hooks that keep both fresh, keeps `.vetgate/` out of git, adds the Claude Code hooks (post-edit gate, pre-edit duplicate check), the graph MCP server (`.mcp.json`) and a `vetgate` skill. Safe to re-run; a hook already present in user, project or local settings is not added twice; a settings file that does not parse is left untouched. `--local`, `--dry-run`.

**Security**
- Cross-file taint for C#, JavaScript/TypeScript and PHP: summaries, export and type indexes, caller review, work budgets. Blind validation set: 61% of cross-file flaws found (from 17% on the first exam), one more false alarm.
- PostgreSQL: Npgsql batch / `CreateCommand` / `COPY` sinks and DTO, builder, getter and claim flows (C#); pg-format, query builders, `COPY` streams and middleware flows (Node). Blind validation: 58% -> 85% found, 1 false alarm in 20.
- C#, Node.js and PHP precision and breadth passes: sink-class-aware sanitizers and guards, value flow through settings, helpers and lists, credential and certificate-validation forms, more input channels (minimal APIs, WCF, Nancy, ServiceStack, h3, tRPC, socket.io, queue jobs).
- C# `SQL_INJ`: a `FormattableString` built in a helper (by return type) or a typed local, passed to `SqlQuery` / `FromSql` / `ExecuteSql`, is parameterized and quiet. `CERT_VALIDATION_DISABLED`: an `SslStream` that accepts any certificate on a socket connected only to loopback is `low`.
- `BROAD_CATCH_SILENT_RETURN` fires only when the catch grants (`true`, an allow value, `next()` or the unchecked input); a catch that fails closed is quiet.

**Agent tools**
- `vetgate graph`: language-neutral code graph (SQLite, incremental): `where`, `callers`, `callees`, `file`, `route`, `table`, `path` (UI -> route -> handler -> table), `tests`, `suspects` (failing test -> files), batch `q`, exact lines and budgeted snippets. `table T` lists the table's migrations (each change at its own line) and where a new migration goes. MCP server, git hooks, staleness guard. In an A/B on real tasks: same quality, 15% lower cost, half the turns.
- `vetgate dupes` and a pre-edit hook that stops an edit adding a function that already exists, once, and names the one to reuse (88-90% correct stops on two real repos, ~2% of edits stopped). `vetgate dupes stats` reads the local usage log.
- `vetgate run -- <command>`: condensed build/test output with the full log kept.
- `vetgate sessions`: search over past Claude Code transcripts (SQLite FTS5, redaction, optional summaries).
- `vetgate rules split`: moves long CLAUDE.md rule detail into path-scoped `.claude/rules/` files. Not measured yet.
- `vetgate memory`: experimental; no measured gain, off by default.

## 0.12.0 (2026-12-04)
Recall pass on single-file gaps, measured against CodeQL's test cases: C# 72% -> 93% recall and 86% -> 90% precision; JS 58% -> 70% recall at 92% precision. Calibration over 35 real repositories: 686 -> 699 findings; 12 of the new ones are in deliberately vulnerable applications and 1 is a reviewed Zip Slip in a build script.
- C#: Zip Slip (under `PATH_TRAVERSAL`), new sinks for `OPEN_REDIRECT` (`Server.Transfer`, `RedirectToPage`, low), `XSS_RAW_HTML`, `LDAP_INJ`, `XPATH_INJ`, `CODE_INJECTION`; hard-coded key bytes and `Membership.GeneratePassword` (low); database-reader values reaching XSS / LDAP / XPath sinks (low); `LOG_SENSITIVE_DATA` through getters. WebForms `.aspx` / `.ascx` / `.master`: `<%= Request... %>` is `XSS_RAW_HTML`.
- C# precision: `SQL_INJ` skips an unused `CommandDefinition`, `HARDCODED_SECRET` skips test classes, `INSECURE_DESERIALIZATION` skips a literal `Type.GetType`.
- Node.js: position-aware path guards and Zip Slip for `PATH_TRAVERSAL` (one finding per archive-entry flow); command libraries, promisified `child_process`, `shell -c` and args / options locals for `CMD_INJ`; templates and AngularJS for `CODE_INJECTION`; GraphQL and AWS query builders for `SQL_INJ`; client URL sinks for `OPEN_REDIRECT`; Content-Type and URL guards judged per branch for `XSS_RAW_HTML` / `SSRF`.
- Node.js propagation: `JSON.parse` and URL / query-string parsers, callbacks, catch variables (low), module-level scope, helpers that return a source.
- Node.js: `DOMParser.parseFromString` is a low `XSS_RAW_HTML` sink (the parsed document is inert); pasted / dropped HTML is a source for XSS only.
- New `benchmark/`: 842 tool-neutral cases (476 vulnerable, 366 safe, 48 CWE ids) with a scorer that reads SARIF from any tool (`python benchmark/score.py --sarif results.sarif`) or runs vetgate (`--run-vetgate`). vetgate 0.12.0: 72% detection and 2% false alarms at medium and above, 93% at any level. Read the limitations in `benchmark/README.md`: the cases were written by this project.
- New `benchmark/apps/`: 174 known vulnerabilities and documented fixes in six deliberately vulnerable applications (40 cross-file), built from their own documentation without running any scanner. Ground truth only; the scorer does not read them yet.
- New `training/`: `build_dataset.py` collects labeled examples for the future learned layer (CodeQL cases, calibration, the local case log). Data and models stay out of git.

## 0.11.1 (2026-12-04)
Measured against CodeQL: JS 54% -> 58% recall at 92% precision, C# 67% -> 72% recall at 86% precision. Calibration over real repositories: 686 -> 686, no rule went up.
- C# `SQL_INJ` false alarms fixed: top-level statements are now a taint scope, tuple deconstruction (`var (a, b) = cond ? (..) : (..)`) carries each element's own taint, and SQL built in a helper is judged by what the visible same-file call passes. A migration runner or interpolated literals are `low`, not `high`; request data through the same shapes stays `high`.
- C# `EXCEPTION_DETAILS_IN_RESPONSE`: `Response.Write(ex...)` and WebForms control text (`System.Web` files only).
- C# `INSECURE_RANDOM`: same-file helper that builds a secret-named value with `System.Random`.
- Node.js `XSS_RAW_HTML`: `new Response(x)` as HTML, JSDOM `runScripts: "dangerously"`, `dangerouslySetInnerHTML` in a props object, `createContextualFragment`, `$sce.trustAs*`, jQuery `.html()` / `.append()` / `$("<..." + x)` with tainted data, pasted / dropped HTML (`getData('text/html')`); `res.send("..." + x)` at low.

## 0.11.0 (2026-12-04)
Recall and precision pass, measured against CodeQL (JS: 35% -> 54% recall, 89% -> 92% precision; C#: 44% -> 67% recall, 78% -> 85% precision). Calibration over real repositories: 705 -> 686 findings, no rule went up.
- Node.js `SQL_INJ` / `NOSQL_INJ`: pg-promise methods, `{sql|text}` query objects, Mongo field-assignment filters and more Mongo methods.
- Node.js `SSRF`: `url.parse` / `qs.parse` propagation, `new URL(x, base)`, `JSDOM.fromURL`, `page.goto`, `options.url` objects.
- Node.js `PATH_TRAVERSAL`: rimraf / mkdirp / fs-extra methods, `require(x)`, `page.pdf({path})`; dot-strip sanitizer recognised.
- Node.js `OPEN_REDIRECT` (client side): `location.assign/replace`, DOM URL attributes, regex `.exec` propagation.
- Node.js `REDOS` (unanchored leading repeat, low), `REGEX_INJECTION` (`String.match/search`), `PROTOTYPE_POLLUTION` (recursive merge helpers, low), `HARDCODED_SECRET` (credential config literals, low).
- C#: `SQL_INJ` (string interpolation, EF6), `CMD_INJ`, `PATH_TRAVERSAL` (literal `StartsWith` guard), `OPEN_REDIRECT` (branch-aware `IsLocalUrl` guards), `HARDCODED_SECRET` (literal credentials, low).
- Fewer false alarms: `LOG_SENSITIVE_DATA` (constant / hashed locals, decoded JWT claims), `LLM_OUTPUT_TO_SINK` (regex `.exec`), test packages and test folders, env/config placeholders (now low), UI-only `AUTH_BYPASS_PATTERN` (low).
- C# `DISPOSABLE_NOT_DISPOSED`: restored a broken `\b` in the HttpClient regex.

## 0.10.3 (2026-12-03)
- `action.yml`: unique Marketplace name ("vetgate security gate for AI-written code"). No code changes.

## 0.10.2 (2026-12-03)
Web server audit (Apache, nginx, IIS), config pack: scan `.htaccess`, `httpd.conf`, `apache2.conf`, `nginx.conf`, vhost / server-block `*.conf` and `web.config` on a server or in a repo. New rules: `WEBSERVER_DIR_LISTING`, `WEBSERVER_WEAK_TLS`, `WEBSERVER_TRACE_ENABLED`, `WEBSERVER_STATUS_EXPOSED`, `WEBSERVER_PATH_TRAVERSAL`, `WEBSERVER_DEBUG_ERRORS`, `WEBSERVER_VALIDATION_DISABLED`, `WEBSERVER_HARDCODED_KEY`, `WEBSERVER_SESSION_IN_URL` (medium), `WEBSERVER_ROOT_OPEN`, `WEBSERVER_OPEN_PROXY` (high), `WEBSERVER_VERSION_DISCLOSURE`, `WEBSERVER_CORS_WILDCARD` (low). See docs/rules/config.md.

## 0.10.1 (2026-12-03)
False-alarm reduction (calibration over 35 real repositories: 791 -> 693 findings, no rule went up; no per-repo rules):
- C# `SSRF`: a call on an injected store / manager / service (member or primary-constructor parameter of a non-HTTP type) is not an outbound request; `linkId` / `urlId` style arguments are ids, not URLs. OrchardCore 53 -> 0.
- `DOCKER_RUNS_AS_ROOT`: quiet when the image installs `gosu` / `su-exec` / `setpriv` (the entrypoint steps down) or is an official image that drops privileges itself (postgres, mysql, mariadb, redis...); inherited through stage aliases. Plain root, `nginx` and third-party images still fire.
- `GHA_PR_TARGET_CHECKOUT`: only `actions/checkout` steps count (a `ref:` input of another action does not), and a step or job guarded by `github.event_name != 'pull_request_target'` is quiet.
- `CERT_VALIDATION_DISABLED` (Node): `rejectUnauthorized: false` behind a user opt-in flag (`allowUnauthorizedCerts`, `skipVerification`, `ignoreSSLIssues`) or on a server that checks client certificates itself (`requestCert: true`) is low; unconditional stays high.
- `WEAK_CRYPTO` (Node): MD5 for HTTP Digest authentication and avatar / etag style keys is quiet.
- `XSS_RAW_HTML` (Node): reflecting request data with a non-HTML content type (`.type('text/plain')`, JSON, `Content-Type` header) is quiet.
- `CONFIG_HARDCODED_SECRET`: a value that is a file name (`setup_secrets.ps1`) and commented-out example lines in JSON / XML are not secrets.
- New: `--min-severity high` in a vetgate CI step or script is reported as `GATE_BYPASS` (low).
- Project walk reads only config and code files (no lockfiles, translations or arbitrary JSON) and no longer has an entry or time limit: it reads everything.
- PHP `REDOS`: a subject variable checked by the same `preg_match` (`if (preg_match($re, $q))`) is no longer hidden by the validator rule. `config/session.php` is analyzed by path even when the file never says "session" (found by the blind v4 set).

## 0.10.0 (2026-12-02)
Web hardening rules (C#, Node, PHP). Patterns follow the public CodeQL query catalogue (MIT: missing-token-validation, cookie attribute and crypto queries; github/codeql); no rule text or tests were copied. Absence rules run the project walk only in full scans and in `vetgate-pre-commit` (`--project-walk`); in the post-edit hook and `--diff` / `--files-from` only the touched file is analyzed and the rule is silent unless that file is the config file the rule evaluates (Program.cs / Startup.cs, app.js / server.js); `AUTH_NO_RATE_LIMIT` follows the same rule. All absence rules are `low` and quiet unless a bounded project walk (`vetgate/projectfacts.py`, cached per root, overrun means "present") finds no trace of the control anywhere in the project.
- `CSRF_MISSING`: C# `[HttpPost/Put/Patch/Delete]` actions of an MVC `Controller` with no `[ValidateAntiForgeryToken]` / `[AutoValidateAntiforgeryToken]` and no global antiforgery filter in the project (low; medium when sibling actions of the same controller validate). Quiet for `[ApiController]`, `ControllerBase`, `[FromBody]`, `ActionResult<T>`, `api/` routes, bearer schemes, webhook names, `[IgnoreAntiforgeryToken]`. Node: Express file with cookie sessions and a POST/PUT/PATCH/DELETE route, no csurf / csrf-csrf / lusca / bearer and no SameSite=Strict|Lax session cookie in the project (low). PHP: Laravel `VerifyCsrfToken::$except = ['*']` and `validateCsrfTokens(except: ['*'])` (medium), `withoutMiddleware(VerifyCsrfToken::class)` on a non-SSO / non-webhook route (low), Blade `<form method="POST">` with no `@csrf` / `csrf_field()` / `_token` (low; includes, components, Livewire and htmx forms are skipped).
- `INSECURE_COOKIE` extended (low, auth/session cookies only): C# `SameSite = SameSiteMode.None`, leading-dot `Domain`, `Expires` / `MaxAge` / `ExpireTimeSpan` of 90+ days; Node `sameSite: 'none'`, leading-dot `domain`, `maxAge` over 30 days in `session()` / `cookieSession()` / `res.cookie('<auth-like>')`; PHP `'samesite' => 'None'`, Laravel `config/session.php` (found by path or shape) `same_site => 'none'`, leading-dot `domain`, `lifetime` over 30 days, and `ini_set('session.cookie_secure' / 'cookie_httponly', 0)` (medium) / `cookie_samesite` / `cookie_domain`. Remember-me, culture, consent, CSRF and theme cookies stay quiet. `web.config` (config pack): `requireSSL="false"` on `<httpCookies>` / `<forms>` and `httpOnlyCookies="false"` (low in the base file, medium in Release / Production / Staging transforms, Debug / Development transforms skipped), and `X-Frame-Options: ALLOWALL` in `customHeaders`.
- `SECURITY_HEADER_MISSING` (low): C# MVC / Razor startup with no X-Frame-Options / frame-ancestors, or `UseHttpsRedirection()` with no HSTS, anywhere in the project; Node app that serves pages with no helmet / X-Frame-Options (JSON-only apps are quiet), or `https.createServer` with no HSTS. `SECURITY_HEADER_DISABLED` (low): `helmet({ frameguard / hsts / noSniff: false })` (quiet behind a `NODE_ENV` switch), `X-Frame-Options: ALLOWALL`, `Headers.Remove` / `removeHeader` of X-Frame-Options or HSTS, antiforgery `SuppressXFrameOptionsHeader = true`. `X-XSS-Protection: 0` and `xssFilter: false` are deliberately not reported: `0` is the current recommendation.
- `WEAK_CRYPTO` misuse variants (medium unless noted): C# `CipherMode.ECB` / `EncryptEcb`, constant or zero IV, RSA / DSA under 2048 bits, RSA PKCS#1 v1.5 encryption (`Encrypt(x, false)`, `RSAEncryptionPadding.Pkcs1`), BouncyCastle `AeadParameters` tag under 96 bits, `RSAPKCS1KeyExchange*` (low). Node: `createDecipheriv` / forge ECB, constant IV (literal, `Buffer.alloc`, `Buffer.from('lit')`, never-reassigned constant), GCM `authTagLength` under 12, `generateKeyPair('rsa'|'dsa')` / node-forge / NodeRSA under 2048 bits, `publicEncrypt` / `privateDecrypt` with `RSA_PKCS1_PADDING`, CryptoJS `mode.ECB` and `iv: enc.Utf8.parse('literal')`. PHP: `openssl_encrypt/decrypt` with ECB, with no IV, with a constant IV, GCM `tag_length` under 12, `MCRYPT_MODE_ECB`, `openssl_pkey_new` under 2048 bits, PKCS#1 padding in `openssl_public_encrypt` / `openssl_private_decrypt` (medium when explicit, low when it is the implicit default), phpseclib `ENCRYPTION_PKCS1`. IVs filled by an RNG or read from a stream, IV parameters, OAEP and PKCS#1 signatures stay quiet. Node `createCipher` no longer fires on node-forge's `createCipher`.
ReDoS (C#, Node, PHP). New `REDOS` rule and PHP `REGEX_INJECTION`; the idea follows the public CodeQL queries `cs/redos`, `js/redos`, `js/polynomial-redos` and `js/regex-injection` (MIT; github/codeql), with a detector written from scratch (`vetgate/redos.py`, no new dependencies):
- `REDOS`: a regex with nested or overlapping repeats (`(a+)+`, `(\w+\s?)*`, `(a|a)*`, `(\d|\w)+`, `"(?:[^"\\]+|\\.)*"`) matched against request data is medium (low when the C# engine has a match timeout); adjacent overlapping repeats (`.*.*`, `\d+\.?\d+`) are low. A vulnerable pattern on a parameter of the enclosing function (unknown caller) is low; on constants and locals it stays quiet. Patterns are read from regex literals, `new RegExp('lit')`, `new Regex(@"lit")`, `Regex.IsMatch(input, "lit")`, `static readonly Regex` fields, `[GeneratedRegex]` and PHP `preg_*` literals / constants. Possessive quantifiers, atomic groups and `RegexOptions.NonBacktracking` are safe; patterns the parser does not understand, or longer than 1500 characters, are never reported. C# also reports (low) a repeating pattern matched against request data with no match timeout.
- PHP `REGEX_INJECTION` (medium): `preg_*` with a pattern built from request data and no `preg_quote`. Node `REGEX_INJECTION` now also covers `RegExp(x)` without `new`.
Missing sources / sinks:
- C# `XSS_RAW_HTML`: `Response.Write(x)`, `HttpResponse.Write(x)` and `Response.Output.Write(x)` with request data (high). `HtmlEncode` / `WebUtility` / AntiXss `Encoder` / `HtmlEncoder.Default.Encode`, and a method that sets a non-HTML `Response.ContentType`, keep it quiet.
- C# request-data sources: `Request.Params` (indexer and `.Get`), `Request.ServerVariables` (except server-set keys such as `REMOTE_ADDR`), `Request["x"]`, `Request.RawUrl`, `PathInfo`, `Files`, `InputStream`, `Request.Unvalidated`. Every taint rule sees them. `Request.Form.Get("x")` / `Request.QueryString.Get("x")` / `Params.Get("x")` now also reach the SSRF and open-redirect (leading taint) rules.
- Node/TS `XSS_RAW_HTML`: Angular `DomSanitizer.bypassSecurityTrustHtml/Script/Style/Url/ResourceUrl`. High with route / URL / request data, low for other non-literal values (the `innerHTML` convention), quiet for literals, literal-only constants and sanitizer calls. Angular `ActivatedRoute` data (`snapshot.queryParams/params/paramMap/fragment`, `queryParams.subscribe(...)`) is a new source.
GATE_BYPASS noise (calibration on 35 repositories; the rule stays tuned for edits, not for existing code):
- Line-scoped silences with no rule named (`eslint-disable-line` / `-next-line`, bare `@phpstan-ignore-line`, `NOSONAR`) are reported only by the post-edit hook when just added (`options["scope"] == "diff"`); a full scan is quiet. File / block wide silences (`/* eslint-disable */`, `@ts-nocheck`, blanket phpcs / psalm, bare pragma) and bare `@ts-ignore` still fire.
- A silence with an explaining comment right above or below, `@phpstan-ignore <identifier>`, and anything in vendored / generated files (path or header marker) is no longer reported. Bare `@ts-ignore` in test files is not reported. A full scan reports one bare `@ts-ignore` per file.
- Actions: `continue-on-error: true` fires only on a step / job that runs a test, lint, type-check or security scan; uploads, coverage / bundle reports, SARIF scans, retry attempts, experimental / nightly jobs and commented steps are quiet. New: a test / lint / scan command ending in `|| true` / `|| exit 0`.
Robustness:
- A file that cannot be read (antivirus block, lock, permission denied, cloud placeholder: `OSError`) no longer aborts the scan. It is skipped and reported: one `-- skipped N unreadable file(s)` line in text/compact output and `unreadable_files` (`file`, `error`) in `--format json`. Exit codes are unchanged. The hook also lets an unreadable edited file through.
Findings log (training-data quality):
- Cases are matched by (repo id, repo-relative path, rule, line hash) instead of the absolute path, so temporary worktrees and the main checkout share one case; old records still load and are migrated by `vetgate feedback`.
- `fixed` now requires the flagged line to be edited or removed in the checkout it was logged from; a finding that vanished with the line unchanged is `rule_changed` (kept out of the dataset). Old "fixed" labels without that evidence load as `unverified` and are re-checked.
- New `vetgate mark fp|tp FILE:LINE|ID [--reason]` and `vetgate feedback --list` (short ids); explicit marks override automatic outcomes. The export adds `label_strength` (strong/weak). `language` and `vetgate_version` are recorded.
Stabilization (calibration + labeled sets; general patterns, no per-repo rules):
- `INSECURE_RANDOM` is not reported in seeder / seed-data / dev-tool code (a `Seeder`, `seeds`, `seed-data`, `dev-tools` folder, or a `*Seeder.*` / `seed.*` file): generated demo data is not a token or secret context. Same idea as test code, applied only to this rule (`vetgate.core.apply_path_context`, also used by the hook).
- `HARDCODED_SECRET` under `demo/`, `examples/` or `samples/` folders (relative to the scanned root) is still reported, but at `low`.
- PHP `INSECURE_DESERIALIZATION`: `unserialize()` whose result is cast to a number before any other use (`(int)`, `intval`, `floatval`, `settype($v, 'int')`, `$v += 0`, `$v + 0`) is `low` instead of `high`; the unserialize itself still shows. On the SARD PHP VTS set this removes 678 of 1828 flagged good cases (809 -> 806 bad cases kept).
Same-file helper taint (as documented):
- Node: a helper's parameter is tainted when a caller in the same file passes request data in that position (any chain depth), so sinks inside helpers (`fs.readFileSync(path.join(DOCS, slug))`, `fetch(u)`) are reported.
- Node: `req.file.path` / `req.files[..].path` (multer's server-generated upload path) is no longer request data, directly or through a helper (`deleteSingleFile(req.file)` -> `fs.unlink(file.path)`); `originalname` and other client names stay tainted. PROTOTYPE_POLLUTION no longer treats other destructured lodash functions (`omit`, `isString`) as merge sinks.
- C#: SQL text assembled by a private helper with `StringBuilder` (constructor / `Append*` / `Insert`) and returned via `sb.ToString()` is followed to the raw SQL sink; `LDAP_INJ` recognises the search object by its type (`new DirectorySearcher(..)` or a typed parameter), not only by variable name.

Recall pass on non-web rules (from a blind labeled set):
- `DISPOSABLE_NOT_DISPOSED` (C#): a disposable disposed later in the method, stored in a field or handed off is quiet; factory results (`File.Open*`, `HttpClient` calls) and `Dispose()` calls are tracked by name.
- `SELF_RECURSION` (PHP): arrow functions / closures count as part of their method (no false alarm).
- `PROCESS_EXIT_IN_HANDLER` / `SYNC_IO_IN_HANDLER` (Node): handlers are also found by shape: Next.js route exports, Nest `@Get()` methods, `(req, res[, next])` and `(ctx, next)` functions.
- `INSECURE_RANDOM` (C#): a shared `Random` field drawn inside a token / secret-named member. `DISPOSABLE_NOT_DISPOSED` only treats `GetAsync`/`SendAsync`/... as an HttpResponseMessage when the receiver is an HttpClient.
- `ENV_GITIGNORE_GAP`: also found when the scan path is relative. `DB_LIST_IN_COLUMN` matches more list-like names.
- `COUPON_REUSE_RACE` (Node / TS): raw SQL drivers (`const { rows } = await pool.query("SELECT ... coupons ...")`, `const c = rows[0]`) count as the coupon load.
- `LLM_OUTPUT_TO_SINK`: `table[parsed.action]` (the model only picks a key of a table written in code) is not tainted; `new Anthropic()` clients are recognized under any variable name.
- `GATE_BYPASS`: `@ts-ignore` / `@ts-nocheck` followed by a reason (`-- why`, `: why`) is a documented ignore; bare ones still count. `git commit|push ... --no-verify` and `HUSKY=0` are now also found in shell scripts (`*.sh`, `*.bash`) and workflow `run:` steps.
- Taint analysis (C# and PHP) joins branches: a clean assignment in the `else` / another `case` / `catch` no longer erases taint set by a sibling branch (straight-line sanitizing still clears it). Same-file functions and methods that return request data (`getInput()`-style getters) are followed. PHP also treats arithmetic compound assignment (`+=`, ...), `settype()` and camelCase `isValid*()` checks as sanitizing.
- C# `SQL_INJ` is `high` only when the SQL text can carry outside input (request data or any parameter of a public/protected/internal method, member accesses like `f.Name` included, or a parameter of a private helper a same-file caller feeds such data); text built only from constants, literal-derived locals and provably safe values (numbers, bool, Guid, date/time, same-file enums, nullable and collections of those) is `low`. Test-data attributes (`[Theory]`, `[InlineData]`, ...) still exempt.
- `vetgate/globallimit.py` walk is bounded: skips symlinks / junctions / reparse points, visits each resolved dir once, stays under the project root, caps visited entries (20000) and time (2s); on overrun it reports no limiter. A limiter must be an actual registration call (`UseRateLimiter(`, `AddRateLimiter(`, `.use(limiter)` with a rate-limit package imported, `'throttle:...'`, `RateLimiter::for(`, `limit_req zone=`); a mention in a comment no longer counts.
- `AUTH_NO_RATE_LIMIT` stays quiet when the repo mounts a limiter for the whole app (`UseRateLimiter` / `AddRateLimiter`, `app.use(rateLimit(...))`, Laravel `throttle` middleware, nginx `limit_req`; new `vetgate/globallimit.py`, one cached walk per project root) and on render-page / view / configuration actions. `XSS_RAW_HTML` (low) no longer fires on counts and lengths written to the DOM or on server-formatted money fields in Razor views.
Recall pass on web rules (from a blind labeled set; general patterns, no per-case rules):
- Node `HARDCODED_SECRET` / `LOG_SENSITIVE_DATA`: vitest/jest setup files, `*-server` fixture files and `evaluations/` dirs count as test code; readable identifiers, env-var names, key prefixes and `test/demo/fake` values are not secrets; camelCase secret-name regex made linear (was catastrophic on long identifiers).
- `MASS_ASSIGNMENT_ROLE`: destructured / assigned request roles, `create`-style writes (minimal API, Next, Nest), `forceFill($request->all())`; a user write with no sign-up context is `low`; a role local that is allow-listed or compared is quiet.
- `ADMIN_ROUTE_NO_ROLE`: C# `[Authorize]`-only Admin controllers and `MapGroup("/admin")`, Nest controllers guarded only by a login guard, PHP admin route groups, controllers (constructor `middleware('auth')`) and Symfony `IsGranted`; policy / role arguments count as a role check.
- `AUTH_NO_RATE_LIMIT`: any handler that checks a password / reset token is a login; `UNBOUNDED_EXPORT`: download headers and `streamDownload` are exports, `stream` alone is not a bound; `IDOR_UNSCOPED_LOOKUP`: Next `{ params }` and Nest `@Param` ids, session owner scoping.
- `UNSAFE_FILE_UPLOAD`: `file_put_contents` and `formData().get()` names; `WEBSHELL_PATTERN`: a decoded variable executed on a later line.
- `MASS_ASSIGNMENT_ROLE`: `level` is no longer a role field, and a controller named after users / members is a `create` context only when the handler really writes to a user record. `EXCEPTION_DETAILS_IN_RESPONSE` (PHP): a debug-page renderer (`view('errors.debug')`) is quiet.
- `AUTH_NO_RATE_LIMIT`: files under `strategies/`, `middleware/`, `guards/` or `policies/` verify a presented token and are not login endpoints.
- `INSECURE_COOKIE` (C# options variables, CSRF cookies exempt, Laravel session config), `EXCEPTION_DETAILS_IN_RESPONSE` (Express error middleware, Nest filters, PHP dumped traces), `HARDCODED_SECRET` (prefixed names, `whsec_`, `sk-proj-`), `LOG_SENSITIVE_DATA` (camelCase secret names, Authorization header).
Web application rules (C#, Node.js / TypeScript, PHP; shared engine `vetgate/web.py`, docs/rules/web.md):
- `MASS_ASSIGNMENT_ROLE`: a sign-up handler stores a role / admin flag read from the request (high); the same in
  a profile update, or the whole body bound to the user model (medium; Eloquent `create($request->all())`: low).
- `UNSAFE_FILE_UPLOAD`: an upload saved under its client name or extension with no allow-list, in a served
  folder (high) or elsewhere (low). It yields to `PATH_TRAVERSAL` on the same function.
- `WEBSHELL_PATTERN` (high): a decoded payload executed (`eval(base64_decode(...))`, `eval(Buffer.from(...))`,
  `Assembly.Load(Convert.FromBase64String(...))`) or a request value called as a function.
- Low heuristics, shown once by the hook: `IDOR_UNSCOPED_LOOKUP` (record loaded by a route id with no owner
  filter), `ADMIN_ROUTE_NO_ROLE` (admin route behind a login only), `AUTH_NO_RATE_LIMIT` (login / reset with no
  limiter or lockout), `UNBOUNDED_EXPORT` (export of a whole table with no limit).
- `actions`: `&&` / `||` / `format()` expressions with an untrusted field are injection again; checkouts of
  `merge_commit_sha`, the head repository, `gh pr checkout` and `git fetch ... pull/` count as PR checkouts.

Agent shortcuts (C#, Node.js / TypeScript, PHP; shared engine `vetgate/agentic.py`, docs/rules/agentic.md):
- `AUTH_BYPASS_PATTERN` (security): an access check that takes input but always returns `true` (high), or auth
  skipped behind a dev-environment test / skip switch (medium).
- `BROAD_CATCH_SILENT_RETURN`: a catch-all returning a constant (low, practices). It is medium (security) inside
  an access check that returns `true` / `next()`, because the check fails open.
- `NOT_IMPLEMENTED_STUB` (low, quality), `GATE_BYPASS` (low, practices: ts-ignore, bare eslint-disable / pragma /
  phpcs, phpstan ignores, NOSONAR, vetgate-ignore, `--no-verify`), `TEST_WEAKENED` (low, practices, test files:
  skip / only / always-true / empty tests).
- Hook: a GATE_BYPASS / TEST_WEAKENED the agent just added is shown once as a `W` group with cause and fix
  (`WARN` header, non-blocking). A rule still blocking after 3 consecutive edits of the file adds one `loop:` line.
- `--strict-ignores` / `strict_ignores = true`: a vetgate-ignore without a reason suppresses nothing and is
  reported as `IGNORE_WITHOUT_REASON` (medium).
- **New pack `actions`** (`.github/workflows/*.yml`, docs/rules/actions.md): `GHA_SCRIPT_INJECTION` (high),
  `GHA_PR_TARGET_CHECKOUT` (high), `GHA_PERMISSIONS_BROAD` (medium for write-all, low with no block),
  `GHA_ACTION_UNPINNED` (low), and `GATE_BYPASS` for `continue-on-error: true`.
- `LLM_OUTPUT_TO_SINK` (security, C# / Node / PHP, `vetgate/llm.py`, only in files that import an LLM SDK): LLM
  output becomes the eval / shell / SQL text (medium) or raw HTML (low).
- `IMPORT_NOT_DECLARED` (low, Node): a package that no package.json declares, a typical hallucinated import.
- `MIGRATION_DESTRUCTIVE` (low, db pack): DROP TABLE / COLUMN, TRUNCATE, DELETE without WHERE, column type
  change. The hook now also checks `.sql` files under `Migrations/`, with only this rule (the schema rules stay in
  full scans).
- Hook: the `WARN` header now reads "Just added: review each warning below, then fix it or justify it" (it also
  covers imports and migrations).
- `vetgate stats [--json] [--resolve]`: a summary of the local findings log (no paths, nothing sent). The hook now
  labels logged findings `fixed` / `suppressed` as it goes, through resolution events in the log.
## 0.9.3
- Release pipeline: npm releases are staged by GitHub Actions through npm trusted publishing (OIDC, no token) and approved by a maintainer with 2FA. No engine changes.

## 0.9.2
- Hook output: the high and medium groups of one rule are merged into one `H/M RULE xN (aH @ ...; bM @ ...)` group when their cause and fix are identical (kept apart otherwise, e.g. `PAYMENT_WEBHOOK_UNVERIFIED`). `fix:` is never elided or cut: a too-long or `...` remediation falls back to a complete per-rule `RULE_FIX` text; `cause:` is shortened only to a complete leading clause (or a per-rule `RULE_CAUSE_SHORT`). The fixture sweep test checks every rule.
- npm launcher: PATH entries are now rejected inside the whole enclosing project (nearest `.git` / `package.json` / `pyproject.toml` / `composer.json` / `*.sln` / `*.csproj` above the cwd, not past home), and any `node_modules/.bin` at or above the cwd is always skipped (also for `VIRTUAL_ENV`; `VETGATE_BIN` still wins). Path containment compares whole segments after realpath (a `..foo` directory is no longer misread; Windows: both separators, case-insensitive).

## 0.9.1
- C# SQL_INJ: `FromSql(...)` is judged per call (interpolated string = parameterized) instead of by a file-wide `FormattableString` text match; the literal-helper exemption only applies to a bare helper call.
- **npm launcher (`npm/`, not published yet).** `npx vetgate` / `npm i -g vetgate` run the Python engine; no
  rules or detection in JavaScript. Resolution at run time: `VETGATE_BIN` (`VETGATE_HOOK_BIN`,
  `VETGATE_PRE_COMMIT_BIN`), the console script on PATH, `python -m vetgate` (`python` / `py -3` on Windows), opt-in
  `pipx run` / `uvx` pinned to the npm version (`VETGATE_NPM_EPHEMERAL=1`). Arguments, stdio, exit codes and
  signals are forwarded; a missing engine exits 127 with install instructions; a version mismatch prints one
  warning line. The current directory is untrusted: no relative / in-cwd PATH entries, `PYTHONSAFEPATH=1`
  and a `sys.path` scrub so a planted `vetgate/` or `json.py` never runs. CI job `npm-wrapper` (ubuntu +
  windows, Node 18 + 22).

## 0.9.0
Payment and pricing rules (focus `security`, C#, Node.js / TypeScript, PHP; shared engine `vetgate/payments.py`,
one units adapter per pack). See docs/rules/payments.md.
- `CLIENT_TRUSTED_PRICE` (high / medium / low): a checkout / order / payment / cart / invoice handler sends a
  monetary request field (`price`, `unit_price`, `amount`, `total`, `discount`, `fee`, `tax`...) to a payment
  provider field (Stripe `amount` / `unit_amount`, MercadoPago `unit_price` / `transaction_amount`, PayPal `value`,
  client `line_items` passed through: high) or persists it in an order (medium with a product reference, else low;
  admin / donation / top-up / refund flows low). Silenced by a catalog lookup or a comparison with a server price
  in the same function. Quantity-only input is fine.
- `PAYMENT_WEBHOOK_UNVERIFIED` (high / medium): a payment webhook / notification / IPN handler marks an order paid
  with no signature check (Stripe `constructEvent`, MercadoPago `x-signature` HMAC, PayPal verify-webhook-signature,
  HMAC + constant-time compare) and no provider fetch of the payment (high); medium when the fetch comes after the
  status write or the status is copied from the body.
- `COUPON_REUSE_RACE` (medium / low): coupon read, usage checked, then updated in a separate statement with no
  transaction, row lock, concurrency token, duplicate-key handling or conditional `UPDATE ... WHERE used = false`
  (medium); multi-use coupon counter with no per-user check (low).
- db pack: `DB_COUPON_NO_UNIQUE` (low): coupon / voucher / promo redemption table without `UNIQUE (coupon_id,
  user_id)` / `UNIQUE (code)`. The schema model now records unique column sets (`Table.uniques`).
- **Review follow-ups to 0.8.1 (deps privacy, worktree skipping).** requirements*.txt: pip option prefixes
  (`--ind`, `--extra`, `--no-i`, `--pypi-url`) and options anywhere on a line are recognised; unknown / ambiguous
  options and `-r` / `-c` URLs make the file private. Composer: only packagist.org is public; any other declared
  repository (also on github.com) is private, and a lock entry is sent only with a packagist.org
  `notification-url` (or a GitHub / GitLab / Bitbucket dist when no custom repository is declared) and no match
  with a declared repository. Worktrees: only a directory whose own `.git` file points to an existing
  `.git/worktrees/<name>` (or a bare repository's) is skipped (a folder holding worktrees is walked; each worktree is listed in
  `skipped_dirs`); unnamed worktrees are skipped inside their own main repository.
- **Calibration on 10 public repositories** (docs/calibration.md; security medium+ precision 45% -> 93%).
  False positives fixed: `sk-` key pattern inside identifiers / CSS classes (Node, C#: left boundary + digit);
  CSS / test selectors as secret values (PHP, Node); key-file paths (`%kernel.project_dir%/config/jwt/private.pem`,
  `*.key`) in CONFIG_HARDCODED_SECRET; C# SSRF on SDK services (`new SessionService().GetAsync(id)`, unless the
  argument is URL-named); serialize-only BinaryFormatter; SQL built from a same-file helper that returns only
  literals; Symfony `_`-prefixed routing attributes as request input; PHP INSECURE_RANDOM judges `shuffle($x)` by
  `$x` (a character pool still uses the function name) and ignores `$...Key = array_rand(...)`;
  COUPON_REUSE_RACE on reward points (bare "redeem" no longer marks a coupon lookup) and per-customer limit checks
  as a per-user guard; C# SELF_RECURSION on same-arity overloads and cast arguments; env symlink stubs
  (`../.env`). Misses fixed: Node taint through `||` / `??` / `&&` (juice-shop login SQLi), allowlist ternary
  (`[...].includes(x) ? x : d`) as a sanitizer, `crypto.createHmac` literal keys, PEM keys with `\r\n` escapes,
  EF `FromSql(string)` and ADO.NET `new *Command(sql, ...)` / `new *DataAdapter(sql, ...)` as raw SQL sinks,
  `passphrase` config keys.
- **Calibration decisions applied** (docs/calibration.md, follow-up). `DB_RLS_MISSING` is medium only when the
  schema already uses RLS somewhere (`ENABLE ROW LEVEL SECURITY`, `CREATE POLICY`, SQL Server security policy,
  dynamic loops) and the migration does not document the decision; a schema with no RLS at all gets one low
  finding per schema recommending RLS (first tenant table, count of the others). `DB_PLAINTEXT_SENSITIVE_COLUMN`:
  a column named exactly `password` / `passwd` / `pwd` is low (framework hash column); card / SSN and
  `*_plain` / `*_raw` passwords stay medium. C# `ASYNC_NO_TRY_CATCH` reports entry points only (controller
  actions, `[Http*]` / `[Function]`, minimal-API lambdas and method groups, `override ExecuteAsync`, event
  handlers). Vendored code is skipped below a scanned directory (`wwwroot/lib`, `wwwroot/lib_npm`,
  `lib/packages`, `vendor` (exact case), `third_party`, `thirdparty`, `*.min.js`, `*.bundle.js`; also in `--diff` /
  `--files-from` lists, never for an explicit file). On the 10 calibration repos: 12,723 -> 8,291 findings,
  medium+ 165 -> 144.
- **Post-edit hook output reworked for agents** (`vetgate/hookfmt.py`, `vetgate/hookstate.py`). Header
  `vetgate <file>: FAIL nH nM. Resolve blocking issues now.` or `PASS. No blocking fixes required.` (never asks to
  fix when nothing blocks; blocking = medium+, high+ with `min_severity = "high"`). Findings grouped per rule and
  severity with every line (`H SQL_INJ x7 @ L40, L49, ...`) and one `cause:` / `fix:` line taken from the finding's
  guard / reason (per-rule override map for reasons without an imperative fix). Low findings are shown once per
  session (Claude Code `session_id`; per repo with a 12 h TTL otherwise), keyed by baseline fingerprints so line
  shifts do not repeat them; state is a small hashed JSON per scope in `~/.vetgate/hook-state/` (`VETGATE_HOME`),
  independent of `VETGATE_NO_LOG`. Rule ids, paths and line numbers are never cut (overflow: `+N`, `+N more
  groups`); the `details:` command uses the path relative to the session cwd / repo. ~380 -> ~130 tokens on a
  controller with 7 SQL injections and 31 lows (~90 on the next edit). Internal errors print nothing
  (`VETGATE_HOOK_DEBUG=1` shows them on stderr).

## 0.8.1
Security fixes from a review of 0.8.0.
- **Hardened git calls** (`vetgate/gitsafe.py`, used by every git call: gitignore state, `--diff`, baseline / config
  root, post-edit hook, pre-commit). A scanned repository's `.git/config` could run programs through
  `core.fsmonitor` (ls-files / check-ignore / diff), filter drivers and `diff.external` / textconv (diff). Now:
  `-c core.fsmonitor=false -c core.untrackedCache=false -c core.hooksPath= -c safe.bareRepository=explicit`,
  submodules never entered, diff with `--no-ext-diff --no-textconv --ignore-submodules=all` and every configured
  filter driver emptied (through `GIT_CONFIG_COUNT`, so any driver name works), `GIT_CONFIG_NOSYSTEM=1` (the
  system line-ending keys such as Git for Windows' `core.autocrlf=true` are re-applied for diffs unless the repo or
  user sets them), `GIT_TERMINAL_PROMPT=0`. git runs only in the repository that holds the scan target; files in a
  nested repository (cloned third-party repo, submodule) use the .gitignore parser.
- **Copy directories no longer hide code by name.** `*-wt` / `wt-*` are skipped only when they are git worktrees
  (a `.git` file with `gitdir:` in the folder or an immediate child); `bin_*` and `publish` only when git ignores
  them (hardened `check-ignore`; the .gitignore parser only outside any git repository) and nothing in them is
  tracked. Otherwise they are scanned. Every skipped copy (including `.claude`, `.worktrees`, `worktrees`, unchanged) is listed in the new
  `skipped_dirs` JSON field and in one stderr line for `text` / `compact`.
- **deps: private package names are not sent to OSV.** Composer: lock entries with a `path` type / dist / source or a
  dist / source URL off packagist.org, github.com, gitlab.com, bitbucket.org; `path` repository packages;
  `composer.json` (no lock) with a private repository. requirements*.txt with a non-PyPI `--index-url` / `-i`,
  `--extra-index-url`, `--find-links` or `--no-index`, in the file or in a file it includes with `-r` / `-c`
  (the included files' packages are private too). NuGet: private sources in
  `nuget.config` with `<packageSourceMapping>` patterns, or, without a mapping, ids whose prefix matches the private
  feed / organization or a scanned project name (other private ids: use `[deps] private_packages`). pnpm: inline
  and block `resolution` with a non-public `tarball`, `type: git`, `directory:` or `commit:`. A name private in one
  manifest is never sent from another; skipped names are counted in the notes.
- **PHP validated superglobal reads:** a validator clears a read only where its result guards it (`if (valid(x))`
  body, after `if (!valid(x)) { exit; }`, `valid(x) or die`, `&&` right side, ternary true branch). A discarded or
  stored result (also `assert_valid($_GET['x']);`), the `else` of `if (valid(x))` and a non-terminating negated
  check no longer clear taint, so those reads are now flagged. Function-wide validation of plain variables is
  unchanged.

## 0.8.0
- Dependency checks for NuGet, npm, Composer and PyPI (csproj / Directory.Packages.props / packages.lock.json /
  packages.config, package-lock v1-v3 / yarn.lock / pnpm-lock.yaml / package.json, composer.lock / composer.json,
  requirements*.txt / pyproject.toml / poetry.lock / uv.lock). See docs/rules/deps.md.
  - `DEPENDENCY_VULNERABLE` (new opt-in `deps` focus, `vetgate deps`, `--offline`): known advisories from OSV.dev,
    severity from the GHSA label, dev-only one level lower, lowest fixed version, deduped across lockfiles.
    The only network check: not in `security` or `all`, never in the post-edit or pre-commit hooks
    (`VETGATE_NO_NETWORK=1` hard switch). Sends only ecosystem, name and version; 24 h cache; network errors
    become notes, never failures.
  - `[deps]` in `.vetgate.toml`: `private_packages` globs (never sent, never reported) and `ignore_advisories`
    (ids or aliases, optional `until = "YYYY-MM-DD"` expiry). npm scopes on private registries in `.npmrc` /
    `.yarnrc.yml` are skipped automatically.
  - GitHub Action: opt-in `deps: "true"` input adds the deps focus.
  - `DEPENDENCY_UNPINNED` (security, low, offline): `*` / `latest` / open `>=` versions without a lockfile,
    requirements without `==`, NuGet floating versions.
- New language-agnostic `config` pack (one engine for every stack): `CONFIG_HARDCODED_SECRET` in `appsettings*.json`,
  `web.config`, `*.config`, `.env*`, `docker-compose*.yml`, `Dockerfile` ENV/ARG, `application*.yml/.properties`,
  `local.settings.json`, `secrets.json` and `config/*.json|yml`. High for known token formats and private keys,
  medium for literal passwords / secrets / tokens, low for localhost dev defaults, publishable client keys and
  files git ignores. `.env.example` / `.sample` / `.template` report only known token formats.
- Breaking: the `dotnetconfig` pack is gone (`--lang dotnetconfig` is an alias of `config`). Secrets in
  appsettings / web.config are now `CONFIG_HARDCODED_SECRET` instead of `HARDCODED_SECRET`, medium instead of high
  for plain literals, and a real secret in `*.Development.json` is no longer low (only localhost / dev defaults are).
  Re-record baselines and update `--disable` / `vetgate-ignore` entries that named `HARDCODED_SECRET` for config files.
- Docker / compose rules (security): `DOCKER_RUNS_AS_ROOT`, `DOCKER_CURL_PIPE_SH`, `DOCKER_PRIVILEGED`,
  `DOCKER_DB_PORT_EXPOSED` (medium), `DOCKER_IMAGE_LATEST`, `DOCKER_ADD_REMOTE_URL` (low).
- Env / secret files in git: `ENV_FILE_NOT_GITIGNORED` (`.env`, `.env.local`, `local.settings.json`, `*.pfx`,
  `id_rsa`... not ignored or committed; high when they hold secrets) and `ENV_GITIGNORE_GAP` (low). Uses
  `git ls-files` / `git check-ignore`, or parses `.gitignore` files outside a repo. Full scans check every file,
  `--diff` and the pre-commit hook only the changed ones.
- Packs can route by file name (`MATCH_BY_NAME`), for files without a useful extension (`.env.local`, `Dockerfile`).
- Behaviour change: `DEEP_NESTING` and `HIGH_COMPLEXITY` moved from `--focus performance` to `--focus quality`
  (C#, Node/TS, PHP; still low; module `<lang>-quality`). `performance` keeps `NESTED_LOOP_SAME_COLLECTION`,
  `QUERY_IN_LOOP`, `LOOP_INVARIANT_WORK`, `LINEAR_LOOKUP_IN_LOOP`. Rule ids are unchanged, so baselines still match;
  a quality-only run now reports these two rules (re-record a quality-only baseline if needed).
- Behaviour change: `OVERLONG_METHOD` checks only the line count (`overlong_method_lines`, 80); branch density is
  `HIGH_COMPLEXITY`'s job. Methods flagged only for branches no longer report `OVERLONG_METHOD` (their baseline
  entries simply stop matching). `[thresholds] overlong_method_branches` is deprecated: warned and ignored.
- Default thresholds live in one module, `vetgate/thresholds.py`, read by every pack, `repo.py` and `config.py`
  (`overlong_method_lines` 80, `overlong_file_lines` 500, `max_nesting_depth` 4, `max_cyclomatic_complexity` 15,
  `grab_bag_max` 15). Docs fixed (`csharp.md` said 120 lines / 25 branches). Fix: the PHP pack ignored
  `[thresholds]` for `OVERLONG_METHOD` / `OVERLONG_FILE`.
- PHP taint: a superglobal read (`$_GET['id']`) passed to a validator (`is_numeric`, `ctype_*`, `in_array`,
  `preg_match`, `filter_var`...) is cleared only in the same function / method / closure (top-level code is its
  own scope), after the validator in source order, inside the validator's block. Before, the file-wide set only
  affected the NoSQL filter-field check; the other sinks still saw the read as tainted through `$_GET` itself.
  Now guarded reads in the same scope are quiet for every sink, and validation elsewhere never hides a read.
- Pre-commit: logic moved into the package (`vetgate/pre_commit.py`, console script `vetgate-pre-commit`), a
  `.pre-commit-hooks.yaml` hook (`id: vetgate`) for the pre-commit framework; `hooks/pre_commit.py` stays as a
  thin wrapper for existing repos. Still forces `VETGATE_NO_NETWORK=1`.
- Docs: Node `HARDCODED_SECRET`, `CORS_PERMISSIVE`, `JWT_VALIDATION_DISABLED`, `CERT_VALIDATION_DISABLED` are
  documented as high (the code already reported high, like C# and PHP; new parity test). README: SQL / DB
  migrations, config and dependencies in the stack table, honest dependency list, valid Action YAML, pre-commit
  framework snippet. Private codebase names removed from docs and comments.
- `run_fixtures.py`: false-positive targets only from `--fp-target`, `$VETGATE_FP_TARGETS` or the gitignored
  `vetgate.local.json`; prints a message when none is configured or a path is missing, and skips the step.

## 0.7.0
- DB pack (`.sql`, PostgreSQL + T-SQL): RLS missing on tenant tables (medium, blocks), excessive grants,
  plaintext secret columns, missing primary key, FK without index, nullable key columns, repeated / list columns.
  Schema is built across all migrations, so a later ALTER counts; `.sql` files inside `Migrations/` are scanned.
- New `performance` focus (C#, Node, PHP, all low): DEEP_NESTING, HIGH_COMPLEXITY, NESTED_LOOP_SAME_COLLECTION,
  QUERY_IN_LOOP, LOOP_INVARIANT_WORK, LINEAR_LOOKUP_IN_LOOP. Thresholds `max_nesting_depth` /
  `max_cyclomatic_complexity` in `.vetgate.toml`. `--focus all` includes it.

## 0.6.0
- GitHub Action (`action.yml`): scans PR diffs, uploads SARIF to code scanning, fails on medium+.
- Baseline mode: record existing findings and only gate on new ones (all languages).
- `.vetgate.toml` config: thresholds, severity overrides, disabled rules.
- PHP language pack: baseline security, debug and quality rules, incl. NOSQL_INJ, JWT_VALIDATION_DISABLED,
  CORS_PERMISSIVE, INSECURE_COOKIE, ENDPOINT_NO_AUTH, SECURITY_BYPASS_TODO, TEST_STUB_LEAK.
- `docs/rules/baseline.md`: checklist every language pack follows.

## 0.5.4
- Same as 0.5.3 (not published: PyPI rejected an invalid classifier).

## 0.5.3
- Docs: README / PyPI page describe all languages, the baseline rule set, repo-level helper checks and
  the pre-commit hook.

## 0.5.2
- Fix: ignored folders are matched relative to the scanned directory, so a repo that lives under a
  `worktrees` folder is still scanned; edited / staged files are never dropped for being in `.claude`.

## 0.5.1
- `hooks/pre_commit.py`: git pre-commit hook on staged files (blocks on medium+, lists low).
- Scans skip `.claude`, `.worktrees` and `worktrees` (agent worktrees are full repo copies).

## 0.5.0
- Repo-level helper checks on full scans with `--focus quality` (C# and Node.js): `DUPLICATE_HELPER`,
  `HELPER_GRAB_BAG`, `UNUSED_HELPER`, `REINVENTED_STDLIB`. Not run by the post-edit hook or with --diff.
- `OVERLONG_METHOD` now fires at 80 lines or 15 branch points (was 120 / 25); new `OVERLONG_FILE` (> 500 lines),
  both quality / low.
- Baseline parity (docs/rules/baseline.md): every language implements the same core rules.
- Node.js: `INSECURE_DESERIALIZATION`, `XXE`, `REGEX_INJECTION`, `ENDPOINT_NO_AUTH` (low), `TEST_STUB_LEAK`,
  `ASYNC_NO_TRY_CATCH`, `OVERLONG_METHOD`.
- C#: `CODE_INJECTION` (CSharpScript), `NOSQL_INJ` (MongoDB filters from request text), `SYNC_IO_IN_HANDLER`.
- C#: `PAID_API_UNBOUNDED` (paid API calls in loops / LINQ `Select`, no rate limit, cache or cap) and
  `SELF_RECURSION`. Razor views already get `IMG_NO_ALT`, `CLICK_NO_KEYBOARD` and `SCRIPT_NO_SRI`.

## 0.4.0
- Node.js / TypeScript pack (`.js .mjs .cjs .jsx .ts .mts .cts .tsx`): 18 security rules with request-data
  taint (Express, Fastify, Koa, Next.js, NestJS) plus debug / quality / practices rules. See docs/rules/nodejs.md.
- `PAID_API_UNBOUNDED` (medium): paid API calls (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) inside
  loops, `.map/.forEach`, `setInterval` or `useEffect` without deps, in files with no rate limit / cache / cap.
- `SELF_RECURSION` (quality, low): functions that call themselves.
- HTML / Vue / Svelte pack, plus markup checks in JSX/TSX and Razor: `IMG_NO_ALT`, `CLICK_NO_KEYBOARD`
  (practices, low) and `SCRIPT_NO_SRI` (external script/stylesheet without `integrity=`; medium over http).

## 0.3.3
- Case-log snippets drop whole PEM key blocks and unquoted high-entropy lines (fail closed).
- CLAUDE.md project guide for coding agents.

## 0.3.2
- Security hardening of the local case log: the hook prints findings before logging and logging can never
  break it; no code snippet is stored for secret-related rules or config files; snippets are redacted
  (tokens, keys, passwords, JWTs); the log file is owner-only where supported; corrupt log lines are skipped.

## 0.3.1
- `SQL_INJ` follows SQL text across same-file helpers: built in one method (or returned by a helper) and
  executed raw in another.
- Feedback loop: the post-edit hook keeps a local log (`~/.vetgate/findings.jsonl`, disable with
  `VETGATE_NO_LOG=1`). `vetgate feedback` labels each case as fixed (likely true positive) or suppressed
  (likely false positive); `--export cases.jsonl` writes a local training dataset.
- `vetgate report FILE:LINE` prepares a GitHub issue (false positive / missed issue) for you to review;
  nothing is sent automatically. Issue templates added.

## 0.3.0
- Same-file helper flow: request data is followed into private/static helpers of the same file (sinks inside
  the helper are reported) and back out of helpers that return it. Still no cross-file analysis.
- New `razor` pack (`.cshtml`, `.razor`): `XSS_RAW_HTML` for `Html.Raw` / `MarkupString`; high when the value
  comes from the request, low (review) for model/view data. Localization, JSON-encoded and sanitized values
  are ignored.
- New `dotnetconfig` pack (`appsettings*.json`, `web.config`, `app.config`): `HARDCODED_SECRET` for
  connection-string passwords, storage/service-bus account keys, provider tokens and sensitive keys.
  Placeholders, `${ENV}`, Key Vault references and empty values are ignored; `*.Development.json` and local
  databases are low.
- `vetgate-ignore` also works in Razor (`@* ... *@`) and XML (`<!-- ... -->`) comments.

## 0.2.0
- C# security: `LDAP_INJ`, `XPATH_INJ`, `REGEX_INJECTION`, `INSECURE_COOKIE`, `LOG_SENSITIVE_DATA`,
  `JWT_HTTPS_METADATA_DISABLED`, `EXCEPTION_DETAILS_IN_RESPONSE` (22 security rules total).
  The exception rule follows the catch variable under any name and locals copied from it; returning the
  stack trace / whole exception is medium, `.Message` only is low.
- C# practices: `STRING_CONCAT_IN_LOOP`, `DISPOSABLE_NOT_DISPOSED`, `COUNT_INSTEAD_OF_ANY`, `GC_COLLECT`,
  `FIRE_AND_FORGET_TASK`, `DEV_EXCEPTION_PAGE_UNGUARDED`.
- Calibrated against eShop, nopCommerce, Bitwarden server and Jellyfin.

## 0.1.0
- First public beta: C# security/debug/quality/practices focuses, diff mode, SARIF/compact output,
  inline suppressions, `vetgate-hook` for Claude Code.
