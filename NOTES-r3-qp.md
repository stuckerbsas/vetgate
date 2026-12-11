# r3-qp: code-quality (calidad) and performance detection

Branch `r3-qp`, base 856ce04. Only description of the problems: `wt-r3-specs/calidad.md` (13 kinds) and
`performance.md` (11 kinds). Scorer predicate (score_mini.py mapping only):

- performance: module `*-performance` or rule matches `N_PLUS|PERF|IN_LOOP|SYNC_IO|UNBOUNDED_QUERY|NO_PAGINATION|HTTPCLIENT_PER_CALL`
- calidad: module `*-quality|*-practices|*-debug` (or TEST_WEAKENED/GATE_BYPASS/DEBUG_), and the rule name must
  not match the pay or error words (`CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED`).
  Consequence: calidad kinds 7 (unawaited) and 8 (swallowed errors) are mostly error-handling rules whose honest
  names contain those words; kind 8 is not touched here (error-handling rules are out of scope).
- detection: finding of the area within +-3 lines; clean case: any finding of the area anywhere = false alarm.

## Own corpus (scratch, not committed; fixtures for the new rules are committed)

Harness `qpscan.py` + `corpus_cal.py` / `corpus_perf.py` in the session scratchpad: 63 calidad problem / 33 clean,
52 performance problem / 30 clean, C# / Express / Laravel, scanned with the scorer's flags.

Baseline (856ce04): calidad 12/63 detected, FA 1/33 (HIGH_COMPLEXITY on a 17-arm switch-expression mapping);
performance 13/52 detected, FA 0/30.

## Plan per kind (new rules are low severity)

Calidad (module `*-quality` unless noted):
1. Shared mutable state -> SHARED_MUTABLE_STATE. C#: static (or singleton-looking service field) non-concurrent
   Dictionary/List/HashSet/counter written inside a method outside `lock`; Node: module-level `let` reassigned or
   module-level object/array mutated inside a request handler / middleware, `app.locals.x =` in a handler;
   PHP: `self::$x / static::$x` written in a method, `config([...])` set at runtime in a controller / middleware.
   Clean: readonly / immutable / concurrent collections, `lock`, startup-time population, res.locals, constants.
2. Resource per call -> HTTPCLIENT_PER_CALL (http clients: axios.create, new Client() Guzzle) and
   CLIENT_PER_REQUEST (PrismaClient, pg Pool, PDO, SmtpClient, MongoClient, Redis) created inside a handler /
   method (module practices). Clean: module-level / constructor / DI / factory / Http facade.
3. Cancellation -> CANCELLATION_NOT_FORWARDED: C# method with a CancellationToken parameter awaiting an EF / HttpClient
   async call that receives no token; Node handler with an AbortController whose fetch gets no `signal`.
   Clean: `CancellationToken.None` (explicit choice) or a token passed.
4. Request data unvalidated -> REQUEST_BODY_UNVALIDATED: Node `req.body` straight into create / update /
   Object.assign / spread into $set, no validation middleware or schema parse in the route; Laravel
   `$request->all()` / `->input()` into create / update / fill when the parameter is the plain Request; C#
   `SuppressModelStateInvalidFilter = true`, non-[ApiController] action persisting a bound parameter without
   ModelState, minimal-API lambda persisting a bound parameter.
5. Process exit / crash -> PROCESS_EXIT_IN_HANDLER extended to C# (`Environment.Exit` in a controller) and PHP
   (`exit` / `die` in a controller); Node STREAM_PIPE_CRASH (createReadStream(..).pipe(res) without an `error` listener
   in a handler), throw inside a Node-style callback in a handler.
6. Config in the wrong place -> ENV_READ_OUTSIDE_CONFIG: Laravel `env()` / `getenv()` outside config/; C#
   `Environment.GetEnvironmentVariable` inside a controller (not Program/Startup).
7. Unawaited: C# FIRE_AND_FORGET_TASK extended to `_ = xxxAsync(...)` discards in handlers and calls to an `...Async`
   member as a bare statement inside an async method. Node FLOATING_PROMISE exists but its name is excluded by the
   scorer: not renamed.
9. Placeholders: `return true` only body of a check-named function with a TODO -> NOT_IMPLEMENTED_STUB (quality);
   fake user literals in a controller -> TEST_STUB_LEAK (check current scope).
13. Early exit -> RESPONSE_WITHOUT_RETURN (Node: `res.status().json()/send/redirect` inside an `if` with no return
   and more response / next() after it) and LOOSE_EQUALITY (Node: `==` / `!=` against true/false/0/''/number or
   string literals or request data; `== null` allowed).
11. Clean trap: table-like switch expressions should not count for HIGH_COMPLEXITY.

Performance (module `*-performance`):
1. N+1: C# LINQ Select / Where lambdas as loop frames; Node `.map(async ...)` already a frame (check Mongoose without
   import); Laravel lazy relation access in a loop over a query result without `with()`; Blade `@foreach` with
   `$x->rel->` / `$x->rel()->` chains.
2. UNBOUNDED_QUERY: C# `_db.Set.ToListAsync()` without Take / Where in a handler; Node `Model.find({})` / `findMany`
   without take/limit, raw `SELECT ... FROM` without WHERE / LIMIT in a handler; Laravel `Model::all()`, `->get()`
   without where / limit / paginate in a controller.
3. Blocking: Node `hashSync / compareSync / pbkdf2Sync / scryptSync / execSync / spawnSync / gzipSync` in a handler
   -> SYNC_IO_IN_HANDLER (or BLOCKING_CALL_IN_HANDLER); C# `.Result` / `.Wait()` / `GetAwaiter().GetResult()` in a
   controller, BCrypt.HashPassword in an async handler; PHP `sleep()` in a controller loop.
4. LOOP_INVARIANT_WORK: C# `new JsonSerializerOptions`, `new Random`, `XmlSerializer`, `*.Create()` hashes in a loop;
   Node `new Intl.*Format`; PHP `new DateTimeZone / NumberFormatter`, file read+json_decode with constant args.
5. Quadratic: C# `.Any / .Contains / .FirstOrDefault` on a list param inside a Where/Select lambda over another
   list; Node `includes / find` on an untyped parameter inside a loop when the other parameter is the loop collection.
6. EF_TRACKED_READ: C# GET handler query materialised with tracking (no AsNoTracking / Select) and no write in the
   method; SELECT_STAR in raw SQL in handlers (Node / PHP / C#).
7. String building: `s = s + ...` form in C# loops.
8. SEQUENTIAL_AWAITS: >= 2 consecutive independent awaits of remote calls (fetch / axios / *Api / *Client /
   HttpClient) in one function.
9. UNBOUNDED_CACHE: module-level Map / object (Node), static dictionary (C#, PHP) written with variable keys and
   never evicted / size-checked; IMemoryCache.Set(key, value) with no options.
10. STATIC_NO_CACHE: `express.static(dir)` without maxAge / setHeaders.
11. RENDER_BLOCKING_SCRIPT (script with src in <head>, no defer/async/module) and IMG_NO_LAZY (img in a loop with
    no loading/width/height) in html / razor / blade.

## Result on the own corpus (after)

Corpus grew to 65 calidad problem / 44 clean and 53 performance problem / 41 clean (added minimal-clean twins,
multi-file traps: global validation middleware, controller + Blade view, sized MemoryCache; alternate label anchors
on declarations / signatures).

| | before | after |
|---|---|---|
| calidad detection | 12/63 | 61/65 |
| calidad false alarms | 1/33 | 0/44 |
| performance detection | 13/52 | 49/53 (x-a-js-cache-decl fixed after the last full run) |
| performance false alarms | 0/30 | 0/41 |

The own corpus was written by the same hand as the rules: expect much lower numbers on the held-out set.

Remaining misses (deliberately not built):
- q7 Node floating promise: FLOATING_PROMISE exists, but its name matches the error words; not renamed.
- q9 `return true` auth checks: AUTH_BYPASS_PATTERN (security) owns them; PLACEHOLDER_CHECK skips auth names.
- q9 fake user literal in a controller, q6 Node `process.env` in a handler: no precise signal.
- p3 C# `.Result`: SYNC_OVER_ASYNC already reports it (errores area by name); no twin rule.
- p6 tracking / SELECT *: EF_TRACKED_READ and SELECT_STAR were dropped: they would fire in most clean C# / SQL
  cases of the other traps (minimal-clean twins), i.e. they spend the false-alarm budget.

## Real-repo noise (focus quality,practices,performance,debug, all low; 0 medium+ added)

| target | before | after | main new rules |
|---|---|---|---|
| Kryoss API (C#) | 2886 | 3009 | LINEAR_LOOKUP_IN_LOOP +65 (Any/All/Count in loops / LINQ lambdas), UNBOUNDED_CACHE 38 (static / middleware dictionaries with no eviction), LOOP_INVARIANT_WORK 11, CANCELLATION_NOT_FORWARDED 9, FIRE_AND_FORGET_TASK +6 |
| Kryoss Portal (TS) | 421 | 420 | HIGH_COMPLEXITY -1 (table-like switch) |
| bench apps (NodeGoat, WebGoat.NET, dvcsharp, dvws, juice-shop, vulnerable-node) | 715 | 780 | STATIC_ASSETS_NO_CACHE 16, RENDER_BLOCKING_SCRIPT 11, SHARED_MUTABLE_STATE 9, IMG_NOT_LAZY 8 |

Noise fixes made from the samples: Moq / NSubstitute setups (ReturnsAsync, It.*, Arg.*) and every test path skipped by
the new rules; provider Initialize / Configure writes and non-handler static scalars no longer SHARED_MUTABLE_STATE;
First / FirstOrDefault / Where joins, per-iteration lists, predicates that never read the loop item and IQueryable
receivers dropped from the LINQ linear-lookup extension. No blanket test-path skip (scorer uses --include-tests).

Tests: full suite once = 1297 passed, 1 failed (hook fix text with `...`); fixed, then test_hook + test_r3_qp +
test_performance rerun = 35 passed; run_fixtures.py all green.

## Design notes

- Every rule needs positive evidence: request handler shape (controller / Map* lambda / (req, res) / route callback /
  Laravel controller or middleware), a token parameter, a cache-named or get-then-set dictionary, etc.
- Declaration sites are reported too for SHARED_MUTABLE_STATE and UNBOUNDED_CACHE (the problem line may be labelled on
  the field, not on the write).
- Test paths and Fake / Stub / Mock / InMemory / AllowAll classes never get PLACEHOLDER_CHECK.
- Clean-trap exemptions: lock / Interlocked / concurrent / immutable collections, constructor and module-load writes,
  lazy `if (!client) client = ...` init, CancellationToken.None or a comment explaining the missing token, [ApiController]
  automatic validation, FormRequest parameters, validation middleware on the route or mounted app-wide
  (projectfacts `js_validation_global`), pipeline() / .on('error'), config/ files, console commands, eager loading
  (with / load), result iterated before responding (UNBOUNDED_QUERY only when the rows go straight to the response).
- HIGH_COMPLEXITY: table-like switch arms / cases (key -> constant) no longer count as decisions.

## Questions for advisor

- Kind 4: REQUEST_BODY_UNVALIDATED (quality) fires on some lines MASS_ASSIGNMENT_ROLE (security) already reports. The
  concern differs (validation vs role escalation), but it is a twin on the same line. Kept; flag if unwanted.
- Kinds 7/8 and C# `.Result`: honest names contain error words, so they cannot count for calidad / performance.

## Round 4 (trap notes + Kryoss noise)

Traps (wt-r3-specs/calidad-perf-traps-r4.md), each with a problem case and a clean twin in tests/test_r3_qp.py:
- Miss 2: C# controller without [ApiController] / global validation (new fact `cs_validation_global`), POST action
  maps a complex body parameter field by field and persists it with no ModelState / manual check ->
  REQUEST_BODY_UNVALIDATED on the first persist call (and the last one when > 3 lines apart).
- Miss 4: Node `repo.updateById(id, req.body)`: store-verb-prefixed method on a repository / model / store receiver.
- Miss 5: load then filter: the only later uses of the materialised list are Where / Take / Skip / First* (C#),
  filter / slice (Node), where / filter / take / first (Laravel collection) -> UNBOUNDED_QUERY. Whole-set
  processing (loop total, sum) and small reference tables (currencies, statuses, settings ...) stay quiet.
- Miss 6: Laravel lazy relation read inside map / each / transform / filter ... callbacks counts as a loop.
- Latent: Node in-memory record store is not a cache: memoisation needs a miss check then a set in the same
  function; a set that stores an update of the record just read is a store; repository / store / model / data files
  are stores.
- Misses 1 and 3 (sync-over-async, floating promise): detection-correct, excluded by the scorer's name words. Not
  renamed, no twin rule (orchestrator decision).
- ASYNC_NO_TRY_CATCH noise on clean C# cases: error-area rule, not on this branch, left alone.

Kryoss noise fixes (general reasons):
- UNBOUNDED_CACHE (C#): long-lived fields only (static, singleton-looking, or a cache field of a cache class); cache
  shape = miss check (TryGetValue / ContainsKey, or GetOrAdd on a cache-named field) and a store in the same method;
  quiet on per-key throttles / locks / rate windows, last-seen timestamps or counters, TTL-checked entries, tests.
- LINEAR_LOOKUP_IN_LOOP (C#): `var` initialisers typed by the outermost construction (`(..ToListAsync()).ToHashSet()`,
  `new HashSet<>(.. new List<>())` are sets); declarations resolved in the enclosing method (a same-named local of
  another method is not the haystack); loops over a fixed set (literal / static readonly / const / Enum.GetValues) are
  O(k*n); predicate dedupe against the list being built in the same loop is skipped.
- CANCELLATION_NOT_FORWARDED: quiet when the method manages the token (CreateLinkedTokenSource / CancelAfter), and for
  writes (SaveChanges / ExecuteSql* / ExecuteUpdate / ExecuteDelete) when the token is forwarded elsewhere.
- FIRE_AND_FORGET_TASK: `_ =` discards of logging / audit / telemetry calls and discards inside a catch are deliberate.
- CLIENT_PER_REQUEST: a disposed (`using`) SmtpClient per message is the intended use.
- SHARED_MUTABLE_STATE / SEQUENTIAL_AWAITS: skipped in test classes ([Fact] / [Test] / [TestMethod] ...).
