# Node.js / TypeScript and HTML rules

Taint sources: `req/request/ctx` `.query .body .params .headers .cookies ...` in Express / Fastify / Koa handlers,
Next.js route handlers, NestJS `@Body/@Query/@Param`, and `location.*` / `URLSearchParams` in the browser. Angular route data
counts too: `this.route.snapshot.queryParams/params/paramMap/queryParamMap/fragment` and the parameter of a
`route.queryParams.subscribe(...)` / `.pipe(map(...))` callback.
Propagation: locals, destructuring, template strings, string builders, same-file helpers. Guards
(`isAllowed*`, `validate*`, allowlists, `path.basename`, coercion with `Number/String/parseInt`) stop propagation.
Same-file helpers also receive taint: a helper's parameter is tainted when a caller in the file passes request data in
that position (any chain depth), so sinks inside helpers are reported. `req.file.path` / `req.files[...].path` (the
server-generated multer location) is not request data, directly or through a helper; client names such as
`req.file.originalname` stay tainted.

| Rule | Severity | Fires on |
|---|---|---|
| CMD_INJ | high / low | `exec/execSync/spawn(shell:true)` with request data (low: dynamic but untainted) |
| CODE_INJECTION | high / low | `eval`, `new Function`, `vm.run*`, string `setTimeout` |
| SQL_INJ | high / low | string-built SQL in `query/raw/execute` (tagged templates and placeholders are safe) |
| NOSQL_INJ | high | request objects passed to Mongo/Mongoose filters (Mongo files only) |
| PATH_TRAVERSAL | high | request data in `fs.*`, `sendFile`, `path.join` without basename/guard |
| REGEX_INJECTION | medium | request data compiled as a pattern: `new RegExp(x)` / `RegExp(x)` (not escaped with `escapeRegExp`) |
| REDOS | medium / low | a regex literal, `new RegExp('literal')` or a const bound to one, with nested or overlapping repeats (`(a+)+`, `(\w+\s?)*`, `(a\|a)*`, `"(?:[^"\\]+\|\\.)*"`), used in `.test/.exec/.match/.matchAll/.replace/.replaceAll/.split/.search` on request data (medium). Adjacent overlapping repeats (`.*.*`) on request data: low. Exponential pattern on a parameter of the enclosing function (caller unknown): low. Constants and locals: quiet. Detector: `vetgate/redos.py` (own AST pass; idea from CodeQL `js/redos`, `js/polynomial-redos`, `js/regex-injection`, MIT) |
| SSRF | high | request data controls the start (scheme/host) of a fetch/axios/http URL |
| OPEN_REDIRECT | medium | request data controls the start of a redirect URL |
| XSS_RAW_HTML | high / low | `res.send` of HTML, `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, Angular `DomSanitizer.bypassSecurityTrustHtml/Script/Style/Url/ResourceUrl`. For the bypass calls (same convention as `innerHTML`): high when URL / route / request data reaches the argument, low (review) for any other non-literal value, quiet for literals, literal-only constants and `DOMPurify` / `sanitize` / `escape` calls |
| PROTOTYPE_POLLUTION | medium | request keys used in `obj[key] = ...` / deep merge |
| HARDCODED_SECRET | high | provider key formats, PEM keys, DB URIs with a password, secret-looking literals assigned to secret-named keys, `jwt.sign/verify` with a literal key |
| WEAK_CRYPTO, INSECURE_RANDOM | medium | md5/sha1/des; `Math.random` for tokens/keys. WEAK_CRYPTO misuse: `createCipheriv` / `createDecipheriv` with an `-ecb` algorithm, a constant IV (string, `Buffer.alloc(n)`, `Buffer.from('lit' / [..])`, `new Uint8Array(n)`, or a never-reassigned constant holding one), `crypto.createCipher` (no IV), `authTagLength` under 12, `generateKeyPair('rsa'/'dsa', { modulusLength < 2048 })`, node-forge `generateKeyPair({ bits })`, `new NodeRSA({ b })`, `publicEncrypt` / `privateDecrypt` with `RSA_PKCS1_PADDING`, forge `'RSAES-PKCS1-V1_5'`, NodeRSA `'pkcs1'`, CryptoJS `mode.ECB` / `iv: enc.Utf8.parse('literal')`. Quiet: random / parameter / env IVs, OAEP, `privateEncrypt` (signing), default GCM tag |
| LOG_SENSITIVE_DATA | medium | tokens/passwords in log calls |
| CORS_PERMISSIVE | high | `cors({ origin: true / '*' / reflect-all, credentials: true })` |
| JWT_VALIDATION_DISABLED | high | `jwt.verify` with `algorithms: ['none']` or `ignoreExpiration: true` |
| CERT_VALIDATION_DISABLED | high / low | `rejectUnauthorized: false` (low inside a dev / config-flag `if`), `NODE_TLS_REJECT_UNAUTHORIZED = '0'` |
| INSECURE_COOKIE | medium / low | `secure: false` / `httpOnly: false` on session / auth cookies (medium). Low, inside `session()` / `cookieSession()` or `res.cookie('<auth-like name>', ...)`: `sameSite: 'none'`, `domain: '.example.com'`, `maxAge` over 30 days |
| CSRF_MISSING | low | Express file that uses cookie sessions (`session()`, `cookieSession()`, `req.session`) and has a `post/put/patch/delete` route, with no csurf / csrf-csrf / lusca / `csrf` mention, no bearer / JWT use, and no `sameSite: 'strict' / 'lax'` anywhere in the project; one finding per file |
| SECURITY_HEADER_MISSING | low | Express / Nest app that serves pages (`res.render`, `res.sendFile`, `express.static`, view engine) with no helmet / X-Frame-Options / `frame-ancestors` anywhere in the project; `https.createServer` with no HSTS anywhere in the project. JSON-only apps are quiet |
| SECURITY_HEADER_DISABLED | low | `helmet({ frameguard: false / hsts: false / noSniff: false })` (quiet inside a `NODE_ENV` / config switch; `contentSecurityPolicy: false` is not reported, a custom CSP middleware usually replaces it), `X-Frame-Options: ALLOWALL`, `removeHeader('X-Frame-Options' / 'Strict-Transport-Security')`. `xssFilter: false` is not reported: `X-XSS-Protection: 0` is the modern recommendation |
| EXCEPTION_DETAILS_IN_RESPONSE | medium / low | `err.stack` (medium) or `err.message` (low) sent to the client |
| PAID_API_UNBOUNDED | medium | paid API (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) in a loop, `.map`, `setInterval` or deps-less `useEffect`, with no rate limit / cache / cap in the file (read as code: "cache" in a comment or a string does not count) |
| CLIENT_TRUSTED_PRICE | high / medium / low | checkout / order / payment handler sending `req.body` prices to Stripe (`unit_amount`, `amount`), MercadoPago (`unit_price`, `transaction_amount`), PayPal (`value`) or passing client `line_items` through (high); persisting them with Prisma / Sequelize / Mongoose `create` (medium with a product reference, else low; donation / admin flows low). See [payments.md](payments.md) |
| PAYMENT_WEBHOOK_UNVERIFIED | high / medium | payment webhook that sets `status: 'paid'` with no `stripe.webhooks.constructEvent` / `x-signature` HMAC / PayPal verification and no provider fetch (`new Payment(client).get`, `paymentIntents.retrieve`); medium when the fetch comes after the write or the status is copied from the body |
| COUPON_REUSE_RACE | medium / low | `findUnique` + `if (coupon.used)` + a separate `update({ data: { used: true } })` (or a raw `pool.query("UPDATE coupons ...")` after a raw SELECT) with no `$transaction` / lock / conditional `updateMany({ where: { used: false } })`; low for a multi-use counter with no per-user check |
| SCRIPT_NO_SRI | low / medium | external `<script src>` / stylesheet without `integrity=` (medium over `http://`) |
| IMG_NO_ALT | low | `<img>` without `alt` (use `alt=""` for decorative images) |
| CLICK_NO_KEYBOARD | low | click handler on `div/span/li/...` with no key handler or tabindex |
| SELF_RECURSION | low | a function that calls itself (stack overflow on deep input) |
| OVERLONG_METHOD, OVERLONG_FILE | low | quality: own body over 80 lines (line count only; nested functions and JSX components excluded), file over 500 lines |
| DEEP_NESTING, HIGH_COMPLEXITY | low | quality: nesting over 4 levels, cyclomatic complexity over 15 ([performance.md](performance.md); defaults in `vetgate/thresholds.py`) |
| DEBUG_CONSOLE_OUTPUT, SECURITY_BYPASS_TODO, EMPTY_CATCH_BLOCK, SYNC_IO_IN_HANDLER, PROMISE_WITHOUT_CATCH, PROCESS_EXIT_IN_HANDLER, DEPRECATED_BUFFER_CTOR, ASYNC_PROMISE_EXECUTOR, ASYNC_FOREACH (`forEach(async ...)` with an await), FLOATING_PROMISE (a call to a function this file, or the project file it is imported from, proves async, or a parameter typed `=> Promise<T>`, left as a bare statement in an async function: no await / return / void / .catch), ERROR_MIDDLEWARE_ARITY (error handler declared `(err, req, res)`: Express needs four parameters), ERROR_MIDDLEWARE_BEFORE_ROUTES (four-parameter error handler mounted before later routes of the same app / router), ERROR_CALLBACK_IGNORED (error-first callback uses its result but never reads err), CLIENT_RELEASE_SKIPPED_ON_ERROR (`await pool.connect()` client released only outside finally / catch); EMPTY_CATCH_BLOCK also takes a body of only `return;` (not when the try only parses, e.g. `JSON.parse`) | low | debug / quality / practices |

Markup rules run on `.html .htm .vue .svelte`, `.jsx/.tsx` and Razor `.cshtml/.razor`.
Skipped: `.min.js`, `.d.ts`, bundles and files with lines over 3000 characters. Below a scanned directory, vendored
folders are skipped too: `wwwroot/lib`, `wwwroot/lib_npm`, `lib/packages`, `vendor`, `third_party`, `thirdparty`.

### Error-handling flow (r3-err, `vetgate/errflow.py`, all low, focus practices)

| Rule | What |
|---|---|
| `FINALLY_OVERRIDES_EXCEPTION` | `return` (Node, PHP) / `throw` in a finally block while an exception can be in flight (no catch, or a catch that rethrows); a throw caught by a try nested in the finally is quiet |
| `CATCH_REPORTS_SUCCESS` | also: a broad catch with no rethrow that answers exactly what the success path answers (`Ok()` / `Ok()`, `true` / `true`, same 2xx payload, same `with('success')`); quiet for duplicate / conflict catches, a reason comment, or a failure written elsewhere in the catch |
| `WORKER_LOOP_UNCAUGHT_EXCEPTION` | endless or stop-flag loop (`while (true)`, `for (;;)`, `while (!token.IsCancellationRequested)`) with awaited (C#, Node) / called (PHP) work, no try/catch inside and no break / return |
| `CATCH_RETRIES_FOREVER` | endless loop whose try leaves on success and whose catch neither throws, breaks, waits nor counts attempts |
| `CATCH_ALL_AS_CLIENT_ERROR` | broad catch around a data / remote call answered 400 / 404 / 409 / 410 / 422 with no type test and no rethrow (parse-only try blocks quiet) |
| `RESOURCE_LEAK_ON_ERROR` | transaction begun with no rollback anywhere in the function (pg `BEGIN`, unmanaged Sequelize / knex / mongoose transaction, `beginTransaction()`, ADO.NET `BeginTransaction` without using); lock / semaphore released outside finally (`WaitAsync` / `Release`, `Monitor.Enter`, `acquire` / `release`, `flock`); C# connection / stream closed explicitly outside finally / using; PHP `fopen` closed outside finally with a method call in between |
| `UNHANDLED_MISSING_RECORD` | lookup keyed by request data whose missing row becomes a 500: C# `.First` / `.Single(Async)` in an action / `Map*` lambda outside try; Node `await X.findById / findOne / findByPk / findUnique / findFirst(..)` then `x.prop` before a null check; Laravel `::find` / `->first()` then `$x->prop` before a null check |
| `SETTLED_REJECTIONS_IGNORED` | `Promise.allSettled(..)` dropped, or its result used without `.status` / `.reason` (returned / passed on whole is quiet) |
| `CATCH_LEAVES_REQUEST_HANGING` | catch in a `(req, res)` handler that does not use res / next and does not rethrow, the try responds, nothing responds after it |
| `PROMISE_REJECTION_SWALLOWED` | `.catch(() => {})` / `.catch(noop)` in server code with no reason comment on or above the line |
| `TIMER_UNHANDLED_REJECTION` | `setInterval` / cron `schedule` / `CronJob` with an async callback whose await is outside any try/catch |
| `CANCELLATION_CATCH_UNGUARDED` | catch answered with 499 with no abort / error-type check |
| `DEBUG_ERROR_DETAILS_ENABLED` | `app.use(errorhandler())` (the `errorhandler` package) not under a NODE_ENV / development check |
| `ASYNC_NO_TRY_CATCH` | also `async (req, res)` handlers defined in a controller module, when the project pins Express 4 and no file loads an async-error patch or wraps handlers (`asyncHandler(..)`, `.catch(next)`) |
