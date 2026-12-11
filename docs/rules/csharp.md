# C# rules

Scope for every rule: one file. Taint is tracked per method/lambda (closures inherit their parent's taint) and
follows request data into and out of private/static helpers declared in the same file.
"Request data" means: `[From*]` string parameters, string parameters of `[Http*]` actions and of
`app.Map*` minimal-API lambdas, and `Request.Query/Form/Headers/RouteValues/Cookies/Body/Path`. Classic System.Web accessors
count too: `Request.QueryString`, `Request.Params` (`["x"]` and `.Get("x")`), `Request.ServerVariables`, `Request["x"]`,
`Request.RawUrl`, `PathInfo`, `Files`, `InputStream`, `ContentType`, `UserAgent`. Builder calls (`sb.Append(x)`, `AppendFormat`) carry the taint of what is appended into the builder. Only `ServerVariables` keys the server fixes or that are IP/number-shaped
(`REMOTE_ADDR`, `LOCAL_ADDR`, `SERVER_PORT`, `HTTPS`, `REQUEST_METHOD`, ...) are not request data; `SERVER_NAME`,
`REMOTE_HOST`, `AUTH_USER`, `LOGON_USER` and `HTTP_*` still are. A non-HTML `ContentType` silences `Response.Write`
only if it is set unconditionally before the write.
Beyond that, the engine reads the file's own type model: `this.M()`, `M()`, `Class.M()`, typed fields and local functions resolve to the right class; DTO / record / `[BindProperty]` / `[From*]` members, minimal-API, Razor Page (`OnGet*` / `OnPost*`), gRPC (`*Base` overrides), SignalR `Hub` methods, Azure Functions trigger parameters, `HttpRequest`-typed parameters and Web API 2 `ApiController` verb-prefixed methods are request sources. A field or property is tainted only when the same class assigns request-derived data to it (constructor, setter, initializer, primary constructor). Collection adds, LINQ callbacks (`Select/Where/ForEach/...`), tuple deconstruction, object initializers, `with` and positional records carry the taint; a projection that returns a clean value ends the flow. A same-file helper that validates its parameter before returning it (`return x.StartsWith(root) ? x : null`, or an early `throw`) returns a clean value.
Suppress a single finding with `// vetgate-ignore: RULE -- reason` on the line or the line above.

## Focus: security (default gate, blocks at medium+)

| Rule | Sev | Flags | Does not flag | Fix |
|---|---|---|---|---|
| `SQL_INJ` | high | `$"..."`, `+` concatenation, dynamic `StringBuilder` or locals reaching `FromSqlRaw`, `ExecuteSqlRaw(Async)`, `SqlQueryRaw`, `CommandText`, `ExecuteReader/NonQuery/Scalar` (Dapper with `--include-dapper`) | literals, constants and never-reassigned literal locals, `{0}` positional params, `FromSqlInterpolated`, `SET x = '{guidId}'` | parameters (`@p`, `SqlParameter`, `FromSqlInterpolated`) |
| `CMD_INJ` | high / medium | request data in `Process.Start` / `ProcessStartInfo` executable or arguments (high); command line built by interpolation of non-constants (medium) | constants, `ArgumentList.Add(x)` when the executable is a fixed program (flagged when `FileName` is a shell such as `sh` / `cmd` / `powershell`), values parsed to int/Guid | fixed executable + `ArgumentList` |
| `PATH_TRAVERSAL` | high | request data reaching `File.*`, `Directory.*`, `FileStream`, `FileInfo`, `StreamReader/Writer`, `PhysicalFile`. **Zip Slip**: an archive entry name (`ZipArchiveEntry.FullName`, SharpZipLib `ZipEntry.Name` / `TarEntry.Name`, SharpCompress `Key`; entry types are recognised from the declaration or from `foreach (var e in archive.Entries)`) reaching `ExtractToFile`, `File.*`, `Directory.*`, `new FileStream/FileInfo/StreamWriter` with no containment check; reported on the line where the entry name is read | `Path.GetFileName(x)`, `GetFullPath` + `StartsWith(base)` (also as an early `throw` / `return` / `continue`), `Contains("..")` / regex / allowlist guards, `entry.Name` of a `ZipArchiveEntry`, `File.Exists`, switch-to-literal mapping, Guid segments | reduce to a file name or check containment |
| `INSECURE_DESERIALIZATION` | high | `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`; `TypeNameHandling.All/Objects/Arrays/Auto`; `JavaScriptSerializer` with a type resolver; DataContract/Xml serializers with a runtime `Type.GetType(...)` (a literal type name is fine) | `TypeNameHandling.None`, System.Text.Json, compile-time types | System.Text.Json into fixed DTOs |
| `HARDCODED_SECRET` | high / low | Google/GitHub/OpenAI-style keys, PEM private keys, connection-string passwords (high); a `const` / `static readonly` string of 8+ characters (also as the fallback arm of `config ?? Const` / `cond ? configured : Const`, through fields and helpers) reaching `new HMACSHA*(key)`, `HMACSHA*.HashData(key, ..)` or `new SymmetricSecurityKey(key)` via `GetBytes` (high; not in test code). Low: key bytes written in the code (`aes.Key = new byte[]{...}`, also through locals and same-file helper parameters into `.Key =` / `CreateEncryptor` / `CreateDecryptor`), a literal password compare / setter / `CreateUser` / certificate password, a literal `name:` in `new MembershipUser(...)` (not in `[TestClass]` / `[Fact]` code or a `mock*` variable) | placeholders (`Password=required`) | Key Vault / user-secrets / env config |
| `ENDPOINT_NO_AUTH` | low | `[Http*]` actions and HTTP-trigger `[Function]`s with no `[Authorize]`/`[AllowAnonymous]` on method or class | class-level policy, non-HTTP functions, minimal APIs (policy is usually applied on the group) | declare the policy explicitly |
| `WEAK_CRYPTO` | medium | MD5/SHA1 in password/token/signature/auth contexts; DES/3DES/RC2 always. Misuse: `CipherMode.ECB` / `EncryptEcb`; a constant or zero IV (`aes.IV = new byte[16]`, literal `GetBytes("...")`, a never-filled constant field, `CreateEncryptor(key, constIv)`); `RSA.Create(n)` / `new RSACryptoServiceProvider(n)` / `rsa.KeySize = n` below 2048; RSA `Encrypt/Decrypt` with PKCS#1 v1.5 (`false`, `RSAEncryptionPadding.Pkcs1`); BouncyCastle `AeadParameters` with a tag under 96 bits; `RSAPKCS1KeyExchange*` (low) | ETag, checksum, cache key, thumbprint uses; IVs filled by `RandomNumberGenerator` / `GenerateIV` / a stream read; IV parameters; OAEP; PKCS#1 *signatures*; `#pragma warning disable CA5358` | SHA-256+, HMAC-SHA256, PBKDF2/Argon2, AES-GCM, OAEP, 2048+ bit keys |
| `SSRF` | high | request data controlling the start (scheme/host) of a URL passed to `HttpClient.*Async`, `HttpRequestMessage`, `WebClient`, `WebRequest.Create`, `BaseAddress`, RestSharp (`new RestClient(url)`, `new RestRequest(url)`, `BaseUrl =`), Flurl (`url.GetJsonAsync()`, `new FlurlClient(url)`, `.WithHeader(..)` chains on a string / `Url`); a scheme-only prefix (`"https://" + host`, `$"https://{host}/x"`) still leaves the host to the caller | request data only in path/query under a fixed origin; host allowlist / `.Host` checks | fixed base URL + host allowlist |
| `OPEN_REDIRECT` | medium / low | request data controlling the start of `Redirect*`, `Results.Redirect`, `RedirectResult` (medium); `Server.Transfer(x)` and `RedirectToPage(x)` with a request-controlled page (low: not an off-site redirect) | `LocalRedirect`, `Url.IsLocalUrl`, `StartsWith("/")`, allowlists, fixed origin + query | `LocalRedirect` / `Url.IsLocalUrl` |
| `XSS_RAW_HTML` | high | request data in `Html.Raw`, `HtmlString`, `MarkupString`, `Content(x, "text/html")`, `Response.Write(x)` / `HttpResponse.Write` / `Response.Output.Write` (served as HTML), `html.Raw(x)` on any `Html` / `html` helper, Razor-generated `WriteLiteral(x)` / `WriteLiteralTo(w, x)` (not inside `BeginWriteTagHelperAttribute`..`EndWriteTagHelperAttribute`), WebForms controls that do not encode (`Label` / `HyperLink` / `LinkButton` `.Text`, `Table` / `Calendar` `.Caption`; `Literal.Text` is medium), a request-tainted `return` in `IHtmlString.ToHtmlString()`; low: `new StringContent(x)` of request data not sent through an outbound `PostAsync` / `SendAsync`, and second-order values read back from a data reader (`reader.GetString(i)`, `reader["c"]`) | `HtmlEncode`d values (`HttpUtility`, `WebUtility`, `Server`, AntiXss `Encoder`, `HtmlEncoder.Default.Encode`), `text/plain`, a `Response.ContentType` set to a non-HTML type in the same method | `HtmlEncoder` / sanitizer |
| `XXE` | high | `DtdProcessing.Parse`, `XmlResolver = new XmlUrlResolver()`, `ProhibitDtd = false` | `DtdProcessing.Prohibit`, `XmlResolver = null` | keep defaults |
| `CERT_VALIDATION_DISABLED` | high (low behind a config flag) | certificate callbacks that always return `true`, `DangerousAcceptAnyServerCertificateValidator`; behind a config flag (`if (!options.VerifyServerCertificate)`) it stays high when that bool property is declared in the same file, defaults to the insecure value and is never assigned otherwise | callbacks with real checks (pinning, `SslPolicyErrors.None`) | validate chain or pin thumbprint |
| `JWT_VALIDATION_DISABLED` | high | (also a flag held in a local: the last assignment before the use decides; same for `XXE` modes, cookie `Secure` / `HttpOnly` and certificate callbacks, including a same-file method that returns `true`) `ValidateIssuerSigningKey`, `RequireSignedTokens`, `ValidateLifetime`, `RequireExpirationTime` set to `false`; custom `SignatureValidator` | issuer/audience settings (multi-tenant setups) | keep signature + lifetime validation |
| `INSECURE_RANDOM` | medium / low | `new Random()` / `Random.Shared` in token/password/OTP/nonce/reset contexts (medium); `Membership.GeneratePassword` (low: biased alphabet) | jitter, backoff, sampling, test data | `RandomNumberGenerator` |
| `LDAP_INJ` | high / low | request data in `DirectorySearcher.Filter` / `SearchRequest` filters, `new DirectoryEntry(path)` and `DirectoryEntry.Path = ...` (high); the same sinks fed from a data reader value (low) | values passed through an escape/sanitize helper | RFC 4515 escaping |
| `XPATH_INJ` | high / low | request data building `SelectNodes` / `SelectSingleNode` / `XPathEvaluate` / `XPathExpression.Compile` expressions and `XPathNavigator.Matches` (high); a data reader value in the same sinks (low) | constant expressions | XPath variables or strict allowlist |
| `REGEX_INJECTION` | medium | request data used as a regex **pattern** (`new Regex(x)`, `Regex.IsMatch(input, x)`) | `Regex.Escape(x)`, request data as the input | `Regex.Escape` + match timeout |
| `REDOS` | medium / low | a regex with nested or overlapping repeats (`(a+)+`, `(\w+\s?)*`, `(a\|a)*`) matched against request data: `new Regex("lit")`, `Regex.IsMatch(input, "lit")`, a `static readonly Regex` field or `[GeneratedRegex]` method (medium; low when a match timeout is set). Adjacent overlapping repeats (`.*.*`) on request data: low. Exponential pattern on a method parameter (caller unknown): low. Low as well: any pattern with two or more repeats or a repeated group, matched against request data with no match timeout and no `RegexOptions.NonBacktracking` | constants and locals, `NonBacktracking`, patterns without nested repeats | match timeout (3rd ctor / 4th static argument, `matchTimeout:`), `NonBacktracking`; idea from CodeQL `cs/redos` (MIT) |
| `INSECURE_COOKIE` | medium / low | `Secure = false`, or `Secure = settings.Flag` where the bool property is declared in this file, defaults to false and is never set elsewhere; `HttpOnly = false` on auth/session/token cookies (medium). Low, on auth/session cookies only: `SameSite = SameSiteMode.None`, `Domain = ".example.com"` (leading dot), `Expires` / `MaxAge` / `ExpireTimeSpan` of 90 days or more. web.config `requireSSL="false"` / `httpOnlyCookies="false"`: see [config.md](config.md) | `HttpOnly = false` on non-auth cookies (theme, CSRF); remember-me, culture, consent cookies | `Secure = true`, `HttpOnly = true`, `SameSite = Lax` |
| `CSRF_MISSING` | low / medium | `[HttpPost/Put/Patch/Delete]` action of an MVC `Controller` with no `[ValidateAntiForgeryToken]` / `[AutoValidateAntiforgeryToken]` and no global filter anywhere in the project (low); medium when other actions of the same controller do validate | `[ApiController]`, `ControllerBase`, `[FromBody]` actions, `ActionResult<T>`, `api/` routes, bearer-token schemes, webhook / callback names, `[IgnoreAntiforgeryToken]`, manual `ValidateRequestAsync`, a global `AutoValidateAntiforgeryTokenAttribute` filter in any project file | `[AutoValidateAntiforgeryToken]` global filter |
| `SECURITY_HEADER_MISSING` | low | MVC / Razor app startup file with no X-Frame-Options / CSP `frame-ancestors` anywhere in the project; `UseHttpsRedirection()` with no HSTS anywhere in the project | API-only apps, any file that sets the header, `UseHsts`, NWebsec, a header set in web.config / nginx | `app.UseHsts()`, a header middleware |
| `SECURITY_HEADER_DISABLED` | low | `X-Frame-Options: ALLOWALL` / `ALLOW-FROM *`, `Headers.Remove("X-Frame-Options" / "Strict-Transport-Security")`, antiforgery `SuppressXFrameOptionsHeader = true` | `DENY` / `SAMEORIGIN`, removing `Server` | a framing policy |
| `LOG_SENSITIVE_DATA` | medium / low | secrets carried through locals, built strings and helpers before the log call (`var c = req.Password; log(c)`; length / hash / mask ends the flow); passwords, tokens, API keys, client secrets, connection strings passed to `ILogger`/Serilog calls; an object of an in-file type with such a member logged whole: Serilog `{@x}`, a positional record, `JsonSerializer.Serialize(x)` (also an `object` parameter whose same-file callers pass that type; a value rebuilt by a helper or `with` is not counted), also through a getter (`GetPassword()`) or a text box switched to password entry (`pw.Text` after `pw.PasswordChar = '*'`); low: personal data (`GetTelephone()`, `postcode.Text`, SSN, card number) | masked/truncated values (`key[..8]`, `Mask(...)`, hashes), names like `TokenType`, `TokenExpiry` | log an id or a masked value |
| `JWT_HTTPS_METADATA_DISABLED` | medium | `RequireHttpsMetadata = false` | inside `if (env.IsDevelopment())` | keep it on outside local dev |
| `EXCEPTION_DETAILS_IN_RESPONSE` | medium / low | a `catch` (any variable name) returning the exception to the client: `ToString()`, `StackTrace`, the whole object, or locals copied from them (medium; also text built by a same-file helper that renders its exception parameter, kept in a local or field); only `.Message` (low). Covers `Ok/BadRequest/Problem/Json/StatusCode`, `Results.*`, `ObjectResult`, anonymous objects and endpoint `return`s | exception passed to your own helper, details only inside `if (env.IsDevelopment())`, helpers that are not endpoints | log server-side, return a generic error + correlation id |
| `CLIENT_TRUSTED_PRICE` | high / medium / low | checkout / order / payment action sending a DTO price / amount / total to Stripe (`UnitAmount`, `Amount`), MercadoPago (`UnitPrice`, `TransactionAmount`) or PayPal (high), or persisting it in an order (`Total = dto.Total` + `SaveChanges`, medium with a product reference, else low; admin / donation flows low) | price reloaded from the DB (`Products.FindAsync`), compared with a server value, quantity-only input | send product ids, load prices on the server ([payments.md](payments.md)) |
| `PAYMENT_WEBHOOK_UNVERIFIED` | high / medium | payment webhook / notification / IPN action setting `Status = "paid"` / `OrderStatus.Approved` / `IsPaid = true` with no signature check and no provider fetch (high), or writing before the fetch / from the body (medium) | `EventUtility.ConstructEvent`, `x-signature` HMAC, `PaymentClient.GetAsync` first | verify the signature, fetch the payment by id |
| `COUPON_REUSE_RACE` | medium / low | coupon loaded, `IsUsed` / `UsedCount` checked, then `coupon.IsUsed = true` / `UsedCount++` + `SaveChanges` with no transaction / lock / concurrency token (medium); multi-use counter with no per-user check (low) | `UPDATE ... WHERE Id = @id AND IsUsed = 0`, `.Where(...).ExecuteUpdate`, `BeginTransaction`, `UPDLOCK`, `[ConcurrencyCheck]` / `RowVersion` | one conditional UPDATE and check the affected rows |
| `MASS_ASSIGNMENT_ROLE` | medium | reflective property write (`typeof(T).GetProperty(name)` then `SetValue(obj, v)`) where the property name comes from the request and no allow-list (`Editable.Contains(name)`, `GetCustomAttribute`, `IsDefined`) guards it; a one-field denylist does not count | fixed property names, allow-listed names | allow-list of editable fields or a dedicated update DTO |
| `CORS_PERMISSIVE` | high | `AllowCredentials()` with `AllowAnyOrigin()` or `SetIsOriginAllowed(_ => true)` | explicit `WithOrigins(...)`, any-origin without credentials | list trusted origins |

SQL_INJ severity: `high` only when the SQL text can carry outside input: HTTP request data, a text parameter (`string`, `object`, `IEnumerable<string>`...) of a public / protected / internal method (callers in other files are unseen), or a text parameter of a private method or local function that a same-file caller feeds such data. Text built only from constants, literal-derived locals and non-text values (`int`, `Guid`) is `low` (confidence 0.5). Recursion, or a part that cannot be located, counts as input (stays `high`).

## Focus: debug (low)

| Rule | Flags |
|---|---|
| `DEBUG_CONSOLE_OUTPUT` | `Console.Write(Line)`, `Debug.Write(Line)`, `Trace.Write(Line)` |
| `SECURITY_BYPASS_TODO` | `TODO/FIXME/HACK` markers in comments mentioning auth/validation/security; `skipAuth = true`, `IsAdmin = true`, `bypass*/mock* = true` |
| `TEST_STUB_LEAK` | placeholder credentials (`password = "changeme"`), inline sequential test GUIDs, `Fake*/Mock*/Stub*` classes in production code |

## Focus: quality (low)

| Rule | Flags |
|---|---|
| `ASYNC_NO_TRY_CATCH` | async entry points without a local try/catch or explicit throw: controller actions (`[Http*]`, or public non-static methods of a class named / derived from `*Controller` or marked `[ApiController]`, not `[NonAction]` / overrides), Azure Functions (`[Function]`), minimal-API handlers (`app.Map*` block lambdas and method groups), `override ExecuteAsync` (hosted services) and event handlers (`(object sender, *EventArgs e)`, `x.Event += async (s, e) => { }`). Ordinary async methods are not reported: their caller can handle the exception. Actions and minimal-API handlers are not reported when the project has a global exception handler (`UseExceptionHandler`, `IExceptionHandler`, ProblemDetails, exception filters, `*Exception*` middleware; full scans only), or when the scanned tree holds no host to register one in (no `WebApplication.CreateBuilder` / `CreateDefaultBuilder` / `UseStartup` / `Configure(IApplicationBuilder)`: a class library or a slice of an app) |
| `EMPTY_CATCH_BLOCK` | `catch { }` with no statement and no explaining comment, or only `return;` (cancellation catches and parse-only try blocks excepted) |
| `OVERLONG_METHOD` | body over `overlong_method_lines` (80) lines; line count only |
| `OVERLONG_FILE` | file over `overlong_file_lines` (500) lines |
| `SELF_RECURSION` | a method that calls itself |
| `DEEP_NESTING` | control flow nested deeper than `max_nesting_depth` (4) in one method ([performance.md](performance.md)) |
| `HIGH_COMPLEXITY` | cyclomatic complexity above `max_cyclomatic_complexity` (15) in one method |

Defaults: `vetgate/thresholds.py`, override in `.vetgate.toml` `[thresholds]`. The loop rules (`QUERY_IN_LOOP`,
`LINEAR_LOOKUP_IN_LOOP`, ...) are `--focus performance`: [performance.md](performance.md).

## Focus: practices (low)

| Rule | Flags |
|---|---|
| `ASYNC_VOID` | `async void` outside `(object sender, EventArgs e)` handlers |
| `SYNC_OVER_ASYNC` | `.GetAwaiter().GetResult()`, `.Wait()` on tasks, `.Result` on an `*Async(...)` call |
| `THREAD_SLEEP_IN_ASYNC` | `Thread.Sleep` inside async methods |
| `LOG_INTERPOLATION` | `_log.LogX($"...")` / concatenated log messages |
| `HTTPCLIENT_PER_CALL` | `new HttpClient()` inside methods (not constructors) |
| `THROW_EX_RESETS_STACK` | `throw ex;` inside the catch that declared `ex` |
| `STRING_CONCAT_IN_LOOP` | `s += ...` on a string local inside a loop |
| `DISPOSABLE_NOT_DISPOSED` | connections/streams/HttpResponseMessage/etc. in a local with no `using`, never disposed, returned or handed off |
| `COUNT_INSTEAD_OF_ANY` | `Count() > 0` / `!= 0` / `>= 1` |
| `GC_COLLECT` | `GC.Collect()` |
| `FIRE_AND_FORGET_TASK` | `Task.Run(...)` as a statement or `_ = Task.Run(...)` |
| `DEV_EXCEPTION_PAGE_UNGUARDED` | `UseDeveloperExceptionPage()` outside `if (env.IsDevelopment())` |
| `EXCEPTION_HANDLER_AFTER_ENDPOINTS` | `UseExceptionHandler` / `UseDeveloperExceptionPage` / `UseMiddleware<*Error*/*Exception*>` registered on the same app after `MapControllers` / `Map*` / `UseEndpoints` in the same method: middleware registered earlier runs outside it |

## Razor views (`.cshtml`, `.razor`) and WebForms pages (`.aspx`, `.ascx`, `.master`)

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `XSS_RAW_HTML` | high / low | `@Html.Raw(...)`, `(MarkupString)...`, `new MarkupString(...)`: high with request data, low (review) with model/view data | literals, server-formatted money fields (`*Price`, `*Total`, `*Tax`...), localizer / `T("...")`, `Url.*`, `Json.Serialize`, sanitize/encode calls |
| `XSS_RAW_HTML` (WebForms) | high | `<%= Request.QueryString["x"] %>`, `<%= Request %>`, `<%= Request.Form["x"].Trim() %>` | `<%: %>` (encoded), `Server.HtmlEncode(...)`, `Request.ApplicationPath`, parsed numbers |

## Config files (`appsettings*.json`, `web.config`, `app.config`)

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `CONFIG_HARDCODED_SECRET` | high / medium / low | moved to the language-agnostic config pack: see [config.md](config.md) | |

## How checks are judged (single-file taint)

- A check clears taint only for the sink class it protects: a path-prefix check clears path sinks, `IsLocalUrl` and
  relative-URL checks clear redirects, a host allow-list clears SSRF and redirects, a literal allow-list, an enum /
  Guid parse or a restrictive anchored `Regex.IsMatch` clears every sink. Encoders are per class too (an HTML
  encoder clears XSS, not a path or a command). Anything not proven stays a finding.
- A check counts only with positive proof: it marks the value it tests (never the pattern or prefix); a same-file
  validator helper must let the check decide its result; the failing branch must always leave (return / throw /
  continue / break); `Contains`-style allow-lists must be literal-built readonly / constant / never-modified
  collections; a prefix must be fixed by the code. Any later write to the value (assignment, `+=`, `out` / `ref`,
  redeclaration, deconstruction, foreach / pattern variable) cancels the check.
- Taint is position-aware inside one function: a use before the first tainted assignment is clean, a use before a
  clean rewrite is tainted, loops and closures keep the conservative reading.
- Settings objects (XML parser, TLS callback) are followed through returns and same-file helpers to a later secure
  write; the secure write must come before the first use and run on every path. A TLS callback is secure only if it
  really compares errors with `SslPolicyErrors.None`, pins a thumbprint or builds the chain.
- Sources by registration, base class or parameter type: method groups passed to `MapGet/MapPost/...`, ServiceStack
  `Service` verb methods, Nancy `Bind<T>()`, `RouteData.Values`, `Headers.ContentDisposition` / `Headers.Authorization`
  of received HTTP messages, `HttpListener` requests. HTML sinks: `new HttpResult(x, "text/html")`, `ContentResult`,
  `OutputStream.Write` with an HTML content type. Credentials: a literal reaching a secret parameter / property
  (constants, fields, defaults, tuples, helpers, concatenation) is high; one of several possible values is low.
- Sources beyond HTTP: queue / bus consumers (event handlers and pull calls), Lambda and Function payloads, WCF /
  ASMX operations, SignalR hub methods, gRPC handlers, Blazor query parameters.


## Round 4 additions

- Sources: a message pulled from an in-file queue abstraction inside a hosted worker (BackgroundService / IHostedService)
  counts as input. Parameters of public service methods count as a weak (medium) source only for JSON filter text parsed
  into a NoSQL query.
- Flow: a default applied on one path only (`if (string.IsNullOrEmpty(x)) x = "/home";`) does not clean the other path;
  a check on a variable declared inside a loop body holds for that iteration; SQL text is followed through minimal-API
  lambdas and top-level statements.
- Values (certificate callbacks, credentials): followed through switch / ternary arms, tuples, object initialisers, list
  elements, same-class helper returns and typed settings fields with literal defaults.
- `TrustServerCertificate=true` is low in installer / setup / design-time / test code (by name, attribute or path) and high
  in runtime data-access code.
- `tools/compose/` holds the composition generators (source x carrier x carrier x sink, safe twins with a control at a
  random point) used to measure miss rate per carrier pair.

## Known limits

- No cross-file flow: taint through DI services, fields or methods declared in other files is not followed.
- SQL flow across helpers is followed only within one file (max 4 hops).
- Name-based constant tracking: a local reused with the same name for dynamic text anywhere in the file is not trusted.
- Business logic, IDOR/BOLA and tenant isolation are out of scope.
- Helpers are judged by their body when it is in the file (a helper called `Escape` that returns its input escapes
  nothing; one that works on the sink class metacharacters, or checks the value so the check decides the result, is
  proof). When the body is not visible (other file, interface) the name only lowers the finding to low.
- Unsound by design: SQL built by concatenation stays a low-severity smell even after a validation; command-line
  arguments are not a source.
- Secret and randomness rules are name based (variable and member names), and the default-`Secure` cookie finding is
  only raised for options that arrive from another function.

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
| `TASK_EXCEPTION_UNOBSERVED` | `_ = FooAsync(..)` with no ContinueWith; quiet when the same-file callee is one body-wide try/catch (Task.Run stays FIRE_AND_FORGET_TASK) |
| `CANCELLATION_CATCH_UNGUARDED` | `catch (OperationCanceledException / TaskCanceledException)` with no `when (..IsCancellationRequested / RequestAborted)` and no check in the body, answered with an HTTP result; catch-all answered with 499 |
| `EXCEPTION_WRAPPED_WITHOUT_INNER` | catch that throws `new X(..)` without the caught exception as an argument and never logs it; HTTP / validation / argument / not-found translations quiet |
| `ASYNC_VOID` | also `async void` event handlers with an await (other than Task.Delay / Yield) outside any try/catch; qualified `*EventArgs` types count as event handlers |
| `DEV_EXCEPTION_PAGE_UNGUARDED` | also `UseSetting(WebHostDefaults.DetailedErrorsKey, "true")` outside an IsDevelopment check |
