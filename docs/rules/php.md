# PHP rules

Files: `.php`, `.phtml`. `vendor/` is skipped (and, below a scanned directory, `third_party/`, `thirdparty/`, `lib/packages/`). Blade templates (`.blade.php`) only get the `{!! !!}` XSS check.

## Taint model

- **Sources:** `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER['HTTP_*' | 'QUERY_STRING' |
  'REQUEST_URI' | 'PHP_SELF' | 'PATH_INFO']`, `file_get_contents('php://input')`, `getallheaders()`,
  `filter_input(INPUT_GET ...)` with no filter, WordPress `get_query_var()`.
  A **request object** is a parameter or property typed `*Request` / `*RequestInterface` / `ServerRequestInterface` /
  `WP_REST_Request` / `FormRequest`, a variable named `$request` / `$req`, `$this->request`, `Yii::$app->request`,
  `request()`, `$this->getRequest()`, `$requestStack->getCurrentRequest()`, `$this->params()` (Laminas), or a variable
  assigned from one of those. On it: Laravel `input/query/get/all/post/cookie/header/json/only/except/file/route/
  validated/validate()` (keys whose validation rule is `integer`, `numeric`, `in:`, `uuid`, `date`... are clean),
  magic properties (`$request->email`), Symfony `get()` and the `query|request|cookies|headers|attributes|files` bags,
  `getPathInfo/getContent/getPayload`, PSR-7 `getQueryParams/getParsedBody/getAttribute/getAttributes/getCookieParams/
  getHeaderLine/getUri()->getPath()/getBody()`, CodeIgniter `getGet/getPost/getVar/getGetPost/getJSON/getRawInput`
  and `$this->input->get/post()`, Laminas `getQuery/getPost/params()->fromQuery|fromPost|fromRoute`, Yii2
  `get/post/getQueryParam/getBodyParam`, WordPress `get_param/get_params/get_json_params/get_body/get_query_params`
  and `$request['x']`, plus `Request::input()` facades. Routing attributes (`attributes->get('_route')`) and the
  PSR-7 attributes `user`, `route`, `session`... are not sources. Message-queue bodies: `AMQPMessage->getBody()`.
  **Route parameters:** the `$args` array of a Slim / Mezzio handler, the string / untyped arguments of a closure given to
  `Route::get()` / `$app->get()`, the string / untyped arguments of a public action of a class that extends a
  `*Controller`, and parameters tagged `#[MapQueryString]` / `#[MapRequestPayload]`.
- **Propagation:** assignments in source order (a later clean assignment kills the whole path), `.`, `??`, `?:`,
  ternaries, `match`, interpolated strings, heredocs, and string builders (`sprintf` / `vsprintf` where only the
  non-numeric conversions carry the value, `implode`, `trim`, `base64_decode`, `json_decode`, `explode`...).
  Values are tracked **by path**: `$a`, `$a['k']`, `$o->f`, `$this->f`, `$a['k'][]`. Writing a path replaces what was
  below it, so `$a['k'] = (int) $a['k']` cleans one key. Arrays and objects are built from literals, `new`, `compact`,
  `array_merge`, `+`, `array_push`, `$a[] =`; read back by key, `list()` / `[...] =` destructuring (keyed and
  positional), `foreach`, `current/end/array_pop`, `extract`.
- **Same-file calls:** a function / method / constructor / static factory defined in the file is evaluated with the
  actual arguments (return value and writes to `$this`), so a helper that normalises its argument keeps the taint
  and a helper that escapes it does not. The callee body is also analysed with its parameters seeded from every call
  site that passes request data, so a sink inside a private helper is reported there (source: `... -> argument of
  helper()`). A class property written with request data in one method seeds `$this->x` in the other methods of the
  class (state at method exit, not mid-method); a local object only has what its own constructor / setters gave it.
  The receiver class comes from a typed parameter / property, `new`, or a static factory returning `self`.
- **Closures:** `use ($x)` captures, arrow functions see the enclosing scope, and `array_map`, `array_filter`,
  `usort`, `array_walk`, `array_reduce`, `preg_replace_callback` and collection `->map()/->each()/->filter()` give the
  callback parameters the taint of the elements; `array_map('escapeshellarg', ...)` cleans the array.
- **Killed by:** `(int)`/`(float)`/`(bool)` casts, `intval`, `htmlspecialchars`, `escapeshellarg`, `basename`,
  `json_encode`, `str_replace('..', ...)`, functions named `sanitize*/escape*/validate*/clean*/quote*`, and
  variables passed to `in_array`/`is_numeric`/`ctype_*`/`preg_match`/`filter_var`/`check*`/`valid*` in the same
  function (function-wide for variables).
- **Validated superglobal reads:** `$_GET['id']` passed to one of those validators clears later reads of the same
  key (quote style ignored) only (1) in the same scope (function / method / closure; top-level script code is its
  own scope), (2) after the validator call in source order, and (3) where the validator's **result guards** the read:
  - inside the consequence of `if (valid(x))` / `elseif (valid(x))` / `while (valid(x))`;
  - after `if (!valid(x)) { exit; }` in the same block, when the body always leaves it (`exit`, `die`, `return`,
    `throw`, `break`, `continue`), also for `!a(x) || !b(y)`, and in the `else` of `if (!valid(x))`;
  - after `valid(x) or die(...)`, `valid(x) || exit`, `valid(x) or throw ...` in the same block;
  - on the right of `valid(x) && ...`, of `!valid(x) || ...`, and in the true branch of `valid(x) ? ... : ...`;
  - after `if (valid(x)) { ... } else { exit; }`.

  Not cleared: a discarded result (`is_numeric($_GET['id']);`, also `assert_valid($_GET['id']);` or `check*()`
  that may throw: wrap it in a guard or suppress the line with a reason), a stored one (`$ok = ctype_digit(...)`), the
  `else` branch of `if (valid(x))`, the body of `if (!valid(x))`, a negated check whose body does not leave the
  block, a validator in another function, and a validator inside one branch for a sibling branch or for code
  after that branch. Plain variables keep the coarser function-wide rule above
  (fixture: `fixtures/php/validation_scope_test_fixture.php`).
- **Leading mode** (SSRF, OPEN_REDIRECT): only when request data controls the start of the URL. `$_SERVER`
  values (Host, Referer) do not count there.
- Scope: one file. A function / method / closure / top-level script is a scope; calls are followed to functions
  and methods **of the same file** only (depth 5). No cross-file taint.
- A helper in the same file that validates its parameter (`ctype_xdigit`, `in_array`, ...) counts as the validation
  for the variable the caller passes in, like a `check*()` name does.

## Security

| Rule | Severity | Flags | Safe |
|---|---|---|---|
| SQL_INJ | high | `mysqli_query`, `pg_query`, `->query/exec/prepare` on a DB-like receiver, `DB::select/statement`, `*Raw()` with request data in the SQL text | bound parameters, `?`/`:name` |
| CMD_INJ | high | `exec/system/shell_exec/passthru/popen/proc_open/pcntl_exec`, backticks, Symfony `Process::fromShellCommandline()` and `new Process($string)` | `escapeshellarg()`, argument arrays (`proc_open([...])`, `new Process([...])`) |
| CODE_INJECTION | high / medium | `eval`/`assert` with request data (high), `create_function` (medium), `preg_replace` with `/e` (medium) | constant code |
| PATH_TRAVERSAL | high | `include/require*`, `file_get_contents/fopen/readfile/unlink/file_put_contents/getimagesize/imagecreatefrom*...`, `Storage::get/download/delete`, `Storage::disk(..)->get`, `File::*`, Flysystem `read/write/delete`, `response()->download/file`, Symfony `$this->file()`, `new BinaryFileResponse` / `SplFileObject` | `basename()`, allow-list, `realpath()` + prefix check (`realpath()` alone does not clean) |
| SSRF | high | `curl_init`, `curl_setopt(CURLOPT_URL)`, `curl_setopt_array([CURLOPT_URL => ..])`, `file_get_contents('http://' . $x)` (and a url-named request value passed whole), Guzzle / Symfony HttpClient / `Http::get` / `->request()` / `new Request('GET', $url)`, `wp_remote_*`, `new SoapClient($url)` with request data leading | fixed scheme + host |
| OPEN_REDIRECT | medium | `header('Location: ' . $x)`, `redirect($x)`, `redirect()->to/away`, `Redirect::to`, `wp_redirect`, `new RedirectResponse`, `$this->redirect($x)`, `->withHeader('Location', $x)` | relative paths, `wp_safe_redirect` |
| XSS_RAW_HTML | high / medium | `echo`, `print`, `<?= ?>`, `printf`, `exit($x)`, Blade `{!! request(...) !!}` (high); `response($x)`, `new Response($x)`, `->getBody()->write($x)`, `setContent`, `wp_die` (medium: the content type is not known) | `htmlspecialchars`, `e()`, `esc_html`, `json_encode` |
| INSECURE_DESERIALIZATION | high | `unserialize()` / `maybe_unserialize()` of request data (`low` when the result is cast to int / float / bool, `intval`, `settype` or `+ 0` before any other use) | `['allowed_classes' => false]`, `json_decode` |
| LDAP_INJ | high / medium | `ldap_search/ldap_list/ldap_read` with a filter built from request data (high), or built by concatenation from a parameter of the enclosing function (medium; a bare parameter passed through is a wrapper and is not reported) | `ldap_escape($v, '', LDAP_ESCAPE_FILTER)`, constant filters |
| REGEX_INJECTION | medium | `preg_match/_all/replace/replace_callback/split/grep/filter` with a pattern built from request data | `preg_quote($x, '/')` |
| REDOS | medium / low | `preg_*` with a literal pattern (also via a same-file `const` / class constant / single-assignment local) that has nested or overlapping repeats (`(a+)+`, `(\w+\s?)*`, `(a\|a)*`), matched against request data (medium); `.*.*` style adjacent repeats (low); exponential pattern on a parameter of the enclosing function (low). Possessive quantifiers and atomic groups are treated as safe. Detector: `vetgate/redos.py` (idea from CodeQL `js/redos`, `js/polynomial-redos`, MIT) | constant / local subjects, linear patterns |
| XXE | medium | `libxml_disable_entity_loader(false)`, `LIBXML_NOENT` in the options of `loadXML` / `load` / `simplexml_load_*` / `new SimpleXMLElement` / `XMLReader`, also when the flags are built in steps (`$flags |= LIBXML_NOENT`, class constants, properties, `& ~LIBXML_NOENT` removes it) | default flags |
| HARDCODED_SECRET | high | secret-named variables, properties, constants, array keys and `define()` with a literal; provider key formats; DB URIs with a password; a literal that reaches the password / key argument of `new PDO`, `mysqli_connect`, `ldap_bind`, `ftp_login`, `hash_hmac`, `openssl_encrypt`, `JWT::encode`, `AMQPStreamConnection` through locals, constants, properties or DTOs | `getenv()`, `env()`, config reads, empty / placeholder values |
| WEAK_CRYPTO | medium | `md5`/`sha1` of a password; `hash($algo, ...)` / `hash_hmac` / `hash_pbkdf2` whose algorithm name (md5, sha1, crc32...) comes from a literal, constant, property or settings array when the data is password / secret / token / digest-like; `openssl_encrypt/decrypt` with an `-ecb` / DES / RC4 cipher, with no IV for a CBC/CTR/GCM cipher, or with a constant IV | sha256+, `password_hash`, a later settings override (`array_replace`, key write) |
| INSECURE_RANDOM | medium | `rand/mt_rand/uniqid/lcg_value/str_shuffle` assigned to token/secret/nonce/salt names | `random_bytes`, `random_int` |
| CERT_VALIDATION_DISABLED | high | `CURLOPT_SSL_VERIFYPEER/HOST` false/0, `'verify_peer' => false`, Guzzle `'verify' => false`, also when the options array is assembled elsewhere (variable, property, `$opts['verify'] = false`, `array_merge` / `array_replace` / `+` with the last writer winning) and passed to `curl_setopt(_array)`, a client constructor or `->request()` | inside an `if` on a verify/ssl/option/debug switch; the same options variable later set to `true` (checked on the AST; closures, by-reference captures and calls that could take the variable by reference keep the finding) |
| LOG_SENSITIVE_DATA | medium | `error_log`, `syslog`, `Log::*`, `$logger->*` with password / token / secret variables, and values that were built earlier: request keys named password / token / authorization / card number, `bearerToken()`, whole request bodies (`all()`, `post()`, `getParsedBody()`, `getContent()`) reaching a log call through arrays, context arrays, formatted messages, helpers and loops | ids, counts, `hash()` / `mask*()` / `redact*()`, `only([...])` without sensitive keys, `except([... 'password' ...])`, `unset` / assignment of the key, a file that installs a log processor and lists sensitive key names |
| EXCEPTION_DETAILS_IN_RESPONSE | medium / low | `getTraceAsString()/getTrace()` echoed, printed or returned in `response()->json`; `getTraceAsString`, `getFile`, `getLine`, `errorInfo`, `(string) $e` reaching a response (`echo`, `response()`, `new JsonResponse`, `->getBody()->write`, `wp_send_json`) through arrays, DTOs, formatters and shared handlers (medium); `getMessage()` alone (low) | logged only, a generic message, a branch on a debug / display flag |
| CLIENT_TRUSTED_PRICE | high / medium / low | checkout / order / payment controller sending `$request->input('amount')` / `$item['price']` to `\Stripe\PaymentIntent::create` / MercadoPago `unit_price` (high), or `Order::create(['total' => $request->total])` (medium with a product reference, else low) | `Product::findOrFail(...)` in the same method, comparison with a server price ([payments.md](payments.md)) |
| PAYMENT_WEBHOOK_UNVERIFIED | high / medium | payment webhook / notification setting `$order->status = 'approved'` / `->update(['status' => 'paid'])` with no signature check and no provider fetch (medium: fetch after the write) | `\Stripe\Webhook::constructEvent`, `hash_hmac` + `hash_equals` on `x-signature`, `(new PaymentClient())->get($id)` first |
| COUPON_REUSE_RACE | medium / low | `Coupon::where(...)->first()`, a `times_used` / `used` check, then `$coupon->times_used = ... + 1; $coupon->save()` with no transaction / `lockForUpdate` (medium); multi-use counter with no per-user check (low) | `->whereColumn('times_used', '<', 'max_uses')->increment(...)`, `DB::transaction`, `lockForUpdate()` |
| PAID_API_UNBOUNDED | medium | paid API URL or OpenAI/Anthropic SDK chain inside a loop or `array_map` callback | file with rate limit / cache / cap (a counter compared with a `$limit` / `$max*` variable counts) |
| NOSQL_INJ | high / medium | MongoDB files only: `find/findOne/updateOne/deleteMany/aggregate...` with a request array as the whole filter or tainted `$where` (high), or a request value as a filter field (medium) | `(string)` cast, constant filters |
| JWT_VALIDATION_DISABLED | high | firebase/php-jwt `JWT::decode(..., ['none'])`, `new Key($k, 'none')`; a bearer token split on `.` whose payload is decoded by hand (`json_decode(base64_decode(...))`, `JWT::jsonDecode(JWT::urlsafeB64Decode(...))`) in a class that never verifies a signature (`hash_hmac`, `hash_equals`, `openssl_verify`, `JWT::decode`, `verify`/`validate`...) | a real algorithm, a signature check in the same class |
| CORS_PERMISSIVE | high | `Access-Control-Allow-Origin: *` or reflected `HTTP_ORIGIN` (`header()`, `->header/set/withHeader`) in a file that sends `Allow-Credentials: true`; `'allowed_origins' => ['*']` with `'supports_credentials' => true` | fixed origin, allow-list check around the header, no credentials |
| INSECURE_COOKIE | medium / low | low when secure or httponly is omitted (PHP defaults); medium: `setcookie/setrawcookie/session_set_cookie_params` with `secure` false (positional or options array), `httponly` false on session/auth cookies; `'secure'/'http_only' => false` in cookie/session config; `ini_set('session.cookie_secure' / 'session.cookie_httponly', 0)`. Low: `'samesite' => 'None'` in cookie calls, `'same_site' => 'none'`, a leading-dot `'domain'` or a `'lifetime'` over 30 days (43200 minutes) in a Laravel `config/session.php` (found by path or shape), `ini_set('session.cookie_samesite', 'None')`, a leading-dot `session.cookie_domain` | flags true or omitted |
| MASS_ASSIGNMENT_ROLE | medium | `fill` / `forceFill` / `update` / `create` / `firstOrCreate` / `updateOrCreate` of a whole request array (`all()`, `except()`, a stored copy of them) on a model that this file shows to be unguarded: `$guarded = []`, a `$fillable` with is_admin / role / credit / password..., or `Model::unguard()` | `validated()`, `only([...])`, `safe()`, an explicit field array, a model with a plain `$fillable` |
| CSRF_MISSING | medium / low | Laravel `VerifyCsrfToken::$except = ['*']` or `validateCsrfTokens(except: ['*'])` (medium); `->withoutMiddleware(VerifyCsrfToken::class)` on a route (low); Blade `<form method="POST">` with no `@csrf` / `csrf_field()` / `_token` (low) | webhook paths in `$except`, SSO / webhook / OAuth routes with the middleware removed, Symfony `'csrf_protection' => false` (API forms disable it on purpose), forms with external `action`, Livewire / htmx / Alpine / ajax-component forms, forms that `@include` or use components (the token may live inside) |
| ENDPOINT_NO_AUTH | low | `Route::post/put/patch/delete`, Slim `$app->post(...)`, Symfony `#[Route(methods: ['POST'])]`, top-level `REQUEST_METHOD === 'POST'` scripts, in a file with no auth/middleware/session/token hint | any auth hint in the file |

## Sanitizers and validators the engine honours, per sink class

Facts in the taint engine carry the sink kinds they were cleared for (the value is still request data, but safe for
those kinds only). An escaper for one sink class does not protect another one. Two sets clear every kind: type narrowing
(casts to int / float / bool, `intval`, `absint`, `abs`, `count`, `strlen`, `round`, `max`, `min`, one-way hashes
`md5` / `sha1` / `crc32` / `password_hash`, `uniqid`, `date`, `bin2hex`, `gettype`, `get_class`, `isset`, `empty`) and
the validator set (`in_array`, `array_search`, `array_key_exists`, `is_numeric`, `is_int`, `ctype_*`, `preg_match` on the
subject, `filter_var` with an INT / FLOAT / BOOL / IP / MAC validator, `checkdate`, `settype`, names starting with `check` /
`valid` / `verify` / `is_valid` / `is_allowed` / `is_safe` / `assert_valid`, `=== 'literal'`, `match` / `switch` subjects).
A validator anywhere in the function clears
the checked variable or array element for the whole function; the checked value may be wrapped in `parse_url`,
`strtolower`, `trim`, `rawurldecode`, `pathinfo`, `?? ''`. A same-file helper that validates its parameter clears the
caller's argument. Early return, bool-returning and throwing guards are covered by the same rule. A same-file helper that
throws or returns a verdict but contains no recognised validator leaves the finding at **low** (`checked by guard helper`).
A same-file function is judged by its body, not its name (`cleanName()` that only trims does not clean).

| Sink class | Escapers / sanitizers honoured | Validators / controls honoured |
|---|---|---|
| SQL_INJ | `(int)` / `intval` / `absint`, `esc_sql`, `mysqli_real_escape_string`, `pg_escape_*`, `quote*`, bound parameters (`?`, `:name`, `$wpdb->prepare`, `setParameter`) | `ctype_digit`, `is_numeric`, `in_array` allow-list, helper returning the cast value or validating / throwing |
| CMD_INJ | `escapeshellarg`, `escapeshellcmd`, argument arrays (`proc_open([...])`, `new Process([...])`) | `ctype_alnum`, `in_array`, `preg_match` |
| PATH_TRAVERSAL | `basename`, `sanitize_file_name`, `(int)` | `realpath()` + prefix check, `in_array`, `ctype_*`, `preg_match` |
| SSRF / OPEN_REDIRECT | fixed scheme + host in the literal prefix, `rawurlencode`, `wp_safe_redirect`, route builders (`route()`, `generateUrl`, `url()`, `to_route`, `redirect()->intended`) | `parse_url` host compared (`in_array` strict, `===`) with an allow-list or the app's own host (`getHost()`, `APP_URL`, `home_url`), relative-only checks (starts with `/`, not `//`, not `/` + backslash), constant map lookup |
| XSS_RAW_HTML | `htmlspecialchars`, `htmlentities`, `e`, `esc_html`, `esc_attr`, `esc_url`, `esc_js`, `wp_kses*`, `json_encode` for JSON bodies, template auto-escape | `ctype_*`, `in_array`, `(int)` |
| LDAP_INJ | `ldap_escape($v, '', LDAP_ESCAPE_FILTER)` | `ctype_alnum`, `in_array`, `preg_match` |
| INSECURE_DESERIALIZATION | options with `allowed_classes => false` or a class list, reaching the call through a literal, a local variable (AST proof of the last writer) or a private property | `json_decode` instead; HMAC check of the blob is not recognised (stays) |
| REGEX_INJECTION | `preg_quote($v, '/')` | `ctype_alnum`, `in_array`, `preg_match` |
| NOSQL_INJ | `(string)` cast, `strval`, `is_string()` / `is_scalar()` / `!is_array()` (also inside a same-file helper), `new ObjectId($v)`, `(int)` | `filter_var`, `in_array`; request value used only as a scalar field value |
| MASS_ASSIGNMENT_ROLE | `validated()`, `safe()`, `only([...])`, explicit field arrays | model with `$fillable` free of privileged fields |
| LOG_SENSITIVE_DATA | `hash*`, `mask*`, `redact*`, `strlen`, `count`; stripping the key (`unset`, `except([...])`, `array_diff_key` with a sensitive key listed, assigning a placeholder to the key) | log processor + sensitive key list in the file |
| EXCEPTION_DETAILS_IN_RESPONSE | `basename`, `get_class`, a generic message, logging only | branch on a debug / display flag |

Which escaper clears which sink kind (a wrong-context use still reports):

| Escaper | Clears | Does not clear |
|---|---|---|
| `htmlspecialchars`, `htmlentities`, `e`, `esc_html`, `esc_attr`, `esc_js`, `esc_url`, `esc_url_raw`, `wp_kses*`, `sanitize_text_field`, `strip_tags`, `json_encode`, `serialize`, `urlencode`, `rawurlencode`, `http_build_query` | XSS_RAW_HTML | SQL, command, path, SSRF, redirect, regex, LDAP, deserialization |
| `escapeshellarg`, `escapeshellcmd` | CMD_INJ | everything else |
| `basename`, `sanitize_file_name` | PATH_TRAVERSAL | everything else |
| `addslashes`, `esc_sql`, `mysqli_real_escape_string`, `real_escape_string`, `pg_escape_string`, `sqlite_escape_string`, `escape` | SQL_INJ, only when the value sits between matching quotes in the concatenation, interpolation or `sprintf` format | an unquoted or numeric position, other sinks |
| `PDO::quote`, `quoteIdentifier`, `pg_escape_literal`, `pg_escape_identifier` (they return the quotes) | SQL_INJ | other sinks |
| `preg_quote` | REGEX_INJECTION | everything else |
| `ldap_escape` | LDAP_INJ filter with no flags or `LDAP_ESCAPE_FILTER` | DN-only flags, other sinks |
| `filter_var` with `FILTER_SANITIZE_SPECIAL_CHARS` / `FULL_SPECIAL_CHARS` | XSS_RAW_HTML | other sinks |
| `filter_var` with `FILTER_VALIDATE_URL` / `EMAIL` / default filter | nothing | everything |
| local-path check (starts with `/`, not `//`, not `/` + backslash), `parse_url` host against an allow-list or the own host | OPEN_REDIRECT, SSRF | the rest of the value for every other sink |
| `realpath()` + prefix check | PATH_TRAVERSAL | other sinks |
| decoders (`html_entity_decode`, `stripslashes`, `urldecode`, `base64_decode`, `json_decode`...) | remove earlier marks | |

A name that says what it protects (`escapeHtml`, `cleanSql`) clears that kind; any other sanitizer-looking unknown name
clears everything (same-file functions are judged by their body instead). The value-flow rules (XXE, TLS, hash
algorithm, hard-coded credentials, cookie options) and the leak rules (logs, exception details) use their own algebra.

### Value flow (`valueflow.py`)

Tokens (`S:<string>`, `I:<n>`, `C:<CONSTANT>`) travel through locals, class constants, property defaults, properties,
arrays and DTO constructors. `|` / `|=` union flags, `& ~X` / `&= ~X` remove one, a later key of `array_merge` /
`array_replace` / `+` overrides an earlier one, branches union, reads of the environment, configuration and function
results carry nothing. Sinks: XXE option flags, hash / cipher algorithm names, TLS verification options, literal
credentials at connection and signing calls.

### Leak rules (`leakflow.py`)

- **LOG_SENSITIVE_DATA** (medium): a secret reaches a log call (`error_log`, `syslog`, `Log::*`, `$logger->*`) through
  variables, arrays, context arrays, formatted messages, loops and same-file helpers. Sources: request keys named
  password / token / secret / api key / authorization / card number / cvv, `bearerToken()`, whole request bodies
  (`all()`, `post()`, `getContent()`, `getParsedBody()`), sensitive-named variables and properties. Safe patterns:
  removing the key (`unset`, overwriting it, `except([...])`, `Arr::except`, `array_diff_key`) or `only([...])` without
  secrets, a masked or hashed copy that is the one logged, a same-file helper that removes or masks (judged by its body),
  last-N `substr`, comparisons and counts (`$hasToken`, `strlen($token)`), a variable last assigned a literal / cast /
  hash, a file that installs a log processor plus a list of sensitive keys. An unverified helper name (`filterFields`,
  `safe*`, `strip*`) and a secret-bearing link (`$passwordResetUrl`) give **low**.
- **EXCEPTION_DETAILS_IN_RESPONSE**: `getTraceAsString`, `getFile`, `getLine`, `errorInfo`, `(string) $e` reaching a
  response through arrays, DTOs, formatters and shared handlers (medium); `getMessage()` alone (low). Safe: logged only,
  a generic message, a branch on a debug / display flag.
- **MASS_ASSIGNMENT_ROLE** (medium): a whole request array (`all()`, `except()`, a stored copy) handed to `fill`,
  `forceFill`, `update`, `create`, `firstOrCreate` or `updateOrCreate` on a model this file shows to be unguarded:
  `$guarded = []`, a `$fillable` with privileged fields (role, is_admin, credit, password), or `Model::unguard()`. Safe:
  `validated()`, `safe()`, `only([...])`, an explicit field array.
- **JWT_VALIDATION_DISABLED** (high), manual decode: a bearer token split on `.` and decoded by hand
  (`json_decode(base64_decode(...))`, `JWT::jsonDecode(JWT::urlsafeB64Decode(...))`) in a class that never verifies a
  signature (`hash_hmac`, `hash_equals`, `openssl_verify`, `JWT::decode`, `verify` / `validate` calls).
- WordPress shortcode / `the_content` callbacks that return request data are XSS_RAW_HTML sinks.

### Non-HTTP sources

Queue messages: parameters of a class marked `#[AsMessageHandler]` or implementing a Messenger handler / subscriber
interface (their properties, except `int` / `float` / `bool` ones) and `AMQPMessage` (`getBody()` and friends).
Queued jobs (a class that implements `ShouldQueue` or uses `Queueable`): constructor arguments typed `string`, `mixed`,
`array` or untyped are sources reported at **low** ("queue job argument ... data from the dispatcher"), because the file
does not show the dispatcher; when the same file passes request data to the job, that data is the source and the finding
keeps its normal severity. `int`, `bool` and model-typed arguments are not sources. Route parameters of `*Controller`
subclasses are sources only when typed `string` or untyped; `int`, `bool`, `float`, enums and model-bound parameters
are not.

## Debug / quality (low)

`DEBUG_CONSOLE_OUTPUT` (`var_dump`, `print_r`/`var_export` without `true`, `dd`, `dump`), `EMPTY_CATCH_BLOCK` (also a body of only `return;`, unless the try only parses / decodes), `DEBUG_ERROR_DETAILS_ENABLED` (Laravel `config/app.php` `'debug' => true` as a literal, `ini_set('display_errors', '1')` outside any condition), `ERROR_SUPPRESSED_CALL` (`@mail(...)`, `@file_put_contents(...)`, `@curl_exec(...)` as a bare statement: failure hidden and result discarded; cleanup calls such as `@unlink` are quiet),
`SECURITY_BYPASS_TODO` (TODO/FIXME/HACK/XXX comments about auth, validation, csrf, tls, tokens...), `TEST_STUB_LEAK`
(credential-named variables, array keys, properties or constants set to placeholders like `changeme`, `dummy`, `test`),
`SELF_RECURSION`, `OVERLONG_METHOD` (`overlong_method_lines`, 80 lines; line count only), `OVERLONG_FILE`
(500 lines), `DEEP_NESTING` (`max_nesting_depth`, 4) and `HIGH_COMPLEXITY` (`max_cyclomatic_complexity`, 15);
defaults in `vetgate/thresholds.py`. The repo-level helper checks (`DUPLICATE_HELPER`, `HELPER_GRAB_BAG`,
`UNUSED_HELPER`, `REINVENTED_STDLIB`) also cover PHP. Loop rules: [performance.md](performance.md).

## Calibration

- monicahq/monica (Laravel): 0 medium+.
- WordPress/WordPress: 5 medium+, reviewed: `rand()` for a loopback nonce and for a fallback salt, the phpass
  `md5($salt . $password)` legacy scheme, a nonce-protected admin `include WP_PLUGIN_DIR . '/' . $plugin`, and one
  JSONP callback echo whose validation is in another file (known cross-file limit).
- digininja/DVWA (intentionally vulnerable): SQL_INJ, CMD_INJ, PATH_TRAVERSAL, OPEN_REDIRECT, WEAK_CRYPTO, INSECURE_COOKIE found.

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
| `EXCEPTION_WRAPPED_WITHOUT_INNER` | catch that throws `new X(..)` without `$e` as previous and never logs `$e`; HTTP / validation translations quiet |
| `DEBUG_ERROR_DETAILS_ENABLED` | also `'debug' => env('APP_DEBUG', true)` (environment read, but on by default) |
| `EXCEPTION_DETAILS_IN_RESPONSE` | quiet when every exception-method read in the catch is under a debug check and only the payload is sent outside it |
