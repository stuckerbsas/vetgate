# Web application rules (C#, Node.js / TypeScript, PHP)

Focus `security`. Engine: `vetgate/web.py`, run on the same per-function units as the payment rules (see
[payments.md](payments.md) for which functions count as endpoints and which values count as request data).
Deterministic, offline, one function at a time, single file.

## Rules

| Rule | Severity | What it flags | Fix |
|---|---|---|---|
| `MASS_ASSIGNMENT_ROLE` | high / medium / low | A sign-up handler (`register`, `signup`, `createUser`...) writes a role / admin field read from the request (`role`, `roleId`, `isAdmin`, `is_staff`, `permissions`, `userType`, `accessLevel`...): high. The same in a profile / account update: medium. The whole request body bound to the user model (`User.create(req.body)`, `forceFill($request->all())`, a C# entity parameter passed to `Add` / `Update` / `CreateAsync`): medium; Eloquent `create($request->all())`: low, because `$fillable` may already protect it. | Set the role on the server; copy only allowed fields from the request. |
| `UNSAFE_FILE_UPLOAD` | high / low | An uploaded file saved under its client name or extension (`originalname`, `$_FILES[...]['name']`, `getClientOriginalName()`, `IFormFile.FileName`) with no extension allow-list in the function. High when the target is a served folder (`public`, `wwwroot`, `uploads`, `static`) or the code is `move_uploaded_file`; low (shown once by the hook) otherwise. | Allow-list extensions, save under a generated name outside the served folder. |
| `WEBSHELL_PATTERN` | high | A decoded payload executed: `eval(base64_decode(...))`, `assert(gzinflate(...))`, a decoded variable later passed to `eval`, `eval(Buffer.from(..., 'base64'))`, `new Function(atob(...))`, `Assembly.Load(Convert.FromBase64String(...))`; or a request value called as a function (`$_GET['f']($_GET['a'])`). | Remove it. If nobody on the team wrote it, treat the server as compromised. |
| `IDOR_UNSCOPED_LOOKUP` | low | A signed-in endpoint loads a record by an id from the route (`findById(req.params.id)`, `Order::find($id)`, `FindAsync(id)`) with no owner / tenant filter in the function. | Filter by the signed-in user or tenant, or check ownership after loading. |
| `ADMIN_ROUTE_NO_ROLE` | low | An admin route or controller (`/admin`, `AdminUsersController`) requires a login but no role or policy anywhere in the file. One per file. | Require an admin role or policy on the route. |
| `AUTH_NO_RATE_LIMIT` | info | A login / password-reset endpoint that checks a secret with no rate limit, throttle or lockout in the file (C#: `lockoutOnFailure: false`). One per file. The post-edit hook shows it as a one-line non-blocking hint on login / password forgot-reset endpoints only (not OTP / token), once per file per session. | Rate-limit per IP and account, or lock out after failures. |
| `UNBOUNDED_EXPORT` | low | An export / download / dump endpoint loads a whole table (`ToList()`, `find({})`, `::all()`) with no limit, page or role. | Page or cap the export; scope it to the caller or admins. |

## Quiet when

- `MASS_ASSIGNMENT_ROLE`: the route, function, class or middleware names admin (`/admin`, `requireAdmin`,
  `[Authorize(Roles = "Admin")]`, `can:`, `RolesGuard`), the handler checks the caller's own role, or the role value is
  compared / allow-listed (`in_array`, `Rule::in`, `includes`, `Enum.IsDefined`, `switch`). A role used only in a
  query filter (`where: { role: req.body.role }`, `User::where('role', ...)->get()`) is a read, not a write;
  values after `update` / `set` / `findByIdAndUpdate` still count.
- `UNSAFE_FILE_UPLOAD`: an extension or type check is visible (`allowed...`, `mimes:`, `fileFilter` in the file,
  `getimagesize`, a literal extension compared or listed: `.Equals(".ico")`, `ext !== ".png"`, `[".jpg", ...]`), a
  Laravel FormRequest parameter carries the rules, or the client name never reaches the save call (a generated
  name).
- The four low rules above are heuristics: low severity, shown once by the hook. `IDOR_UNSCOPED_LOOKUP` and
  `UNBOUNDED_EXPORT` stay quiet on admin or public routes; `AUTH_NO_RATE_LIMIT` stays quiet on form pages
  (`showLoginForm`), when a limiter package is declared (`express-rate-limit`...), on Laravel throttles /
  password broker, on ASP.NET `PasswordSignInAsync` with lockout on, and when the repo mounts a limiter globally
  (`UseRateLimiter` / `AddRateLimiter`, `app.use(rateLimit(...))`, Laravel `throttle` middleware, nginx `limit_req`;
  found by `vetgate/globallimit.py`, one cached walk of the non-test sources per project root).

## Recall notes

- `MASS_ASSIGNMENT_ROLE` also follows `const { role } = req.body`, `$role = $request->input('role')` and `forceFill($request->all())`; a write to a user record outside any sign-up / profile context is low.
- `ADMIN_ROUTE_NO_ROLE` counts a login-only guard (`[Authorize]`, `UseGuards(JwtGuard)`, `middleware('auth')`, `IsGranted('IS_AUTHENTICATED_FULLY')`) on an admin controller, `MapGroup` or route group as missing a role; a policy name or a role argument is a role check.
- `AUTH_NO_RATE_LIMIT`: a handler that compares a password, hash or reset token is a login whatever its name.
- `UNBOUNDED_EXPORT`: `content-disposition: attachment` and `streamDownload` mark an export; `stream` / `StreamDownload` alone do not bound it.
- `AUTH_NO_RATE_LIMIT` is quiet for files under `strategies/`, `middleware/`, `guards/` and `policies/` (they verify a presented token; they do not take credentials).
- `MASS_ASSIGNMENT_ROLE` does not treat `level` as a role; a controller whose name only suggests users / members counts as a create context only when the handler writes to a user record. `EXCEPTION_DETAILS_IN_RESPONSE` ignores PHP debug-page renderers (`view('errors.debug')`).

## Overlaps

A finding gives way to another rule on the same lines when that rule is at least as severe:
`UNSAFE_FILE_UPLOAD` to `PATH_TRAVERSAL`, `WEBSHELL_PATTERN` to `CODE_INJECTION` / `CMD_INJ`. A low
`CODE_INJECTION` does not hide a high `WEBSHELL_PATTERN`.

## Limits

- One function at a time: a role or file name passed to a helper in another file is not followed.
- Admin detection reads names and attributes, not the auth configuration. A limiter or role set globally
  (in startup / a router file) is not seen, so the low rules can fire on a protected app.
- `WEBSHELL_PATTERN` looks for the common decode chains; custom obfuscation is not decoded.
- `UNSAFE_FILE_UPLOAD` takes any type check at face value: a check of the client-sent MIME type
  (`$_FILES[..]['type']`) or a one-entry deny-list (`ext === ".php"`) silences it.

## Calibration

Two sets, listed in `sets.json` of the corpus folder: a fast one for each change and a full one before each
release (adds NodeGoat, dvna, bWAPP, mutillidae, Ghost, strapi, cal.com, n8n, BookStack, monica, koel,
OrchardCore, jellyfin, bitwarden, Umbraco and more).

Full set, 2026-11-30 (35 repos, about 110,000 files): every high / medium finding is a real flaw in a
deliberately vulnerable app (uploads in DVWA `low.php`, Vulnerable-Web-Application and xvwa; a role taken from
the sign-up body in vulnerable-node). The real-world apps (Ghost, strapi, cal.com, n8n, BookStack, monica, koel,
symfony/demo, Sylius, woocommerce, nopCommerce, eShop, OrchardCore, jellyfin, bitwarden, Umbraco) have 0 at
medium or above. The low heuristics report 58 hits, mostly `AUTH_NO_RATE_LIMIT` where the limiter is set
globally (now detected repo-wide, see Limits). DVWA `medium.php` trusts the client MIME type and is missed.
