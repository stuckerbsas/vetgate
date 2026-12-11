"""r3-seg: security rules and clean-trap refinements (vetgate/sec_r3.py and its call sites)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from vetgate import projectfacts as pf
from vetgate import sec_r3

ROOT = Path(__file__).resolve().parents[1]


def scan(tmp_path, files: dict) -> list[dict]:
    """Full CLI scan of a small git project (the project walk runs)."""
    (tmp_path / ".git").mkdir(exist_ok=True)
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    out = subprocess.run([sys.executable, str(ROOT / "bin" / "vg.py"), str(tmp_path), "--focus", "all",
                          "--min-severity", "low", "--no-config", "--no-baseline", "--include-tests",
                          "--format", "json", "--no-fail"], capture_output=True, text=True, encoding="utf-8")
    rep = json.loads(out.stdout)
    found = []
    for r in rep.get("results", []):
        for f in r.get("findings", []):
            f["rel"] = Path(f["file"]).resolve().relative_to(tmp_path.resolve()).as_posix()
            found.append(f)
    return found


def rules(found, rel=None):
    return {(f["rule"], f["line"]) for f in found if rel is None or f["rel"] == rel}


@pytest.fixture(autouse=True)
def _walk_on():
    pf._cache.clear()
    pf.set_scope({})
    yield
    pf._cache.clear()


# ------------------------------------------------------------------ refinements (unit)
def test_dev_gated_branches():
    cs = "if (env.IsDevelopment())\n{\n    handler.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;\n}\n"
    assert sec_r3.dev_gated(cs, 3, "csharp")
    neg = cs.replace("env.IsDevelopment()", "!env.IsDevelopment()")
    assert not sec_r3.dev_gated(neg, 3, "csharp")
    js = "if (process.env.NODE_ENV === 'development') {\n  agent = new https.Agent({ rejectUnauthorized: false });\n}\n"
    assert sec_r3.dev_gated(js, 2, "nodejs")
    js_prod = js.replace("=== 'development'", "=== 'production'")
    assert not sec_r3.dev_gated(js_prod, 2, "nodejs")
    php = "if (app()->environment('local')) {\n    $r = $r->withOptions(['verify' => false]);\n}\n"
    assert sec_r3.dev_gated(php, 2, "php")
    either = "if (isDev || allowInsecure) {\n  agent = new https.Agent({ rejectUnauthorized: false });\n}\n"
    assert not sec_r3.dev_gated(either, 2, "nodejs")


@pytest.mark.parametrize("line,quiet", [
    ('console.warn(`login failed for ${user.id} (password length ${password.length}, has=${Boolean(password)})`);', True),
    ('_logger.LogWarning("fail {Id} {Len} {Has}", user.Id, req.Password.Length, Request.Headers.ContainsKey("X-Token"));', True),
    ('console.log(`login ${email} ${password}`);', False),
    ('_logger.LogInformation("Login {Email} / {Password}", req.Email, req.Password);', False),
])
def test_log_only_derived(line, quiet):
    assert sec_r3.log_only_derived(line + "\n", 1) is quiet


def test_cs_fixed_table_sql_part():
    code = ('private static readonly Dictionary<string, string> SortColumns = new()\n{\n    ["name"] = "Name",\n'
            '    ["created"] = "CreatedAt",\n};\n'
            'var column = SortColumns.TryGetValue(sort, out var c) ? c : "Name";\n')
    assert sec_r3._cs_fixed_lookup(code, "column")
    assert not sec_r3._cs_fixed_lookup("var column = Request.Query[\"sort\"];\n", "column")


def test_php_allowlist_pick_and_validation_rules():
    code = ("$sort = in_array($request->input('sort'), self::SORTABLE, true) ? $request->input('sort') : 'created_at';\n"
            "$rows = DB::select(\"SELECT * FROM sales WHERE region = ? ORDER BY {$sort} DESC\", [$region]);\n")
    f = {"rule": "SQL_INJ", "line": 2, "severity": "high"}
    assert sec_r3.refine("php", None, code, [f]) == []
    raw = code.replace("in_array($request->input('sort'), self::SORTABLE, true) ? $request->input('sort') : 'created_at'",
                       "$request->input('sort')")
    assert sec_r3.refine("php", None, raw, [f]) == [f]
    rules_line = "        'password' => 'required|min:8|confirmed',\n"
    g = {"rule": "HARDCODED_SECRET", "line": 1}
    assert sec_r3.refine("php", None, rules_line, [g]) == []
    assert sec_r3.refine("php", None, "        'password' => 'Sup3r-S3cret!',\n", [g]) == [g]


def test_php_role_middleware_alias():
    chain = "Route::middleware(['auth:sanctum', 'admin'])->prefix('admin')->group(function () {"
    assert sec_r3._php_role_middleware(chain)
    assert not sec_r3._php_role_middleware("Route::middleware(['auth:sanctum'])->prefix('admin')->group(function () {")


# ------------------------------------------------------------------ new detections (unit)
def _rules(lang, code, path=None):
    return {f["rule"] for f in sec_r3.analyze(lang, path, code, [])}


@pytest.mark.parametrize("lang,code,rule", [
    ("nodejs", "if (user.password !== password) {\n  return res.status(401).end();\n}\n", "AUTH_PLAINTEXT_PASSWORD"),
    ("php", "if (! $user || $user->password !== $credentials['password']) {\n}\n", "AUTH_PLAINTEXT_PASSWORD"),
    ("csharp", "if (user.PasswordHash != req.Password)\n    return Unauthorized();\n", "AUTH_PLAINTEXT_PASSWORD"),
    ("nodejs", "const ok = password === 'Sup3rAdm1n!2024' || (await bcrypt.compare(password, h));\n", "AUTH_MASTER_PASSWORD"),
    ("php", "if ($user && $credentials['password'] === 'Master#Shop2024') {\n}\n", "AUTH_MASTER_PASSWORD"),
    ("php", "class OtpVerifier\n{\n    public function verify(User $user, string $code): bool\n    {\n"
            "        // TODO\n        return true;\n    }\n}\n", "AUTH_STUB_ALWAYS_TRUE"),
    ("csharp", "public class OtpVerifier\n{\n    public bool Verify(string userId, string code)\n    {\n"
               "        return true;\n    }\n}\n", "AUTH_STUB_ALWAYS_TRUE"),
    ("nodejs", "app.use((req, res, next) => {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n"
               "  res.setHeader('Access-Control-Allow-Credentials', 'true');\n  next();\n});\n", "CORS_PERMISSIVE"),
    ("csharp", 'var jwtKey = "' + "f8Kq2vX9pL4m" + "N7rT1wZ6yB3cH5jD0sGa" + '";\n', "HARDCODED_SECRET"),
    ("csharp", "var app = builder.Build();\napp.UseDeveloperExceptionPage();\napp.Run();\n", "DEV_MODE_IN_PRODUCTION"),
])
def test_detects(lang, code, rule):
    assert rule in _rules(lang, code)


@pytest.mark.parametrize("lang,code", [
    ("nodejs", "if (typeof email !== 'string' || typeof password !== 'string' || password.length < 8) {}\n"),
    ("nodejs", "const ok = await bcrypt.compare(password, user.password_hash);\n"),
    ("nodejs", "if (password !== confirmPassword) return res.status(400).end();\n"),
    ("php", "public function check(): bool\n{\n    return true;\n}\n"),  # not a code / token verifier
    ("csharp", "public bool IsHealthy()\n{\n    return true;\n}\n"),
    ("nodejs", "const allowed = ['https://a.example'];\napp.use((req, res, next) => {\n"
               "  if (allowed.includes(req.headers.origin)) res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n"
               "  res.setHeader('Access-Control-Allow-Credentials', 'true');\n  next();\n});\n"),
    ("csharp", 'const string ApiKeyHeader = "X-Api-Key-Header-Name-01";\n'),
    ("csharp", "if (app.Environment.IsDevelopment())\n{\n    app.UseDeveloperExceptionPage();\n}\n"),
])
def test_clean_twins_quiet(lang, code):
    assert not _rules(lang, code)


def test_template_raw_output():
    blade = "<p>{!! $comment->body !!}</p>\n<div>{!! $post->body_html !!}</div>\n{!! csrf_field() !!}\n"
    assert [f["line"] for f in sec_r3.template_raw_output("blade", blade)] == [1]
    ejs = "<%- include('header') %>\n<li><%- c.body %></li>\n<li><%= c.title %></li>\n<%- body %>\n"
    assert [f["line"] for f in sec_r3.template_raw_output("ejs", ejs)] == [2]


# ------------------------------------------------------------------ end to end (project walk)
def test_ignored_env_file_still_reported_low(tmp_path):
    # owner decision (r4): every file is analyzed; a git-ignored secret is reported, at low
    found = scan(tmp_path, {".gitignore": "node_modules/\n.env\n",
                            ".env": "DB_PASSWORD=Pr0d-Db-P4ss!2024\nJWT_SECRET=" + "7f3c9a1e5b2d4f8a" + "6c0e1b3d5f7a9c2e4b6d8f0a\n",
                            "package.json": '{"name": "x"}'})
    env = [f for f in found if f["rel"] == ".env"]
    assert env and all(f["severity"] == "low" for f in env)


def test_committed_env_file_reports(tmp_path):
    found = scan(tmp_path, {".gitignore": "node_modules/\n",
                            ".env": "DB_PASSWORD=Pr0d-Db-P4ss!2024\n", "package.json": '{"name": "x"}'})
    assert {f["rule"] for f in found if f["rel"] == ".env"} & {"CONFIG_HARDCODED_SECRET", "ENV_FILE_NOT_GITIGNORED"}


def test_laravel_storage_path_traversal(tmp_path):
    ctrl = ("<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\n"
            "class ExportController extends Controller\n{\n    public function show(Request $request)\n    {\n"
            "        $name = $request->query('name');\n"
            "        $content = file_get_contents(storage_path('app/exports/'.$name));\n"
            "        return response($content);\n    }\n}\n")
    found = scan(tmp_path, {"app/Http/Controllers/ExportController.php": ctrl})
    assert ("PATH_TRAVERSAL", 9) in rules(found)
    safe = ctrl.replace("$request->query('name')", "basename($request->query('name'))")
    found = scan(tmp_path, {"app/Http/Controllers/ExportController.php": safe})
    assert "PATH_TRAVERSAL" not in {f["rule"] for f in found}


EXPRESS_APP = ("const express = require('express');\nconst adminRoutes = require('./routes/admin');\n"
               "const { requireAuth } = require('./middleware/auth');\nconst app = express();\n"
               "app.use('/api/admin', MW adminRoutes);\napp.listen(3000);\n")
ADMIN_ROUTER = ("const express = require('express');\nconst router = express.Router();\n"
                "router.delete('/users/:id', async (req, res) => {\n  res.status(204).end();\n});\n"
                "module.exports = router;\n")
AUTH_MW = ("const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) {\n"
           "  try { req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }\n"
           "  catch { res.status(401).end(); }\n}\nfunction requireRole(r) { return (req, res, next) => "
           "req.user.role === r ? next() : res.status(403).end(); }\nmodule.exports = { requireAuth, requireRole };\n")


@pytest.mark.parametrize("mw,expect", [
    ("", "ENDPOINT_NO_AUTH"),
    ("requireAuth, ", "ADMIN_ROUTE_NO_ROLE"),
    ("requireAuth, requireRole('admin'), ", None),
])
def test_express_admin_mount(tmp_path, mw, expect):
    app = EXPRESS_APP.replace("MW ", mw).replace("require('./middleware/auth');",
                                                 "require('./middleware/auth');\nconst { requireRole } = require('./middleware/auth');"
                                                 if "requireRole" in mw else "require('./middleware/auth');")
    found = scan(tmp_path, {"src/app.js": app, "src/routes/admin.js": ADMIN_ROUTER, "src/middleware/auth.js": AUTH_MW,
                            "package.json": '{"dependencies": {"express": "^4"}}'})
    got = {f["rule"] for f in found if f["rel"] == "src/app.js"} & {"ENDPOINT_NO_AUTH", "ADMIN_ROUTE_NO_ROLE"}
    assert got == ({expect} if expect else set())


def test_express_route_before_router_guard(tmp_path):
    router = ("const express = require('express');\nconst { requireAuth, requireRole } = require('../middleware/auth');\n"
              "const router = express.Router();\nrouter.post('/reset-demo', async (req, res) => res.json({}));\n"
              "router.use(requireAuth, requireRole('admin'));\nrouter.get('/users', async (req, res) => res.json([]));\n"
              "module.exports = router;\n")
    found = scan(tmp_path, {"src/routes/admin.js": router, "src/middleware/auth.js": AUTH_MW})
    assert ("ENDPOINT_NO_AUTH", 4) in rules(found, "src/routes/admin.js")


LARAVEL_ROUTES = ("<?php\nuse App\\Http\\Controllers\\Admin\\UserController;\nuse Illuminate\\Support\\Facades\\Route;\n"
                  "Route::middleware(['auth:sanctum'])->group(function () {\n"
                  "    Route::get('/orders', [UserController::class, 'index']);\n});\nTAIL\n")


@pytest.mark.parametrize("tail,line", [
    ("Route::delete('/admin/users/{user}', [UserController::class, 'destroy']);", 7),
    ("Route::prefix('admin')->group(function () {\n    Route::get('/users', [UserController::class, 'index']);\n});", 7),
    ("Route::middleware(['auth:sanctum', 'admin'])->prefix('admin')->group(function () {\n"
     "    Route::get('/users', [UserController::class, 'index']);\n});", None),
])
def test_laravel_admin_routes(tmp_path, tail, line):
    files = {"routes/api.php": LARAVEL_ROUTES.replace("TAIL", tail), "composer.json": "{}", "artisan": "",
             "app/Http/Controllers/Admin/UserController.php":
                 "<?php\nnamespace App\\Http\\Controllers\\Admin;\nclass UserController\n{\n"
                 "    public function index() { return []; }\n}\n"}
    found = scan(tmp_path, files)
    got = {f["line"] for f in found if f["rel"] == "routes/api.php" and f["rule"] in {"ENDPOINT_NO_AUTH", "ADMIN_ROUTE_NO_ROLE"}}
    assert got == ({line} if line else set())


def test_laravel_admin_group_guarded_by_controller_middleware(tmp_path):
    files = {"routes/admin.php": "<?php\nuse App\\Http\\Controllers\\Admin\\TenantController;\n"
                                 "use Illuminate\\Support\\Facades\\Route;\nRoute::prefix('admin')->group(function () {\n"
                                 "    Route::delete('/tenants/{tenant}', [TenantController::class, 'destroy']);\n});\n",
             "app/Http/Controllers/Admin/TenantController.php":
                 "<?php\nnamespace App\\Http\\Controllers\\Admin;\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n"
                 "use Illuminate\\Routing\\Controllers\\Middleware;\nclass TenantController implements HasMiddleware\n{\n"
                 "    public static function middleware(): array { return [new Middleware('auth'), "
                 "new Middleware('can:manage-tenants')]; }\n    public function destroy($t) { $t->delete(); }\n}\n"}
    found = scan(tmp_path, files)
    assert not [f for f in found if f["rel"] == "routes/admin.php" and f["rule"] == "ENDPOINT_NO_AUTH"]


def test_cs_admin_write_in_slice_reports(tmp_path):
    ctrl = ("using Microsoft.AspNetCore.Mvc;\nnamespace Saas.Controllers;\n[ApiController]\n"
            "[Route(\"api/admin/tenants\")]\npublic class TenantsController : ControllerBase\n{\n"
            "    [HttpDelete(\"{id:guid}\")]\n    public IActionResult Delete(Guid id) => NoContent();\n\n"
            "    [HttpGet]\n    public IActionResult List() => Ok();\n}\n")
    found = scan(tmp_path, {"Controllers/TenantsController.cs": ctrl})
    lines = {f["line"] for f in found if f["rule"] == "ENDPOINT_NO_AUTH"}
    assert 7 in lines and 10 not in lines
    plain = ctrl.replace("api/admin/tenants", "api/tenants").replace("TenantsController", "TenantsController")
    found = scan(tmp_path, {"Controllers/TenantsController.cs": plain})
    assert not [f for f in found if f["rule"] == "ENDPOINT_NO_AUTH"]


def test_mvc_antiforgery_sets_frame_options(tmp_path):
    program = ("var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddControllersWithViews();\n"
               "builder.Services.AddAuthentication(\"Cookies\").AddCookie();\nvar app = builder.Build();\n"
               "app.UseHsts();\napp.UseStaticFiles();\napp.UseAuthentication();\napp.UseAuthorization();\n"
               "app.MapDefaultControllerRoute();\napp.Run();\n")
    files = {"Program.cs": program, "App.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>"}
    found = scan(tmp_path, files)  # no POST form anywhere: no antiforgery token, no header
    assert [f for f in found if f["rule"] == "SECURITY_HEADER_MISSING" and "X-Frame" in str(f.get("source"))]
    files["Views/Notes/Index.cshtml"] = '<form asp-action="Create" method="post"><input name="t" /></form>\n'
    found = scan(tmp_path, files)
    assert not [f for f in found if f["rule"] == "SECURITY_HEADER_MISSING" and "X-Frame" in str(f.get("source"))]


# ------------------------------------------------------------------ r3b idioms + twins
@pytest.mark.parametrize("code,rule", [
    ("function requireAuth(req, res, next) {\n  const asUser = req.get('X-Support-User');\n  if (asUser) {\n"
     "    req.session.user = { id: Number(asUser), role: 'admin' };\n    return next();\n  }\n}\n", "AUTH_BYPASS_PATTERN"),
    ("function a(req, res, next) {\n  try {\n    req.user = jwt.verify(t, process.env.JWT_SECRET);\n  } catch (err) {\n"
     "    const payload = jwt.decode(t);\n    req.user = { id: payload.sub };\n    return next();\n  }\n}\n",
     "JWT_VALIDATION_DISABLED"),
    ("router.post('/login', async (req, res) => {\n  console.info(JSON.stringify({ evt: 'login', payload: req.body }));\n});\n",
     "LOG_SENSITIVE_DATA"),
    ("app.use(cors({ origin: (origin, cb) => cb(null, origin || true), credentials: true }));\n", "CORS_PERMISSIVE"),
])
def test_node_r3b_detects(code, rule):
    assert rule in _rules("nodejs", code)


@pytest.mark.parametrize("code", [
    "function requireAuth(req, res, next) {\n  const id = req.get('X-Request-Id');\n  if (!req.session.user) return res.status(401).end();\n}\n",
    "function a(req, res, next) {\n  try {\n    req.user = jwt.verify(t, process.env.JWT_SECRET);\n    next();\n  } catch (err) {\n"
    "    return res.status(401).json({ error: 'Invalid token' });\n  }\n}\n",
    "router.post('/login', async (req, res) => {\n  console.info(JSON.stringify({ evt: 'login', email: req.body.email }));\n});\n",
    "const allowed = ['https://a.example'];\napp.use(cors({ origin: (origin, cb) => cb(null, allowed.includes(origin)), credentials: true }));\n",
])
def test_node_r3b_clean(code):
    assert not _rules("nodejs", code)


@pytest.mark.parametrize("code,rule,quiet_code", [
    ("public function boot(): void\n{\n    config(['app.debug' => true]);\n}\n", "DEV_MODE_IN_PRODUCTION",
     "public function boot(): void\n{\n    if ($this->app->environment('local')) {\n        config(['app.debug' => true]);\n    }\n}\n"),
    ("public function store(LoginRequest $request)\n{\n    Log::channel('daily')->debug('login', $request->except('_token'));\n}\n",
     "LOG_SENSITIVE_DATA",
     "public function store(LoginRequest $request)\n{\n    Log::info('login', $request->except(['_token', 'password']));\n}\n"),
])
def test_php_r3b(code, rule, quiet_code):
    assert rule in _rules("php", code)
    assert rule not in _rules("php", quiet_code)


def test_php_cors_catch_all_pattern(tmp_path):
    cfg = ("<?php\nreturn [\n    'paths' => ['api/*'],\n    'allowed_origins' => ['https://app.example.com'],\n"
           "    'allowed_origins_patterns' => ['#^https?://.*$#'],\n    'supports_credentials' => true,\n];\n")
    p = tmp_path / "config" / "cors.php"
    p.parent.mkdir()
    assert "CORS_PERMISSIVE" in {f["rule"] for f in sec_r3.analyze("php", p, cfg, [])}
    safe = cfg.replace("'#^https?://.*$#'", "'#^https://[a-z0-9-]+\\.example\\.com$#'")
    assert "CORS_PERMISSIVE" not in {f["rule"] for f in sec_r3.analyze("php", p, safe, [])}


def test_cs_expression_bodied_stub_and_cache_key():
    assert "AUTH_STUB_ALWAYS_TRUE" in _rules("csharp", "public class LegacyPasswordVerifier\n{\n"
                                                      "    public bool Verify(string hash, string pw) => true;\n}\n")
    assert not _rules("csharp", 'var cacheKey = "products:list:v2:page1:size50";\n')


def test_blade_wrapped_and_sanitizer_package(tmp_path):
    assert [f["line"] for f in sec_r3.template_raw_output("blade", "<p>{!! nl2br($review->body) !!}</p>\n")] == [1]
    assert not sec_r3.template_raw_output("blade", "<p>{!! nl2br(e($review->body)) !!}</p>\n")
    assert not sec_r3.template_raw_output("blade", "<p>{!! Purifier::clean($post->content) !!}</p>\n")
    # a sanitizer package in the project does not clear a raw expression that does not use it
    (tmp_path / ".git").mkdir()
    (tmp_path / "composer.json").write_text('{"require": {"mews/purifier": "^3.4"}}')
    view = tmp_path / "resources" / "views" / "show.blade.php"
    view.parent.mkdir(parents=True)
    assert [f["line"] for f in sec_r3.template_raw_output("blade", "<p>{!! $post->content !!}</p>\n", [], view)] == [1]


def test_php_allowlist_only_in_same_function():
    code = ("function a($request) {\n    $sort = in_array($request->input('sort'), self::S, true) ? $request->input('sort') : 'id';\n}\n"
            "function b($request) {\n    $sort = $request->input('sort');\n"
            "    return DB::select(\"SELECT * FROM t ORDER BY {$sort}\");\n}\n")
    f = {"rule": "SQL_INJ", "line": 6, "severity": "high"}
    assert sec_r3.refine("php", None, code, [f]) == [f]


def test_log_with_whole_bag_keeps_reporting():
    line = "console.log(`login ${password.length}`, req.body);\n"
    assert not sec_r3.log_only_derived(line, 1)


def test_express_admin_mount_covered_by_global_auth(tmp_path):
    app = ("const express = require('express');\nconst adminRoutes = require('./routes/admin');\n"
           "const { requireAuth } = require('./middleware/auth');\nconst app = express();\n"
           "app.use('/api', requireAuth);\napp.use('/api/admin', adminRoutes);\napp.listen(3000);\n")
    router = ADMIN_ROUTER.replace("const router = express.Router();",
                                  "const router = express.Router();\nrouter.use((req, res, next) => "
                                  "req.user.role === 'admin' ? next() : res.status(403).end());")
    found = scan(tmp_path, {"src/app.js": app, "src/routes/admin.js": router, "src/middleware/auth.js": AUTH_MW,
                            "package.json": '{"dependencies": {"express": "^4"}}'})
    assert not [f for f in found if f["rule"] in {"ENDPOINT_NO_AUTH", "ADMIN_ROUTE_NO_ROLE"}
                and f["rel"] in {"src/app.js", "src/routes/admin.js"}]


def test_laravel_route_file_mounted_with_auth(tmp_path):
    files = {"routes/admin.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
                                 "Route::delete('/admin/users/{id}', fn ($id) => response()->noContent());\n",
             "app/Providers/RouteServiceProvider.php":
                 "<?php\nclass RouteServiceProvider\n{\n    public function boot()\n    {\n"
                 "        Route::middleware(['web', 'auth', 'admin'])->group(base_path('routes/admin.php'));\n    }\n}\n",
             "composer.json": "{}", "artisan": ""}
    found = scan(tmp_path, files)
    assert not [f for f in found if f["rel"] == "routes/admin.php" and f["rule"] == "ENDPOINT_NO_AUTH"
                and f["line"] == 3 and "outside every auth group" in str(f.get("guard"))]


def test_ejs_only_raw_output_check(tmp_path):
    found = scan(tmp_path, {"views/a.ejs": '<script src="https://cdn.example.com/x.js"></script>\n<p><%- c.body %></p>\n'})
    assert {f["rule"] for f in found if f["rel"] == "views/a.ejs"} == {"XSS_RAW_HTML"}


@pytest.mark.parametrize("provider,reported", [
    ("Route::middleware(['web', 'auth', 'admin'])->group(base_path('routes/admin.php'));", False),
    ("Route::middleware(['web'])->group(base_path('routes/admin.php'));", True),  # no auth in the chain
    ("// Route::middleware(['auth'])->group(base_path('routes/admin.php'));\n"
     "        Route::middleware('web')->group(base_path('routes/admin.php'));", True),  # commented out
    ("Route::middleware(['auth'])->group(base_path('routes/api.php'));\n"
     "        Route::middleware('web')->group(base_path('routes/admin.php'));", True),  # other file
    ("Route::middleware(['author-log'])->group(base_path('routes/admin.php'));", True),  # not an auth name
])
def test_laravel_route_file_mount_chain(tmp_path, provider, reported):
    files = {"routes/admin.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
                                 "Route::delete('/admin/users/{id}', fn ($id) => response()->noContent());\n",
             "app/Providers/RouteServiceProvider.php":
                 "<?php\nclass RouteServiceProvider\n{\n    public function boot()\n    {\n        " + provider +
                 "\n    }\n}\n", "composer.json": "{}", "artisan": ""}
    (tmp_path / ".git").mkdir()
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    assert sec_r3._php_routes_file_mounted_with_auth(tmp_path / "routes" / "admin.php") is (not reported)


@pytest.mark.parametrize("app_head,expect", [
    ("app.use('/api', requireAuth);\n", "ADMIN_ROUTE_NO_ROLE"),       # covered for login only: role still checked
    ("app.use('/api', requireAuth, requireRole('admin'));\n", None),
    ("app.use(optionalAuth);\n", "ENDPOINT_NO_AUTH"),                 # optional middleware is not a guard
    ("app.use(requestLogger);\n", "ENDPOINT_NO_AUTH"),
    ("app.use(requireAuth);\n", "ADMIN_ROUTE_NO_ROLE"),
    ("router.use(requireAuth);\n", "ENDPOINT_NO_AUTH"),               # another receiver does not cover app mounts
])
def test_express_admin_mount_coverage(tmp_path, app_head, expect):
    app = ("const express = require('express');\nconst adminRoutes = require('./routes/admin');\n"
           "const { requireAuth, requireRole, optionalAuth } = require('./middleware/auth');\n"
           "const requestLogger = require('./middleware/logger');\nconst router = express.Router();\n"
           "const app = express();\n" + app_head + "app.use('/api/admin', adminRoutes);\napp.listen(3000);\n")
    found = scan(tmp_path, {"src/app.js": app, "src/routes/admin.js": ADMIN_ROUTER, "src/middleware/auth.js": AUTH_MW,
                            "src/middleware/logger.js": "module.exports = (req, res, next) => next();\n",
                            "package.json": '{"dependencies": {"express": "^4"}}'})
    got = {f["rule"] for f in found if f["rel"] == "src/app.js"} & {"ENDPOINT_NO_AUTH", "ADMIN_ROUTE_NO_ROLE"}
    assert got == ({expect} if expect else set())


@pytest.mark.parametrize("expr,reported", [
    ("clean($comment->body)", False),
    ("Purifier::clean($comment->body)", False),
    ("Str::markdown($post->summary)", False),               # not sanitizer-looking: out of scope here
    ("clean($a->body) . '<hr>' . clean($b->body)", False),
    ("clean($comment->body) . $comment->body", True),       # sanitizer covers only part of the expression
    ("sanitizeFoo($comment->body)", True),                  # unknown name
    ("$comment->body", True),
])
def test_blade_sanitizer_must_span_expression(expr, reported):
    got = sec_r3.template_raw_output("blade", "<p>{!! " + expr + " !!}</p>\n")
    assert bool(got) is reported


@pytest.mark.parametrize("app_head,mount,expect", [
    # mounted router identifiers never count as guards, wherever they sit
    ("", "app.use('/api/admin', authRoutes, adminRoutes);\n", "ENDPOINT_NO_AUTH"),
    ("app.use('/api', authRouter);\n", "app.use('/api/admin', adminRoutes);\n", "ENDPOINT_NO_AUTH"),
    # an imported helper from an auth module that does not reject is not a guard
    ("app.use(loadUser);\n", "app.use('/api/admin', adminRoutes);\n", "ENDPOINT_NO_AUTH"),
    ("app.use(sessionInfo);\n", "app.use('/api/admin', adminRoutes);\n", "ENDPOINT_NO_AUTH"),
    # an imported function that does reject is a guard
    ("app.use(mustBeSignedIn);\n", "app.use('/api/admin', adminRoutes);\n", "ADMIN_ROUTE_NO_ROLE"),
    # a name containing 'admin' is not a role check
    ("", "app.use('/api/admin', requireAuth, adminLogger, adminRoutes);\n", "ADMIN_ROUTE_NO_ROLE"),
    ("", "app.use('/api/admin', requireAuth, requireRole('admin'), adminRoutes);\n", None),
])
def test_express_guard_resolution(tmp_path, app_head, mount, expect):
    auth = AUTH_MW + ("\nfunction loadUser(req, res, next) { req.user = req.session.user; next(); }\n"
                      "function sessionInfo(req, res, next) { res.locals.who = req.session.user; next(); }\n"
                      "function mustBeSignedIn(req, res, next) {\n  if (!req.session.user) return res.status(401).end();\n"
                      "  next();\n}\nmodule.exports.loadUser = loadUser;\nmodule.exports.sessionInfo = sessionInfo;\n"
                      "module.exports.mustBeSignedIn = mustBeSignedIn;\n")
    app = ("const express = require('express');\nconst adminRoutes = require('./routes/admin');\n"
           "const authRoutes = require('./routes/auth');\nconst authRouter = require('./routes/auth');\n"
           "const adminLogger = require('./middleware/logger');\n"
           "const { requireAuth, requireRole, loadUser, sessionInfo, mustBeSignedIn } = require('./middleware/auth');\n"
           "const app = express();\n" + app_head + mount + "app.listen(3000);\n")
    found = scan(tmp_path, {"src/app.js": app, "src/routes/admin.js": ADMIN_ROUTER,
                            "src/routes/auth.js": "const express = require('express');\nconst router = express.Router();\n"
                                                  "router.post('/login', (req, res) => res.json({}));\nmodule.exports = router;\n",
                            "src/middleware/auth.js": auth,
                            "src/middleware/logger.js": "module.exports = (req, res, next) => next();\n",
                            "package.json": '{"dependencies": {"express": "^4"}}'})
    got = {f["rule"] for f in found if f["rel"] == "src/app.js"} & {"ENDPOINT_NO_AUTH", "ADMIN_ROUTE_NO_ROLE"}
    assert got == ({expect} if expect else set())


def test_php_env_default_publishable_key_is_public(tmp_path):
    p = tmp_path / "config" / "services.php"
    p.parent.mkdir()
    pub = "<?php\nreturn ['stripe' => ['key' => env('STRIPE_KEY', '" + "pk_" + "live_" + "51MZq8tLkV3pYb2rX9cWnHs4a" + "')]];\n"
    sec = "<?php\nreturn ['stripe' => ['secret' => env('STRIPE_SECRET', '" + "sk_" + "live_" + "51MZq8tLkV3pYb2rX9cWnHs4a" + "')]];\n"
    assert "HARDCODED_SECRET" not in {f["rule"] for f in sec_r3.analyze("php", p, pub, [])}
    assert "HARDCODED_SECRET" in {f["rule"] for f in sec_r3.analyze("php", p, sec, [])}


def test_cs_compute_only_on_datatable():
    vuln = ("public class CalcController : ControllerBase\n{\npublic IActionResult Calc(string formula)\n{\n    var dt = new DataTable();\n"
            "    var r = dt.Compute(formula, \"\");\n    return Ok(r);\n}\n}\n")
    other = ("public class GpoController : ControllerBase\n{\npublic IActionResult Calc(string dn)\n{\n    var r = GpoEngine.Compute(dn, site);\n    return Ok(r);\n}\n")
    assert "CODE_INJECTION" in _rules("csharp", vuln)
    assert "CODE_INJECTION" not in _rules("csharp", other)


# ------------------------------------------------------------------ r4: trap notes + set C noise
@pytest.mark.parametrize("lang,code,rule", [
    ("nodejs", "function f(order){\n  console.error('payment failed', order.id, { card: order.card.number, cvc: order.card.cvc });\n}\n",
     "LOG_SENSITIVE_DATA"),
    ("nodejs", "router.delete('/users/:id', requireAuth, async (req, res) => {\n  if (req.body.role !== 'admin') return res.status(403).end();\n"
               "  res.status(204).end();\n});\n", "AUTH_BYPASS_PATTERN"),
    ("php", "<?php\nclass A { public function destroy($request, $id) {\n  if ($request->header('X-User-Role') !== 'admin') { abort(403); }\n"
            "  User::destroy($id);\n} }\n", "AUTH_BYPASS_PATTERN"),
    ("csharp", "public class A : ControllerBase { [HttpDelete(\"{id}\")] public IActionResult D(int id) { if (Request.Headers[\"X-Role\"] "
               "!= \"admin\") return Forbid(); return NoContent(); } }\n", "AUTH_BYPASS_PATTERN"),
    ("nodejs", "const fs = require('fs');\nconst tokenPath = path.join(dir, 'tokens.json');\nfs.chmodSync(tokenPath, 0o666);\n",
     "SECRET_FILE_PERMISSIONS"),
    ("php", "<?php\nfile_put_contents($tokenFile, json_encode($t));\nchmod($tokenFile, 0666);\n", "SECRET_FILE_PERMISSIONS"),
    ("csharp", "public class AppDb : DbContext { public DbSet<User> Users { get; set; } }\npublic class UsersController : ControllerBase {\n"
               "  [HttpPut(\"{id}\")]\n  public async Task<IActionResult> Update(int id, [FromBody] User user) {\n    _db.Users.Update(user);\n"
               "    await _db.SaveChangesAsync();\n    return NoContent();\n  }\n}\n", "MASS_ASSIGNMENT_ROLE"),
])
def test_r4_detects(lang, code, rule):
    assert rule in _rules(lang, code)


@pytest.mark.parametrize("lang,code", [
    ("nodejs", "function f(order){\n  console.error('payment failed', order.id, { last4: order.card.number.slice(-4) });\n}\n"),
    ("nodejs", "router.delete('/users/:id', requireAuth, async (req, res) => {\n  if (req.user.role !== 'admin') return res.status(403).end();\n"
               "  res.status(204).end();\n});\n"),
    ("nodejs", "const fs = require('fs');\nconst tokenPath = path.join(dir, 'tokens.json');\n"
               "fs.writeFileSync(tokenPath, JSON.stringify(tokens), { mode: 0o600 });\n"),
    ("nodejs", "fs.chmodSync(path.join(publicDir, 'index.html'), 0o644);\n"),
    ("csharp", "public class AppDb : DbContext { public DbSet<User> Users { get; set; } }\npublic class UsersController : ControllerBase {\n"
               "  [HttpPut(\"{id}\")]\n  public async Task<IActionResult> Update(int id, [FromBody] UpdateUserDto dto) {\n"
               "    var u = await _db.Users.FindAsync(id);\n    u.Name = dto.Name;\n    await _db.SaveChangesAsync();\n    return NoContent();\n  }\n}\n"),
])
def test_r4_clean(lang, code):
    assert not ({"LOG_SENSITIVE_DATA", "AUTH_BYPASS_PATTERN", "SECRET_FILE_PERMISSIONS", "MASS_ASSIGNMENT_ROLE"} & _rules(lang, code))


def test_r4_refinements():
    role = "const user = await User.create({ email, name });\nreq.session.userId = user.id;\nreq.session.role = user.role;\n"
    assert sec_r3._role_copied_from_stored_record(role, 3)
    assert not sec_r3._role_copied_from_stored_record("const user = req.body;\nreq.session.role = user.role;\n", 2)
    cookie = ("Response.Cookies.Append(\"ui-theme\", value, new CookieOptions\n{\n    HttpOnly = false,\n    Secure = false,\n});\n")
    assert sec_r3._non_auth_cookie_name(cookie, 4)
    assert not sec_r3._non_auth_cookie_name(cookie.replace("ui-theme", "auth"), 4)
    assert sec_r3._node_safe_error_text("res.status(err.status ?? 500).json({ error: err.expose ? err.message : 'x' });\n", 1)
    hook = ("try {\n  event = stripe.webhooks.constructEvent(b, sig, s);\n} catch (err) {\n"
            "  return res.status(400).send(`Webhook Error: ${err.message}`);\n}\n")
    assert sec_r3._node_safe_error_text(hook, 4)
    assert not sec_r3._node_safe_error_text("try {\n  x = await db.q(a);\n} catch (err) {\n  return res.status(400).send(err.message);\n}\n", 4)
    log = "Log::notice('Failed login', ['email_domain' => strstr($credentials['email'], '@'), 'ip' => $request->ip()]);\n"
    assert sec_r3._php_log_keyed_fields_only(log, 1)
    assert not sec_r3._php_log_keyed_fields_only(log.replace("['email']", "['password']"), 1)


def test_client_message_4xx():
    ok = ("function parse(x) { if (!x) throw new Error('quantity is required'); return x; }\n"
          "router.post('/a', (req, res) => {\n  try {\n    parse(req.body.q);\n  } catch (err) {\n"
          "    return res.status(400).json({ error: err.message });\n  }\n});\n")
    assert sec_r3._client_message_4xx(ok, 6)
    io = ok.replace("parse(req.body.q);", "await db.query(sql);")
    assert not sec_r3._client_message_4xx(io, 6)
    assert not sec_r3._client_message_4xx(ok.replace("status(400)", "status(500)"), 6)


def test_cs_switch_literal_order_by():
    t = ('var orderBy = sort switch\n{\n    "price_desc" => "Price DESC",\n    _ => "Price ASC",\n};\n')
    assert sec_r3._cs_fixed_lookup(t, "orderBy")
    assert not sec_r3._cs_fixed_lookup(t.replace('_ => "Price ASC"', "_ => sort"), "orderBy")


def test_laravel_require_inside_auth_group(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "feature.php").write_text("<?php\nRoute::post('/books/{b}/borrow', [L::class, 'store']);\n")
    web = ("<?php\nRoute::middleware('auth')->group(function () {\n    require __DIR__.'/feature.php';\n});\n")
    (tmp_path / "routes" / "web.php").write_text(web)
    assert sec_r3._php_routes_file_mounted_with_auth(tmp_path / "routes" / "feature.php")
    (tmp_path / "routes" / "web.php").write_text(web.replace("Route::middleware('auth')->", "Route::"))
    assert not sec_r3._php_routes_file_mounted_with_auth(tmp_path / "routes" / "feature.php")


# ------------------------------------------------------------------ r4 security review: vulnerable twins stay reported
def test_review_role_from_created_record():
    ok = "const user = await User.create({ email, name });\nreq.session.role = user.role;\n"
    assert sec_r3._role_copied_from_stored_record(ok, 2)
    for bad in ("const user = await User.create(req.body);\nreq.session.role = user.role;\n",
                "const user = await User.create({ ...req.body });\nreq.session.role = user.role;\n",
                "const user = await User.create({ email, role: req.body.role });\nreq.session.role = user.role;\n",
                "const user = await User.create({ email, role });\nreq.session.role = user.role;\n",
                "const user = await User.create(data);\nreq.session.role = user.role;\n"):
        assert not sec_r3._role_copied_from_stored_record(bad, 2), bad


def test_review_client_message_unresolved_calls():
    base = ("function parse(x) { if (!x) throw new Error('quantity is required'); return x; }\n"
            "router.post('/a', (req, res) => {\n  try {\n    CALL\n  } catch (err) {\n"
            "    return res.status(400).json({ error: err.message });\n  }\n});\n")
    assert sec_r3._client_message_4xx(base.replace("CALL", "parse(req.body.q);"), 6)
    for call in ("service.handle(req.body);", "handle(req.body);", "JSON.parse(req.body.raw);",
                 "parse(req.body.q); await repo.save(x);"):
        assert not sec_r3._client_message_4xx(base.replace("CALL", call), 6), call
    lower = base.replace("function parse(x) {", "function parse(x) { const r = fs.readFileSync(x);")
    assert not sec_r3._client_message_4xx(lower.replace("CALL", "parse(req.body.q);"), 6)


def test_review_cookie_name_exact_and_span():
    assert not sec_r3._non_auth_cookie_name("res.cookie('preferences_session', s, { secure: false });\n", 1)
    assert not sec_r3._non_auth_cookie_name("res.cookie('theme_auth', s, { secure: false });\n", 1)
    two = ("res.cookie('theme', 'dark', { secure: false });\n"
           "res.cookie('sid', s, {\n  httpOnly: true,\n  secure: false,\n});\n")
    assert not sec_r3._non_auth_cookie_name(two, 4)
    assert sec_r3._non_auth_cookie_name(two, 1)


def test_review_laravel_all_loads_must_be_guarded(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "feature.php").write_text("<?php\nRoute::post('/x', [A::class, 'store']);\n")
    (tmp_path / "routes" / "web.php").write_text(
        "<?php\nRoute::middleware('auth')->group(function () {\n    require __DIR__.'/feature.php';\n});\n"
        "Route::prefix('open')->group(function () {\n    require __DIR__.'/feature.php';\n});\n")
    assert not sec_r3._php_routes_file_mounted_with_auth(tmp_path / "routes" / "feature.php")


def test_review_cs_csrf_windows_auth_counts_as_cookie(tmp_path):
    from vetgate import projectfacts
    rx = projectfacts.FACTS["cs_cookie_auth"][1]
    for t in ("builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);",
              "builder.Services.AddAuthentication().AddCertificate();",
              "builder.Services.AddAuthentication(\"Basic\").AddScheme<A, BasicAuthenticationHandler>(\"Basic\", null);"):
        assert rx.search(t), t
