import pytest

from vetgate import projectfacts as pf


@pytest.mark.parametrize("name,suffix,ok", [
    ("package.json", ".json", True),
    ("appsettings.Production.json", ".json", True),
    ("staticwebapp.config.json", ".json", True),
    ("vercel.json", ".json", True),
    ("package-lock.json", ".json", False),
    ("pnpm-lock.yaml", ".yaml", False),
    ("common.json", ".json", False),
    ("OpenApi.json", ".json", False),
    ("ci.yml", ".yml", True),
    ("Startup.cs", ".cs", True),
])
def test_worth_reading(name, suffix, ok):
    assert pf._worth_reading(name, suffix) is ok


def _walk(tmp_path):
    return pf._walk(tmp_path)


def test_walk_finds_a_control_in_config_and_code(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"helmet": "^7"}}')
    (tmp_path / "app.js").write_text("app.use(csurf())")
    facts = _walk(tmp_path)
    assert facts["headers_xfo"] and facts["js_csrf"] and not facts["js_samesite"]


def test_walk_ignores_lockfiles_and_translations(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"helmet": 1}')
    (tmp_path / "locales").mkdir()
    (tmp_path / "locales" / "en.json").write_text('{"csrf": "token"}')
    (tmp_path / "lang").mkdir()
    (tmp_path / "lang" / "es.yml").write_text("csrf: token")
    facts = _walk(tmp_path)
    assert not any(facts.values())


# ------------------------------------------------------------------ ASYNC_NO_TRY_CATCH: framework error handling

ROUTE_JS = ('const express = require("express");\nconst router = express.Router();\n'
            'router.post("/x", async (req, res) => {\n  res.json(await db.save(req.body));\n});\n')
ACTION_CS = ('using Microsoft.AspNetCore.Mvc;\n[ApiController]\npublic class OrdersController : ControllerBase\n{\n'
             '    [HttpPost("{id:guid}/ship")]\n    public async Task<IActionResult> Ship(Guid id)\n    {\n'
             '        return Ok(await _svc.ShipAsync(id));\n    }\n}\n')


@pytest.fixture
def git_project(tmp_path):
    pf._cache.clear()
    pf.set_scope({})
    (tmp_path / ".git").mkdir()
    yield tmp_path
    pf._cache.clear()
    pf.set_scope({})


def _async_hits(path):
    from vetgate import languages
    lang = languages.get("csharp" if path.suffix == ".cs" else "nodejs")
    pf._cache.clear()
    findings, _ = lang.analyze(path, path.read_bytes(), ["quality"], {})
    return [f for f in findings if f["rule"] == "ASYNC_NO_TRY_CATCH"]


@pytest.mark.parametrize("pkg,quiet", [('{"dependencies": {"express": "^5.1.0"}}', True),
                                       ('{"dependencies": {"express": "5.x"}}', True),
                                       ('{"dependencies": {"express": "^4.18.2"}}', False)])
def test_express_version_in_package_json(git_project, pkg, quiet):
    (git_project / "package.json").write_text(pkg)
    route = git_project / "src" / "routes" / "orders.js"
    route.parent.mkdir(parents=True)
    route.write_text(ROUTE_JS)
    assert pf.proves_fact(route, "js_async_errors") is quiet
    assert (not _async_hits(route)) is quiet


def test_express_version_unknown_is_quiet(git_project):
    """No package.json pins Express 4: Express 5 (npm default) forwards rejections, so the version is unknown (r1-err)."""
    route = git_project / "routes.js"
    route.write_text(ROUTE_JS)
    assert not _async_hits(route)
    (git_project / "package.json").write_text('{"dependencies": {"cors": "^2.8.5"}}')
    assert not _async_hits(route)
    (git_project / "package.json").write_text('{"dependencies": {"express": "~4.21.0"}}')
    assert _async_hits(route)


def test_express_async_errors_in_another_file(git_project):
    (git_project / "package.json").write_text('{"dependencies": {"express": "^4.18.2"}}')
    route = git_project / "routes.js"
    route.write_text(ROUTE_JS)
    assert _async_hits(route)
    (git_project / "app.js").write_text('require("express-async-errors");\n')
    assert not _async_hits(route)


def test_cs_global_exception_handler_quiets_actions_only(git_project):
    ctl = git_project / "Controllers" / "OrdersController.cs"
    ctl.parent.mkdir()
    ctl.write_text(ACTION_CS)
    assert not _async_hits(ctl)  # no host in the tree (a slice / class library): the handler lives elsewhere (r1-err)
    (git_project / "Program.cs").write_text('var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n'
                                            'app.MapControllers();\napp.Run();\n')
    assert len(_async_hits(ctl)) == 1  # host visible, no handler; the "{" of the route template does not hide the action
    (git_project / "Program.cs").write_text('var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n'
                                            'app.UseExceptionHandler("/error");\n')
    assert not _async_hits(ctl)
    worker = git_project / "Worker.cs"
    worker.write_text("public class Worker : BackgroundService\n{\n"
                      "    protected override async Task ExecuteAsync(CancellationToken ct)\n    {\n"
                      "        await Task.Delay(1000, ct);\n    }\n}\n")
    assert len(_async_hits(worker)) == 1  # the HTTP exception handler does not cover a hosted service


def test_proves_fact_is_false_without_git_or_walk(tmp_path):
    pf._cache.clear()
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^5.0.0"}}')
    route = tmp_path / "routes.js"
    route.write_text(ROUTE_JS)
    pf.set_scope({})
    assert pf.proves_fact(route, "js_async_errors") is False  # no .git: never walk, keep reporting
    (tmp_path / ".git").mkdir()
    assert pf.proves_fact(route, "js_async_errors") is True
    pf._cache.clear()
    pf.set_scope({"scope": "diff"})
    try:
        assert pf.proves_fact(route, "js_async_errors") is False  # hook / --diff: no walk, keep reporting
    finally:
        pf.set_scope({})
        pf._cache.clear()


# ------------------------------------------------------------------ ENDPOINT_NO_AUTH: policy set outside the file

CTRL_CS = ('using Microsoft.AspNetCore.Mvc;\nnamespace App.Controllers;\n[ApiController]\n[Route("api/orders")]\n'
           'public class OrdersController : ControllerBase\n{\n    [HttpPost]\n'
           '    public IActionResult Create([FromBody] string body) => Ok(body);\n}\n')
PROGRAM_CS = 'var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddControllers();\nvar app = builder.Build();\n{extra}app.MapControllers(){tail};\napp.Run();\n'
ROUTER_JS = ('import { Router } from "express";\nexport function createOrdersRouter(store) {\n  const router = Router();\n'
             '  router.post("/orders", async (req, res) => { res.json(await store.save(req.body)); });\n  return router;\n}\n')


def _no_auth_hits(path, options=None):
    from vetgate import languages
    lang = languages.get("csharp" if path.suffix == ".cs" else "nodejs")
    pf._cache.clear()
    findings, _ = lang.analyze(path, path.read_bytes(), ["security"], options or {})
    return [f for f in findings if f["rule"] == "ENDPOINT_NO_AUTH"]


def _controller(root):
    p = root / "Controllers" / "OrdersController.cs"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(CTRL_CS)
    return p


def test_cs_controller_slice_without_startup_or_auth_is_quiet(git_project):
    assert not _no_auth_hits(_controller(git_project))


def test_cs_app_without_any_auth_is_quiet(git_project):
    # root visible, nothing authenticates anywhere: no auth scheme the endpoint could be outside of
    (git_project / "Program.cs").write_text(PROGRAM_CS.format(extra="", tail=""))
    assert not _no_auth_hits(_controller(git_project))


def test_cs_controller_with_startup_auth_and_no_policy_reports(git_project):
    (git_project / "Program.cs").write_text(PROGRAM_CS.format(extra="builder.Services.AddAuthentication().AddJwtBearer();\n",
                                                              tail=""))
    assert _no_auth_hits(_controller(git_project))


def test_cs_admin_controller_reports_in_app_without_auth(git_project):
    (git_project / "Program.cs").write_text(PROGRAM_CS.format(extra="", tail=""))
    p = git_project / "Controllers" / "AdminUsersController.cs"
    p.parent.mkdir(parents=True)
    p.write_text(CTRL_CS.replace("OrdersController", "AdminUsersController").replace("api/orders", "api/admin/users"))
    assert _no_auth_hits(p)


def test_cs_login_action_is_anonymous_by_necessity(git_project):
    (git_project / "Program.cs").write_text(PROGRAM_CS.format(extra="builder.Services.AddAuthentication().AddJwtBearer();\n",
                                                              tail=""))
    p = git_project / "Controllers" / "AuthController.cs"
    p.parent.mkdir(parents=True)
    p.write_text(CTRL_CS.replace("OrdersController", "AuthController").replace("api/orders", "api/auth")
                 .replace("[HttpPost]", '[HttpPost("login")]').replace("Create(", "Login("))
    assert not _no_auth_hits(p)


@pytest.mark.parametrize("extra,tail", [
    ("builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());\n", ""),
    ("", ".RequireAuthorization()"),
])
def test_cs_global_policy_is_quiet(git_project, extra, tail):
    (git_project / "Program.cs").write_text(PROGRAM_CS.format(extra=extra, tail=tail))
    assert not _no_auth_hits(_controller(git_project))


def test_cs_sibling_authorize_is_evidence(git_project):
    (git_project / "Controllers").mkdir()
    (git_project / "Controllers" / "AdminController.cs").write_text(
        "[Authorize]\npublic class AdminController : ControllerBase { }\n")
    assert _no_auth_hits(_controller(git_project))


def test_cs_hook_scope_keeps_reporting(git_project):
    assert _no_auth_hits(_controller(git_project), {"scope": "diff"})


def test_cs_anonymous_function_still_reports(git_project):
    p = git_project / "Fn.cs"
    p.write_text('public class Fn\n{\n    [Function("Export")]\n'
                 '    public HttpResponseData Run([HttpTrigger(AuthorizationLevel.Anonymous, "get")] HttpRequestData req)'
                 ' => req.CreateResponse();\n}\n')
    assert _no_auth_hits(p)


def test_js_router_module_without_app_or_auth_is_quiet(git_project):
    p = git_project / "src" / "routes" / "orders.js"
    p.parent.mkdir(parents=True)
    p.write_text(ROUTER_JS)
    assert not _no_auth_hits(p)


APP_JS = 'const express = require("express");\nconst app = express();\napp.use("/api", require("./routes/orders"));\napp.listen(3000);\n'


@pytest.mark.parametrize("app,pkg,quiet", [
    (APP_JS, None, True),  # whole app visible, nothing authenticates: no auth scheme to be outside of
    ('export const requireSession = (req, res, next) => (req.user ? next() : res.status(401).end());\n', None, False),
    (APP_JS + 'app.get("/me", (req, res) => res.json(req.user));\n', None, False),
    (APP_JS, '{"dependencies": {"express": "^4.19.2", "jsonwebtoken": "^9.0.0"}}', False),
    (APP_JS, '{"dependencies": {"express": "^4.19.2", "stripe": "^17.0.0"}}', True),
])
def test_js_router_reports_when_auth_visible(git_project, app, pkg, quiet):
    (git_project / "src").mkdir()
    (git_project / "src" / "app.js").write_text(app)
    if pkg:
        (git_project / "package.json").write_text(pkg)
    p = git_project / "src" / "routes" / "orders.js"
    p.parent.mkdir(parents=True)
    p.write_text(ROUTER_JS)
    assert (not _no_auth_hits(p)) is quiet


@pytest.mark.parametrize("route,quiet", [("/admin/users/:id", False), ("/login", True), ("/orders", True)])
def test_js_admin_and_login_routes_in_app_without_auth(git_project, route, quiet):
    (git_project / "app.js").write_text(APP_JS)
    p = git_project / "routes" / "orders.js"
    p.parent.mkdir()
    p.write_text(ROUTER_JS.replace('"/orders"', f'"{route}"'))
    assert (not _no_auth_hits(p)) is quiet


def test_js_hook_scope_keeps_reporting(git_project):
    p = git_project / "orders.js"
    p.write_text(ROUTER_JS)
    assert _no_auth_hits(p, {"scope": "diff"})


def test_cs_legacy_root_is_a_composition_root(git_project):
    (git_project / "Global.asax.cs").write_text("public class Global : System.Web.HttpApplication\n"
                                                "{ void Check() { var n = User.Identity.Name; } }\n")
    assert _no_auth_hits(_controller(git_project))


@pytest.mark.parametrize("app,quiet", [
    ('const app = express();\napp.use("/api", requireAuth, ordersRouter);\napp.listen(3000);\n', True),
    ('const app = express();\napp.use(passport.authenticate("jwt", { session: false }));\napp.listen(3000);\n', True),
    ('const app = express();\napp.use("/auth", authRouter);\napp.use("/authors", authorsRouter);\napp.listen(3000);\n', False),
])
def test_js_global_auth_middleware(git_project, app, quiet):
    (git_project / "app.js").write_text(app)
    (git_project / "package.json").write_text('{"dependencies": {"express-session": "^1.18.0"}}')  # the app authenticates
    p = git_project / "routes" / "orders.js"
    p.parent.mkdir()
    p.write_text(ROUTER_JS)
    assert (not _no_auth_hits(p)) is quiet


# ------------------------------------------------------------------ ENDPOINT_NO_AUTH (PHP), AUTH_NO_RATE_LIMIT stub logins

def _hits(path, rule, options=None):
    from vetgate import languages
    lang = languages.get({".cs": "csharp", ".php": "php"}.get(path.suffix, "nodejs"))
    pf._cache.clear()
    findings, _ = lang.analyze(path, path.read_bytes(), list(lang.FOCUSES), options or {})
    return [f for f in findings if f["rule"] == rule]


ROUTES_PHP = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::post('{route}', [AccountController::class, 'store']);\n"


@pytest.mark.parametrize("route,other,quiet", [
    ("/accounts", "", True),  # nothing in the app authenticates
    ("/admin/accounts", "", False),  # admin surface with no auth anywhere
    ("/accounts", "<?php\nclass P { function me($request) { return $request->user(); } }\n", False),
    ("/login", "<?php\nclass P { function me($request) { return $request->user(); } }\n", True),
])
def test_php_routes_without_any_auth(git_project, route, other, quiet):
    (git_project / "composer.json").write_text('{"require": {"laravel/framework": "^11.0"}}')
    if other:
        (git_project / "app").mkdir()
        (git_project / "app" / "Profile.php").write_text(other)
    p = git_project / "routes" / "api.php"
    p.parent.mkdir()
    p.write_text(ROUTES_PHP.replace("{route}", route))
    assert (not _hits(p, "ENDPOINT_NO_AUTH")) is quiet


def test_php_route_files_without_manifest_keep_reporting(git_project):
    p = git_project / "routes" / "api.php"
    p.parent.mkdir()
    p.write_text(ROUTES_PHP.replace("{route}", "/accounts"))
    assert _hits(p, "ENDPOINT_NO_AUTH")


def test_php_routes_hook_scope_keeps_reporting(git_project):
    p = git_project / "routes" / "api.php"
    p.parent.mkdir()
    p.write_text(ROUTES_PHP.replace("{route}", "/accounts"))
    assert _hits(p, "ENDPOINT_NO_AUTH", {"scope": "diff"})


STUB_LOGIN_JS = ('const express = require("express");\nconst router = express.Router();\n'
                 'router.post("/login", async (req, res) => {\n  const { email, password } = req.body;\n'
                 '  if (!email || !password) return res.status(400).end();\n  return res.json({ ok: true, email });\n});\n'
                 'module.exports = router;\n')


@pytest.mark.parametrize("app,service,quiet", [
    (APP_JS, "", True),  # whole app, nothing checks a password: nothing to brute-force
    (APP_JS, "const ok = (u, p) => bcrypt.compare(p, u.passwordHash);\n", False),
    (APP_JS, "const ok = (u, p) => u.password === p;\n", False),
    (APP_JS, "const q = 'SELECT id FROM users WHERE email = $1 AND password = $2';\n", False),
    (APP_JS, "const u = await User.findOne().where('password', hash(p));\n", False),
    (APP_JS, "client.bind(dn, p); // ldapjs\nconst ldap = require('ldapjs');\nldap.bind(dn, p);\n", False),
    ("", "", False),  # app root not in the scan: the check may live elsewhere
])
def test_rate_limit_on_stub_login(git_project, app, service, quiet):
    if app:
        (git_project / "app.js").write_text(app)
    if service:
        (git_project / "users.js").write_text(service)
    p = git_project / "routes" / "auth.js"
    p.parent.mkdir()
    p.write_text(STUB_LOGIN_JS)
    assert (not _hits(p, "AUTH_NO_RATE_LIMIT")) is quiet


def test_rate_limit_reset_endpoint_keeps_reporting(git_project):
    (git_project / "app.js").write_text(APP_JS)
    p = git_project / "routes" / "auth.js"
    p.parent.mkdir()
    p.write_text(STUB_LOGIN_JS.replace('"/login"', '"/reset-password"').replace("password", "code"))
    assert _hits(p, "AUTH_NO_RATE_LIMIT")
