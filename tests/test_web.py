"""Web rules (vetgate/web.py): MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN and the B2b heuristics."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.web import yield_to  # noqa: E402


def rules(lang: str, name: str, code: str) -> list[tuple[str, int, str]]:
    pack = languages.get(lang)
    fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
    return [(f["rule"], f["line"], f["severity"]) for f in fs
            if f["rule"] in {"MASS_ASSIGNMENT_ROLE", "UNSAFE_FILE_UPLOAD", "WEBSHELL_PATTERN"}]


class WebRuleTests(unittest.TestCase):
    def test_role_from_request_in_admin_route_is_not_reported(self):
        code = ('app.post("/admin/register", requireAdmin, async (req, res) => {\n'
                '  await User.create({ email: req.body.email, role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_caller_role_check_in_handler_silences(self):
        code = ('app.post("/register", async (req, res) => {\n'
                '  if (req.user.role !== "owner") return res.sendStatus(403);\n'
                '  await User.create({ email: req.body.email, role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_profile_update_role_is_medium(self):
        code = ('app.put("/profile", async (req, res) => {\n'
                '  await User.update({ role: req.body.role }, { where: { id: req.user.id } });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [("MASS_ASSIGNMENT_ROLE", 2, "medium")])

    def test_role_after_query_filter_still_counts_as_write(self):
        code = ('app.put("/profile", async (req, res) => {\n'
                '  await User.findByIdAndUpdate(req.user.id, { role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [("MASS_ASSIGNMENT_ROLE", 2, "medium")])
        php = ("<?php\nclass ProfileController extends Controller {\n"
               "  public function update(Request $request, $id) {\n"
               "    User::where('id', $id)->update(['role' => $request->input('role')]);\n  }\n}\n")
        self.assertEqual(rules("php", "ProfileController.php", php), [("MASS_ASSIGNMENT_ROLE", 4, "medium")])

    def test_role_in_query_filter_is_a_read(self):
        code = ('app.get("/profile/peers", async (req, res) => {\n'
                '  res.json(await User.find({ where: { role: req.query.role } }));\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_extension_suffix_is_not_an_allow_list(self):
        code = ('const storage = multer.diskStorage({\n'
                '  destination: "public/uploads",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname + ".bak"),\n});\n')
        self.assertEqual(rules("nodejs", "upload.ts", code), [("UNSAFE_FILE_UPLOAD", 3, "high")])

    def test_eloquent_create_all_is_low(self):
        code = ("<?php\nclass AuthController extends Controller {\n"
                "  public function register(Request $request) {\n"
                "    return User::create($request->all());\n  }\n}\n")
        self.assertEqual(rules("php", "AuthController.php", code), [("MASS_ASSIGNMENT_ROLE", 4, "low")])

    def test_upload_outside_served_folder_is_low_and_escalated(self):
        code = ('const storage = multer.diskStorage({\n'
                '  destination: "/srv/data",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname),\n});\n')
        pack = languages.get("nodejs")
        fs, _ = pack.analyze(Path("upload.ts"), code.encode(), ["security"], {})
        up = [f for f in fs if f["rule"] == "UNSAFE_FILE_UPLOAD"]
        self.assertEqual([(f["line"], f["severity"], f.get("escalate")) for f in up], [(3, "low", True)])

    def test_multer_file_filter_silences(self):
        code = ('const up = multer({ storage: multer.diskStorage({\n'
                '  destination: "public/uploads",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname),\n}), fileFilter });\n')
        self.assertEqual(rules("nodejs", "upload.ts", code), [])

    def test_webshell_request_value_called(self):
        code = "<?php\n$_GET['f']($_GET['a']);\n"
        self.assertIn(("WEBSHELL_PATTERN", 2, "high"), rules("php", "x.php", code))

    def test_yield_keeps_higher_severity_web_finding(self):
        web = {"rule": "WEBSHELL_PATTERN", "line": 3, "severity": "high", "_yield": ({"CODE_INJECTION"}, 3, 3)}
        low = {"rule": "CODE_INJECTION", "line": 3, "severity": "low"}
        self.assertEqual([f["rule"] for f in yield_to([dict(web), low])], ["WEBSHELL_PATTERN", "CODE_INJECTION"])
        high = {"rule": "CODE_INJECTION", "line": 3, "severity": "high"}
        self.assertEqual([f["rule"] for f in yield_to([dict(web), high])], ["CODE_INJECTION"])
        self.assertNotIn("_yield", yield_to([dict(web)])[0])


B2B = {"IDOR_UNSCOPED_LOOKUP", "ADMIN_ROUTE_NO_ROLE", "AUTH_NO_RATE_LIMIT", "UNBOUNDED_EXPORT"}


def b2b(lang: str, name: str, code: str) -> list[tuple[str, int, str]]:
    pack = languages.get(lang)
    fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
    return [(f["rule"], f["line"], f["severity"]) for f in fs if f["rule"] in B2B]


class WebHeuristicTests(unittest.TestCase):
    def test_login_form_page_is_not_the_login_endpoint(self):
        code = ("<?php\nclass ResetController {\n"
                "  public function showResetForm($token) { return view('reset', ['password' => '']); }\n}\n")
        self.assertEqual(b2b("php", "ResetController.php", code), [])

    def test_render_page_action_and_view_helpers_are_not_the_endpoint(self):
        code = ("<?php\nclass RenderResetPasswordPageAction {\n"
                "  public function __invoke($request) { return view('reset', ['password' => '']); }\n}\n")
        self.assertEqual(b2b("php", "Account/RenderResetPasswordPageAction.php", code), [])

    def test_login_with_lockout_off_is_flagged_info(self):
        code = ("public class LoginController : ControllerBase {\n"
                "  [HttpPost(\"login\")]\n  public async Task<IActionResult> Login(LoginDto d) {\n"
                "    var r = await _s.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false);\n"
                "    return Ok();\n  }\n}\n")
        self.assertEqual(b2b("csharp", "LoginController.cs", code), [("AUTH_NO_RATE_LIMIT", 4, "info")])

    def test_rate_limit_in_file_silences_login(self):
        code = ("const rateLimit = require('express-rate-limit');\nconst lim = rateLimit({ max: 5 });\n"
                "app.post('/login', lim, (req, res) => { check(req.body.password); });\n")
        self.assertEqual(b2b("nodejs", "auth.js", code), [])

    def test_one_login_finding_per_file(self):
        code = ("<?php\nclass LoginController {\n"
                "  public function login($request) { return check($request->password); }\n"
                "  public function loginJson($request) { return check($request->password); }\n}\n")
        got = [r for r in b2b("php", "LoginController.php", code) if r[0] == "AUTH_NO_RATE_LIMIT"]
        self.assertEqual(len(got), 1)

    def test_global_limiter_elsewhere_in_repo_silences_login(self):
        login = ("<?php\nclass LoginController {\n"
                 "  public function login($request) { return check($request->password); }\n}\n")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "composer.json").write_text("{}")
            (root / "app").mkdir()
            (root / "app" / "LoginController.php").write_text(login)
            self.assertEqual(len(b2b("php", str(root / "app" / "LoginController.php"), login)), 1)
            (root / "routes").mkdir()
            (root / "routes" / "api.php").write_text("<?php\nRoute::middleware(['throttle:60,1'])->group(fn() => 1);\n")
            from vetgate import globallimit
            globallimit._cache.clear()
            self.assertEqual(b2b("php", str(root / "app" / "LoginController.php"), login), [])

    def test_global_limiter_detected_for_each_stack(self):
        from vetgate import globallimit
        samples = {"Program.cs": "app.UseRateLimiter();", "server.js": "const rateLimit = require('express-rate-limit');\napp.use(rateLimit({ max: 100 }));",
                   "Kernel.php": "'api' => ['throttle:api'],", "site.conf": "limit_req zone=login burst=5;"}
        for name, text in samples.items():
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "package.json").write_text("{}")
                (Path(tmp) / name).write_text(text)
                globallimit._cache.clear()
                self.assertTrue(globallimit.has_global_limiter(Path(tmp) / "x.js"), name)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "package.json").write_text("{}")
            (Path(tmp) / "tests").mkdir()
            (Path(tmp) / "tests" / "a.js").write_text("app.use(rateLimit({}))")
            globallimit._cache.clear()
            self.assertFalse(globallimit.has_global_limiter(Path(tmp) / "x.js"))

    def test_global_limiter_walk_is_bounded_and_strict(self):
        import os
        import time
        from vetgate import globallimit

        def check(setup, expect, msg):
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "package.json").write_text("{}")
                setup(Path(tmp))
                globallimit._cache.clear()
                self.assertEqual(globallimit.has_global_limiter(Path(tmp) / "x.js"), expect, msg)

        # a comment (or a bare word) is not a registration
        check(lambda r: (r / "a.cs").write_text("// TODO app.UseRateLimiter();\n/* AddRateLimiter( */\nclass A {}"), False, "comment")
        check(lambda r: (r / "a.js").write_text("// app.use(rateLimit({}))\nconst x = 1;"), False, "js comment")
        check(lambda r: (r / "a.js").write_text("app.use(limiter);"), False, "no import")
        check(lambda r: (r / "a.js").write_text("const rateLimit = require('express-rate-limit');\napp.use(limiter);"), True, "import + use")
        check(lambda r: (r / "a.php").write_text("<?php\n# 'throttle:60,1'\n"), False, "php comment")
        check(lambda r: (r / "n.conf").write_text("# limit_req zone=a\n"), False, "nginx comment")
        check(lambda r: (r / "n.conf").write_text("limit_req zone=a burst=5;\n"), True, "nginx real")

        def many(r):
            for i in range(30):
                (r / f"f{i}.txt").write_text("x")
            (r / "z.js").write_text("import rateLimit from 'express-rate-limit';\napp.use(rateLimit({}))")
        old = globallimit.MAX_ENTRIES
        globallimit.MAX_ENTRIES = 5
        try:
            check(many, False, "entry cap")
        finally:
            globallimit.MAX_ENTRIES = old
        check(many, True, "cap off")

        old = globallimit.TIME_BUDGET
        globallimit.TIME_BUDGET = -1.0
        try:
            check(many, False, "time budget")
        finally:
            globallimit.TIME_BUDGET = old

        def loop(r):  # link back to the root, and a link to a dir outside it holding a limiter
            (r / "sub").mkdir()
            outside = Path(tempfile.mkdtemp())
            (outside / "o.js").write_text("app.use(rateLimit({}))")
            try:
                os.symlink(r, r / "sub" / "back", target_is_directory=True)
                os.symlink(outside, r / "sub" / "out", target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not available")
        t0 = time.monotonic()
        check(loop, False, "symlink loop")
        self.assertLess(time.monotonic() - t0, 3)

    def test_owner_scoped_lookup_is_quiet(self):
        code = ("router.get('/orders/:id', requireAuth, async (req, res) => {\n"
                "  res.json(await Order.findOne({ _id: req.params.id, owner: req.user.id }));\n});\n")
        self.assertEqual(b2b("nodejs", "orders.ts", code), [])


class XssLowNoiseTests(unittest.TestCase):
    def xss(self, lang, name, code):
        pack = languages.get(lang)
        fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
        return [(f["rule"], f["severity"]) for f in fs if f["rule"] == "XSS_RAW_HTML"]

    def test_count_written_to_dom_is_not_flagged(self):
        self.assertEqual(self.xss("nodejs", "a.js", "function f(cm, el) { el.innerHTML = cm.lineCount(); }\n"), [])

    def test_unknown_value_still_low(self):
        self.assertEqual(self.xss("nodejs", "a.js", "function f(el, html) { el.innerHTML = html; }\n"),
                         [("XSS_RAW_HTML", "low")])

    def test_razor_formatted_money_is_not_flagged_but_description_is(self):
        got = self.xss("razor", "a.cshtml", "<p>@Html.Raw(item.UnitPriceInclTax)</p>\n<p>@Html.Raw(Model.Description)</p>\n")
        self.assertEqual(got, [("XSS_RAW_HTML", "low")])


class WebRecallTests(unittest.TestCase):
    """Gaps found by a blind test set: general variants of the shapes that were missed."""

    ALL = B2B | {"MASS_ASSIGNMENT_ROLE", "UNSAFE_FILE_UPLOAD", "WEBSHELL_PATTERN", "INSECURE_COOKIE",
                 "EXCEPTION_DETAILS_IN_RESPONSE", "HARDCODED_SECRET", "LOG_SENSITIVE_DATA"}

    def got(self, lang, name, code, only=None):
        pack = languages.get(lang)
        fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
        return sorted({f["rule"] for f in fs if f["rule"] in (only or self.ALL)})

    def test_prefixed_secret_names_and_webhook_secret(self):
        js = "const cfg = { dbPassword: 'p4ssw0rdValue99', stripeWebhookSecret: 'whsec_" + "a1b2c3d4e5f6g7h8i9j0k1' };\n"
        self.assertEqual(self.got("nodejs", "cfg.js", js), ["HARDCODED_SECRET"])
        php = "<?php\nclass Mailer { private $smtp_password = 'Zk39xQ7vLm21'; }\n"
        self.assertEqual(self.got("php", "Mailer.php", php), ["HARDCODED_SECRET"])
        self.assertEqual(self.got("nodejs", "cfg.js", "const o = { nextPageToken: 'abcdef123456' };\n"), [])

    def test_openai_project_key_in_csharp(self):
        code = 'class C { const string K = "sk-proj-' + 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0"; }\n'
        self.assertEqual(self.got("csharp", "C.cs", code), ["HARDCODED_SECRET"])

    def test_express_error_middleware_leak(self):
        js = "app.use((error, req, res, next) => { res.status(500).json({ stack: error.stack }); });\n"
        self.assertEqual(self.got("nodejs", "e.js", js), ["EXCEPTION_DETAILS_IN_RESPONSE"])
        ok = "app.use((error, req, res, next) => { log(error); res.status(500).json({ error: 'internal' }); });\n"
        self.assertEqual(self.got("nodejs", "e.js", ok), [])

    def test_php_dumped_trace(self):
        dump = "<?php\nfunction h() { try { run(); } catch (Throwable $t) { var_dump($t->getTrace()); } }\n"
        self.assertEqual(self.got("php", "h.php", dump), ["EXCEPTION_DETAILS_IN_RESPONSE"])
        logged = "<?php\nfunction h() { try { run(); } catch (Throwable $t) { error_log($t->getTraceAsString()); } }\n"
        self.assertEqual(self.got("php", "h.php", logged), [])

    def test_csharp_cookie_options_variable(self):
        var = ("class A { void Set(HttpContext c, string jwt) {\n  var o = new CookieOptions();\n  o.HttpOnly = false;\n"
               "  c.Response.Cookies.Append(\"access_token\", jwt, o);\n} }\n")
        self.assertEqual(self.got("csharp", "A.cs", var), ["INSECURE_COOKIE"])

    def test_csrf_cookie_may_be_readable_by_script(self):
        code = ("class A { void Set(HttpContext c, string t) {\n"
                "  c.Response.Cookies.Append(\"XSRF-TOKEN\", t, new CookieOptions { HttpOnly = false, Secure = true });\n} }\n")
        self.assertEqual(self.got("csharp", "A.cs", code), [])

    def test_destructured_role_written_to_user_model(self):
        code = ("router.post('/members', async (req, res) => {\n  const { email, role } = req.body;\n"
                "  await User.create({ email, role });\n});\n")
        self.assertEqual(self.got("nodejs", "r.js", code), ["MASS_ASSIGNMENT_ROLE"])

    def test_allow_listed_role_local_in_php_is_quiet(self):
        code = ("<?php\nclass SignUp { public function store(Request $request) {\n"
                "  $role = $request->input('role');\n  if (!in_array($role, ['a', 'b'], true)) { $role = 'a'; }\n"
                "  User::create(['email' => $request->email, 'role' => $role]);\n} }\n")
        self.assertEqual(self.got("php", "SignUp.php", code), [])

    def test_decoded_variable_executed_later(self):
        js = "const s = Buffer.from(blob, 'base64').toString();\nconsole.log('x');\neval(s);\n"
        self.assertIn("WEBSHELL_PATTERN", self.got("nodejs", "w.js", js))

    def test_nest_admin_controller_with_login_guard_only(self):
        code = ("@UseGuards(JwtGuard)\n@Controller('admin/jobs')\nexport class AdminJobsController {\n"
                "  @Get()\n  list() { return []; }\n}\n")
        self.assertEqual(self.got("nodejs", "j.ts", code), ["ADMIN_ROUTE_NO_ROLE"])
        roled = code.replace("@UseGuards(JwtGuard)", "@UseGuards(JwtGuard, RolesGuard)")
        self.assertEqual(self.got("nodejs", "j.ts", roled), [])

    def test_php_admin_route_group(self):
        grp = "<?php\nRoute::middleware('auth')->prefix('admin')->group(function () {\n  Route::get('/x', [XCtl::class, 'i']);\n});\n"
        self.assertEqual(self.got("php", "web.php", grp), ["ADMIN_ROUTE_NO_ROLE"])
        roled = grp.replace("middleware('auth')", "middleware(['auth', 'role:admin'])")
        self.assertEqual(self.got("php", "web.php", roled), [])

    def test_next_params_lookup(self):
        nx = ("export async function GET(req: Request, { params }: { params: { id: string } }) {\n"
              "  const s = await getSession(req);\n  if (!s) return new Response('x', { status: 401 });\n"
              "  return Response.json(await prisma.invoice.findUnique({ where: { id: params.id } }));\n}\n")
        self.assertEqual(self.got("nodejs", "n.ts", nx, {"IDOR_UNSCOPED_LOOKUP"}), ["IDOR_UNSCOPED_LOOKUP"])
        scoped = nx.replace("{ id: params.id }", "{ id: params.id, userId: s.user.id }")
        self.assertEqual(self.got("nodejs", "n.ts", scoped, {"IDOR_UNSCOPED_LOOKUP"}), [])

    def test_download_headers_make_an_export(self):
        nx = ("export async function GET(req: Request) {\n  const rows = await prisma.order.findMany();\n"
              "  return new Response(toCsv(rows), { headers: { 'content-disposition': 'attachment; filename=o.csv' } });\n}\n")
        self.assertEqual(self.got("nodejs", "x.ts", nx, {"UNBOUNDED_EXPORT"}), ["UNBOUNDED_EXPORT"])


class WebRecallMoreTests(unittest.TestCase):
    """Second half of the blind-set recall tests: one variant per fix."""

    ALL = WebRecallTests.ALL

    def got(self, lang, name, code, only=None):
        pack = languages.get(lang)
        fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
        return sorted({f["rule"] for f in fs if f["rule"] in (only or self.ALL)})

    def sev(self, lang, name, code, rule):
        fs, _ = languages.get(lang).analyze(Path(name), code.encode(), ["security"], {})
        return [f["severity"] for f in fs if f["rule"] == rule]

    # logs / secrets / exceptions
    def test_log_camelcase_secret_and_authorization_header(self):
        js = "function f(req, dbPassword) { console.log('cfg', dbPassword); logger.info(req.headers.authorization); }\n"
        self.assertEqual(self.got("nodejs", "l.js", js), ["LOG_SENSITIVE_DATA"])
        self.assertEqual(self.got("nodejs", "l.js", "function f(page) { console.log('page', page); }\n"), [])

    def test_nest_exception_filter_leak(self):
        ts = ("@Catch()\nexport class F implements ExceptionFilter {\n  catch(ex: Error, host: ArgumentsHost) {\n"
              "    host.switchToHttp().getResponse().status(500).json({ detail: ex.message });\n  }\n}\n")
        self.assertEqual(self.got("nodejs", "f.ts", ts), ["EXCEPTION_DETAILS_IN_RESPONSE"])

    def test_php_returned_trace_and_debug_page(self):
        ret = "<?php\nclass ExceptionHandler { public function render($request, $e) { return $e->getTraceAsString(); } }\n"
        self.assertEqual(self.got("php", "H.php", ret), ["EXCEPTION_DETAILS_IN_RESPONSE"])
        dbg = ("<?php\nclass DebugRenderer implements ExceptionRenderer { public function render($e) {\n"
               "  return view('errors.debug', ['trace' => $e->getTraceAsString()])->render();\n} }\n")
        self.assertEqual(self.got("php", "D.php", dbg), [])

    # cookies
    def test_csharp_secure_policy_none_and_laravel_session_secure_false(self):
        pol = ("class S { void C(IServiceCollection s) { s.AddAuthentication().AddCookie(o => {\n"
               "  o.Cookie.SecurePolicy = CookieSecurePolicy.None;\n}); } }\n")
        self.assertEqual(self.got("csharp", "S.cs", pol), ["INSECURE_COOKIE"])
        code = "<?php\nreturn [\n  'lifetime' => 120,\n  'secure' => false,\n  'same_site' => 'lax',\n];\n"
        self.assertEqual(self.got("php", "session.php", code), ["INSECURE_COOKIE"])

    # mass assignment
    def test_user_write_without_signup_context_is_low(self):
        code = ("export async function PATCH(req: Request) {\n  const d = await req.json();\n"
                "  await prisma.user.update({ where: { id: d.id }, data: { isAdmin: d.isAdmin } });\n}\n")
        self.assertEqual(self.sev("nodejs", "h.ts", code, "MASS_ASSIGNMENT_ROLE"), ["low"])
        read_only = ("export async function GET(req: Request) {\n  const d = await req.json();\n"
                     "  return prisma.user.findMany({ where: { role: d.role } });\n}\n")
        self.assertEqual(self.got("nodejs", "h.ts", read_only), [])

    def test_minimal_api_signup_admin_flag_in_body(self):
        code = ("app.MapPost(\"/join\", async (JoinDto d, Db db) => {\n"
                "  db.Users.Add(new User { Name = d.Name, IsAdmin = d.IsAdmin });\n  await db.SaveChangesAsync();\n});\n")
        self.assertEqual(self.got("csharp", "J.cs", code), ["MASS_ASSIGNMENT_ROLE"])

    def test_php_force_fill_authenticated_user_from_all(self):
        code = "<?php\nclass AccountCtl { public function update(Request $request) {\n  $request->user()->forceFill($request->all())->save();\n} }\n"
        self.assertEqual(self.got("php", "AccountCtl.php", code), ["MASS_ASSIGNMENT_ROLE"])

    def test_level_field_and_member_controller_without_user_write_stay_quiet(self):
        lvl = ("public class HlsController : ControllerBase {\n  [HttpGet(\"seg\")]\n"
               "  public IActionResult Get([FromQuery] int? level) { var x = new Req { Level = level }; return Ok(x); }\n}\n")
        self.assertEqual(self.got("csharp", "HlsController.cs", lvl), [])
        mem = ("<?php\nclass GroupMemberController extends Controller {\n  public function store(Request $request) {\n"
               "    $v = $request->validated();\n    (new CreateMembership(role: $v['role']))->execute();\n  }\n}\n")
        self.assertEqual(self.got("php", "GroupMemberController.php", mem), [])
        real = mem.replace("(new CreateMembership(role: $v['role']))->execute();", "User::create(['role' => $v['role']]);")
        self.assertEqual(self.got("php", "GroupMemberController.php", real), ["MASS_ASSIGNMENT_ROLE"])
        role = lvl.replace("int? level", "string? role").replace("Level = level", "Role = role")
        self.assertEqual(self.got("csharp", "HlsController.cs", role), [])

    # webshell
    def test_assembly_load_of_decoded_blob(self):
        cs = "class W { void Go(byte[] b) { var raw = Convert.FromBase64String(Blob);\n Assembly.Load(raw); } }\n"
        self.assertEqual(self.got("csharp", "W.cs", cs), ["WEBSHELL_PATTERN"])

    # admin
    def test_csharp_admin_group_and_authorize_only_controller(self):
        pol = "class A { static void M(WebApplication app) { var g = app.MapGroup(\"/admin\").RequireAuthorization(\"Staff\"); g.MapGet(\"/x\", () => 1); } }\n"
        self.assertEqual(self.got("csharp", "A.cs", pol), [])
        plain = ("class A { static void M(WebApplication app) {\n  var g = app.MapGroup(\"/admin\").RequireAuthorization();\n"
                 "  g.MapGet(\"/stats\", () => 1);\n} }\n")
        self.assertEqual(self.got("csharp", "A.cs", plain), ["ADMIN_ROUTE_NO_ROLE"])
        ctl = "[Authorize]\npublic class AdminHomeController : Controller {\n  public IActionResult Index() => View();\n}\n"
        self.assertEqual(self.got("csharp", "H.cs", ctl), ["ADMIN_ROUTE_NO_ROLE"])

    def test_php_admin_controller_and_symfony_is_granted(self):
        ctl = ("<?php\nclass AdminPostsController extends Controller {\n  public function __construct() { $this->middleware('auth'); }\n"
               "  public function index() { return Post::latest()->get(); }\n}\n")
        self.assertEqual(self.got("php", "AdminPostsController.php", ctl), ["ADMIN_ROUTE_NO_ROLE"])
        sym = ("<?php\n#[IsGranted('IS_AUTHENTICATED_FULLY')]\n#[Route('/admin/tools')]\nclass AdminToolsController {\n"
               "  public function edit() { return 'x'; }\n}\n")
        self.assertEqual(self.got("php", "T.php", sym), ["ADMIN_ROUTE_NO_ROLE"])

    # login detection
    def test_password_check_makes_any_handler_a_login(self):
        code = ("export async function POST(req: Request) {\n  const { email, password } = await req.json();\n"
                "  const u = await db.user.findUnique({ where: { email } });\n"
                "  if (!u || !(await bcrypt.compare(password, u.hash))) return new Response('no', { status: 401 });\n"
                "  return Response.json({ ok: true });\n}\n")
        self.assertEqual(self.got("nodejs", "h.ts", code, {"AUTH_NO_RATE_LIMIT"}), ["AUTH_NO_RATE_LIMIT"])

    def test_reset_token_check_needs_a_limit(self):
        code = ("<?php\nclass ResetCtl { public function reset(Request $request) {\n"
                "  if (hash_equals($row->token, $request->token)) { return 'ok'; }\n} }\n")
        self.assertEqual(self.got("php", "ResetCtl.php", code, {"AUTH_NO_RATE_LIMIT"}), ["AUTH_NO_RATE_LIMIT"])

    # idor / export
    def test_nest_param_lookup(self):
        nest = ("@UseGuards(AuthGuard)\n@Controller('docs')\nexport class DocsController {\n  @Get(':id')\n"
                "  one(@Param('id') id: string) { return this.repo.findOne({ where: { id } }); }\n}\n")
        self.assertEqual(self.got("nodejs", "d.ts", nest, {"IDOR_UNSCOPED_LOOKUP"}), ["IDOR_UNSCOPED_LOOKUP"])

    def test_stream_download_is_an_export(self):
        php = ("<?php\nclass DumpController { public function export() {\n  $rows = Customer::all();\n"
               "  return response()->streamDownload(fn() => print(json_encode($rows)), 'c.json');\n} }\n")
        self.assertEqual(self.got("php", "DumpController.php", php, {"UNBOUNDED_EXPORT"}), ["UNBOUNDED_EXPORT"])

    def test_token_verifying_strategy_is_not_a_login_endpoint(self):
        code = ("export default { async authenticate(ctx) {\n  const token = ctx.request.header.authorization;\n"
                "  const ok = await verifyToken(token);\n  return { authenticated: ok };\n} };\n")
        self.assertEqual(self.got("nodejs", "strategies/admin.ts", code, {"AUTH_NO_RATE_LIMIT"}), [])
        self.assertEqual(self.got("nodejs", "controllers/auth.ts", code, {"AUTH_NO_RATE_LIMIT"}), ["AUTH_NO_RATE_LIMIT"])

    def test_test_setup_and_fixture_server_files_are_test_files(self):
        from vetgate.languages.nodejs.common import is_test_file
        for n in ("vitest.setup.ts", "vitest-setup.ts", "jest.setup.js", "setup-tests.ts", "test-server.ts", "mock-server.js"):
            self.assertTrue(is_test_file(Path("pkg/" + n)), n)
        for n in ("setup.ts", "server.ts", "auth.ts"):
            self.assertFalse(is_test_file(Path("pkg/" + n)), n)

    def test_readable_identifiers_and_test_credentials_are_not_secrets(self):
        from vetgate.languages.nodejs.security import _looks_secret
        for v in ("n8n_api_", "n8n-test-secret", "N8N_LICENSE_ACTIVATION_KEY", "n8n_acl_test_password"):
            self.assertFalse(_looks_secret(v), v)
        for v in ("sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc", "a8f3k2j9d0s7h6g5f4"):
            self.assertTrue(_looks_secret(v), v)

    def test_log_name_check_is_linear_on_long_identifiers(self):
        import time
        name = "aB" * 40 + "x"
        code = "function f(a) { console.log(%s); }\n" % ("{ " + name + " }")
        t0 = time.time()
        self.got("nodejs", "l.js", code)
        self.assertLess(time.time() - t0, 2.0)

    # uploads (the finding exists before PATH_TRAVERSAL takes the same line)
    def test_file_put_contents_and_form_data_name_reach_the_upload_rule(self):
        from vetgate import web
        from vetgate.payments import Unit
        php = Unit(name="save", context="Imp", text="$n = $_FILES['f']['name'];\nfile_put_contents('/var/www/static/' . $n, 'x');",
                   line=1, endpoint=True, roots=set(), money=set(), guard_text="")
        self.assertEqual(len(web.unsafe_file_upload(php, php.text, "php", "m")), 1)
        js = Unit(name="POST", context="POST", text="const file = form.get('file');\nawait writeFile(`./public/${file.name}`, b);",
                  line=1, endpoint=True, roots=set(), money=set(), guard_text="")
        self.assertEqual(len(web.unsafe_file_upload(js, js.text, "nodejs", "m")), 1)


if __name__ == "__main__":
    unittest.main()
