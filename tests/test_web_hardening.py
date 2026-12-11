"""Hardening rules: CSRF_MISSING, cookie attributes, security headers, cryptographic misuse (C#, Node, PHP).

Every rule has vulnerable and healthy cases side by side; the healthy ones must stay silent."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages import csharp, nodejs, php  # noqa: E402


def run(pack, tmp_path, name: str, code: str, rules=None) -> list[dict]:
    (tmp_path / ".git").mkdir(exist_ok=True)  # pins the project root: absence rules walk it, never a parent of tmp
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    findings, _ = pack.analyze(p, p.read_bytes(), ["security"], {})
    return [f for f in findings if rules is None or f["rule"] in rules]


def cs(tmp_path, code: str, rule: str):
    return run(csharp, tmp_path, "C.cs", "using System;\nusing Microsoft.AspNetCore.Mvc;\n" + code, {rule})


def js(tmp_path, code: str, rule: str, name="a.js"):
    return run(nodejs, tmp_path, name, code, {rule})


def phpf(tmp_path, code: str, rule: str):
    return run(php, tmp_path, "a.php", "<?php\n" + code, {rule})


# ------------------------------------------------------------------ CSRF_MISSING: C#
def test_cs_csrf_flags_post_without_token(tmp_path):
    f = cs(tmp_path, "public class A : Controller { [HttpPost] public IActionResult P(int id) { return View(); } }",
           "CSRF_MISSING")
    assert len(f) == 1 and f[0]["severity"] == "low"


def test_cs_csrf_medium_when_a_sibling_validates(tmp_path):
    f = cs(tmp_path, "public class A : Controller {"
                     " [HttpPost][ValidateAntiForgeryToken] public IActionResult P() { return View(); }"
                     " [HttpPost] public IActionResult Q() { return View(); } }", "CSRF_MISSING")
    assert [x["severity"] for x in f] == ["medium"]


@pytest.mark.parametrize("code", [
    "public class A : Controller { [HttpPost][ValidateAntiForgeryToken] public IActionResult P() { return View(); } }",
    "[ValidateAntiForgeryToken] public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
    "[AutoValidateAntiforgeryToken] public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
    "public class A : Controller { [HttpPost][IgnoreAntiforgeryToken] public IActionResult P() { return View(); } }",
    "public class A : Controller { [HttpGet] public IActionResult P() { return View(); } }",
    "[ApiController] public class A : ControllerBase { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : ControllerBase { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost] public IActionResult P([FromBody] Foo f) { return Ok(); } }",
    "public class A : Controller { [HttpPost] public ActionResult<Foo> P(Foo f) { return Ok(); } }",
    "[Route(\"api/[controller]\")] public class A : Controller { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost(\"stripe-webhook\")] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost][Authorize(AuthenticationSchemes = \"Bearer\")] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost] public IActionResult P() { _af.ValidateRequestAsync(HttpContext); return Ok(); } }",
    "public class S { void C(IServiceCollection s) { s.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute())); } }"
    " public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
])
def test_cs_csrf_quiet(tmp_path, code):
    assert cs(tmp_path, code, "CSRF_MISSING") == []


def test_cs_csrf_quiet_when_project_has_global_filter(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "Startup.cs").write_text(
        "class S { void C(IServiceCollection s) { s.AddMvc(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute())); } }")
    f = cs(tmp_path, "public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
           "CSRF_MISSING")
    assert f == []


# ------------------------------------------------------------------ CSRF_MISSING: Node
SESSION_APP = ("const express = require('express'); const session = require('express-session');\n"
               "const app = express(); app.use(session({ secret: process.env.S }));\n")


def test_js_csrf_flags_session_post_once(tmp_path):
    code = SESSION_APP + ("app.post('/a', (req, res) => { req.session.x = req.body.x; res.end(); });\n"
                          "app.post('/b', (req, res) => { res.end(); });\n")
    f = js(tmp_path, code, "CSRF_MISSING")
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("extra", [
    "const csrf = require('csurf'); app.use(csrf());\n",
    "app.use(session({ secret: 's', cookie: { sameSite: 'strict' } }));\n",
    "app.use(session({ secret: 's', cookie: { sameSite: 'lax' } }));\n",
    "const lusca = require('lusca'); app.use(lusca.csrf());\n",
    "const jwt = require('jsonwebtoken');\n",
])
def test_js_csrf_quiet_with_protection(tmp_path, extra):
    code = SESSION_APP + extra + "app.post('/a', (req, res) => { res.end(); });\n"
    assert js(tmp_path, code, "CSRF_MISSING") == []


def test_js_csrf_quiet_without_session(tmp_path):
    code = "const express = require('express'); const app = express();\napp.post('/a', (req, res) => res.end());\n"
    assert js(tmp_path, code, "CSRF_MISSING") == []


def test_js_csrf_quiet_when_project_uses_csrf(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "app.js").write_text("const csurf = require('csurf'); module.exports = csurf();\n")
    code = ("const express = require('express'); const router = express.Router();\n"
            "router.post('/a', (req, res) => { req.session.x = 1; res.end(); });\n")
    assert js(tmp_path, code, "CSRF_MISSING", name="routes.js") == []


# ------------------------------------------------------------------ CSRF_MISSING: PHP
def test_php_csrf_except_star(tmp_path):
    f = phpf(tmp_path, "class V extends Middleware { protected $except = ['*']; } // VerifyCsrfToken", "CSRF_MISSING")
    assert [x["severity"] for x in f] == ["medium"]


def test_php_csrf_except_webhook_ok(tmp_path):
    assert phpf(tmp_path, "class V extends Middleware { protected $except = ['stripe/*']; } // VerifyCsrfToken",
                "CSRF_MISSING") == []


def test_php_csrf_validate_tokens_star(tmp_path):
    f = phpf(tmp_path, "$m->validateCsrfTokens(except: ['*']); // csrf", "CSRF_MISSING")
    assert len(f) == 1


def test_php_csrf_without_middleware(tmp_path):
    bad = phpf(tmp_path, "Route::post('/a', 'C@a')->withoutMiddleware([VerifyCsrfToken::class]);", "CSRF_MISSING")
    ok = phpf(tmp_path, "Route::post('/a', 'C@a')->withoutMiddleware(['throttle']);", "CSRF_MISSING")
    assert len(bad) == 1 and bad[0]["severity"] == "low" and ok == []


def test_php_csrf_without_middleware_sso_routes_quiet(tmp_path):
    for route in ("/saml2/acs", "/webhooks/stripe", "/oauth/callback", "/hooks/github"):
        code = f"Route::post('{route}', 'C@a')->withoutMiddleware([VerifyCsrfToken::class]);"
        assert phpf(tmp_path, code, "CSRF_MISSING") == [], route


def test_php_symfony_csrf_protection_false_is_not_reported(tmp_path):
    code = "class T extends AbstractType { function configureOptions($r) { $r->setDefaults(['csrf_protection' => false]); } }"
    assert phpf(tmp_path, code, "CSRF_MISSING") == []  # API / headless forms disable it on purpose


@pytest.mark.parametrize("html,expected", [
    ('<form method="POST" action="/x"><input name="a"></form>', 1),
    ("<form method='post'><input></form>", 1),
    ('<form method="POST" action="/x">@csrf<input></form>', 0),
    ('<form method="POST">{{ csrf_field() }}</form>', 0),
    ('<form method="POST"><input type="hidden" name="_token" value="{{ csrf_token() }}"></form>', 0),
    ('<form method="GET" action="/s"><input></form>', 0),
    ('<form method="POST" action="https://pay.example.com/x"><input></form>', 0),
    ('<form method="POST" wire:submit="save"><input></form>', 0),
    ('<form method="POST">@include("p.token")</form>', 0),
    ('{{-- <form method="POST"><input></form> --}}', 0),
    ('<form component="ajax-form" method="POST" action="/x"><input></form>', 0),
    ('<form method="POST" data-turbo="true"><input></form>', 0),
])
def test_blade_form_csrf(tmp_path, html, expected):
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / "v.blade.php"
    p.write_text(html, encoding="utf-8")
    findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
    assert len([f for f in findings if f["rule"] == "CSRF_MISSING"]) == expected


# ------------------------------------------------------------------ INSECURE_COOKIE attributes
def cs_cookie(tmp_path, body: str):
    code = ("using System; using Microsoft.AspNetCore.Http;\nclass C { void M(HttpResponse r) {\n" + body + "\n} }\n")
    return run(csharp, tmp_path, "C.cs", code, {"INSECURE_COOKIE"})


@pytest.mark.parametrize("body", [
    'var o = new CookieOptions { SameSite = SameSiteMode.None }; r.Cookies.Append("auth_token", "x", o);',
    'var o = new CookieOptions(); o.Domain = ".example.com"; r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(2); r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.MaxAge = TimeSpan.FromDays(365); r.Cookies.Append("auth", "x", o);',
])
def test_cs_cookie_attrs_flagged(tmp_path, body):
    f = cs_cookie(tmp_path, body)
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("body", [
    'var o = new CookieOptions { SameSite = SameSiteMode.Lax }; r.Cookies.Append("auth_token", "x", o);',
    'var o = new CookieOptions { SameSite = SameSiteMode.None }; r.Cookies.Append("widget_theme", "x", o);',
    'var o = new CookieOptions(); o.Domain = "app.example.com"; r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(1); r.Cookies.Append("remember_me", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddDays(7); r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(1); r.Cookies.Append("culture", "es", o);',
    'var o = new CookieOptions(); o.MaxAge = TimeSpan.FromDays(365); r.Cookies.Append("csrf_token", "x", o);',
])
def test_cs_cookie_attrs_quiet(tmp_path, body):
    assert cs_cookie(tmp_path, body) == []


@pytest.mark.parametrize("opts", ["sameSite: 'none'", "domain: '.example.com'", "maxAge: 1000 * 60 * 60 * 24 * 90",
                                  "maxAge: 31536000000"])
def test_js_session_cookie_attrs_flagged(tmp_path, opts):
    code = f"const session = require('express-session'); app.use(session({{ secret: 's', cookie: {{ {opts} }} }}));\n"
    f = js(tmp_path, code, "INSECURE_COOKIE")
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("opts", ["sameSite: 'lax'", "sameSite: 'strict'", "domain: 'app.example.com'",
                                  "maxAge: 1000 * 60 * 60 * 24", "maxAge: 1000 * 60 * 60 * 24 * 30", "maxAge: ttl"])
def test_js_session_cookie_attrs_quiet(tmp_path, opts):
    code = f"const session = require('express-session'); app.use(session({{ secret: 's', cookie: {{ {opts} }} }}));\n"
    assert js(tmp_path, code, "INSECURE_COOKIE") == []


def test_js_res_cookie_attrs(tmp_path):
    bad = js(tmp_path, "app.get('/', (req, res) => { res.cookie('session_id', 'x', { sameSite: 'none', secure: true }); });",
             "INSECURE_COOKIE")
    ok1 = js(tmp_path, "app.get('/', (req, res) => { res.cookie('theme', 'x', { sameSite: 'none', secure: true }); });",
             "INSECURE_COOKIE")
    ok2 = js(tmp_path, "obj.cookie('session_id', 'x', { sameSite: 'none' });", "INSECURE_COOKIE")
    assert len(bad) == 1 and ok1 == [] and ok2 == []


def test_php_cookie_ini_and_options(tmp_path):
    cases = {
        "ini_set('session.cookie_secure', '0');": ("medium", 1),
        "ini_set('session.cookie_httponly', 0);": ("medium", 1),
        "ini_set('session.cookie_samesite', 'None');": ("low", 1),
        "ini_set('session.cookie_domain', '.example.com');": ("low", 1),
        "ini_set('session.cookie_secure', '1');": (None, 0),
        "ini_set('session.cookie_samesite', 'Lax');": (None, 0),
        "ini_set('display_errors', '0');": (None, 0),
        "setcookie('sid', $v, ['samesite' => 'None', 'secure' => true, 'httponly' => true]);": ("low", 1),
        "setcookie('sid', $v, ['samesite' => 'Strict', 'secure' => true, 'httponly' => true]);": (None, 0),
        "$cors = ['samesite' => 'None'];": (None, 0),
    }
    for code, (sev, n) in cases.items():
        f = phpf(tmp_path, code, "INSECURE_COOKIE")
        assert len(f) == n, code
        if n:
            assert f[0]["severity"] == sev, code


def test_php_laravel_session_config(tmp_path):
    base = ("<?php\nreturn [ 'driver' => 'file', 'cookie' => 'laravel_session', 'expire_on_close' => false,\n %s ];\n")
    for entry, n in [("'lifetime' => 525600, 'same_site' => 'lax',", 1), ("'lifetime' => 120, 'same_site' => 'none',", 1),
                     ("'lifetime' => 120, 'same_site' => 'lax', 'domain' => '.example.com',", 1),
                     ("'lifetime' => 120, 'same_site' => 'lax', 'domain' => null,", 0),
                     ("'lifetime' => env('SESSION_LIFETIME', 120), 'same_site' => 'lax',", 0)]:
        (tmp_path / ".git").mkdir(exist_ok=True)
        p = tmp_path / "x.php"
        p.write_text(base % entry)
        findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
        assert len([f for f in findings if f["rule"] == "INSECURE_COOKIE"]) == n, entry
    # a non-session array with the same keys does not count
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / "y.php"
    p.write_text("<?php\n$x = ['lifetime' => 525600, 'same_site' => 'none'];\n")
    findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
    assert [f for f in findings if f["rule"] == "INSECURE_COOKIE"] == []


# ------------------------------------------------------------------ web.config
def test_web_config_flags(tmp_path):
    from vetgate.languages import config
    text = ('<configuration><system.web><httpCookies requireSSL="false" httpOnlyCookies="false" />\n'
            '<forms loginUrl="~/L" requireSSL="false" /></system.web></configuration>\n')
    expect = {"web.config": "low", "web.Release.config": "medium", "web.Production.config": "medium",
              "web.Debug.config": None, "web.Development.config": None}
    for name, sev in expect.items():
        f, _ = config.analyze(tmp_path / name, text.encode(), ["security"], {})
        got = {x["severity"] for x in f if x["rule"] == "INSECURE_COOKIE"}
        assert got == ({sev} if sev else set()), name
    ok, _ = config.analyze(tmp_path / "web.config", b'<httpCookies requireSSL="true" httpOnlyCookies="true" />', ["security"], {})
    assert [x for x in ok if x["rule"] == "INSECURE_COOKIE"] == []
    hdr, _ = config.analyze(tmp_path / "web.config", b'<add name="X-Frame-Options" value="ALLOWALL" />', ["security"], {})
    assert [x["rule"] for x in hdr] == ["SECURITY_HEADER_DISABLED"]
    other, _ = config.analyze(tmp_path / "app.config", text.encode(), ["security"], {})
    assert [x for x in other if x["rule"] == "INSECURE_COOKIE"] == []
# ------------------------------------------------------------------ security headers
def test_cs_headers_missing_and_present(tmp_path):
    pages = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddControllersWithViews();\n"
             "var app = builder.Build(); app.UseHttpsRedirection(); app.UseRouting(); app.MapDefaultControllerRoute(); app.Run();\n")
    f = run(csharp, tmp_path, "Program.cs", pages, {"SECURITY_HEADER_MISSING"})
    assert len(f) == 2 and {x["severity"] for x in f} == {"low"}
    hsts = pages.replace("app.UseHttpsRedirection();", "app.UseHsts(); app.UseHttpsRedirection();")
    assert len(run(csharp, tmp_path, "P2.cs", hsts, {"SECURITY_HEADER_MISSING"})) == 1
    both = hsts.replace("app.UseRouting();", 'app.Use(async (c, n) => { c.Response.Headers["X-Frame-Options"] = "DENY"; await n(); }); app.UseRouting();')
    assert run(csharp, tmp_path, "P3.cs", both, {"SECURITY_HEADER_MISSING"}) == []
    api = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddControllers();\n"
           "var app = builder.Build(); app.UseRouting(); app.MapControllers(); app.Run();\n")
    assert run(csharp, tmp_path, "P4.cs", api, {"SECURITY_HEADER_MISSING"}) == []
    # HSTS is a browser instruction: an API-only app (the Web API template) redirecting to HTTPS is not reported
    api_https = api.replace("app.UseRouting();", "app.UseHttpsRedirection(); app.UseRouting();")
    assert run(csharp, tmp_path, "P5.cs", api_https, {"SECURITY_HEADER_MISSING"}) == []
    static = api_https.replace("app.UseRouting();", "app.UseStaticFiles(); app.UseRouting();")
    assert len(run(csharp, tmp_path, "P6.cs", static, {"SECURITY_HEADER_MISSING"})) == 1


def test_cs_headers_quiet_when_project_sets_them_elsewhere(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "SecurityHeaders.cs").write_text('class H { void A(HttpContext c) { c.Response.Headers["X-Frame-Options"] = "DENY"; } '
                                                 'void B(HttpContext c) { c.Response.Headers["Strict-Transport-Security"] = "max-age=1"; } }')
    pages = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddRazorPages();\n"
             "var app = builder.Build(); app.UseHttpsRedirection(); app.UseRouting(); app.MapRazorPages(); app.Run();\n")
    assert run(csharp, tmp_path, "Program.cs", pages, {"SECURITY_HEADER_MISSING"}) == []


def test_js_headers_missing_and_present(tmp_path):
    html = ("const express = require('express'); const https = require('https');\nconst app = express();\n"
            "app.get('/', (req, res) => res.render('i'));\nhttps.createServer({}, app).listen(443);\n")
    f = js(tmp_path, html, "SECURITY_HEADER_MISSING")
    assert len(f) == 2
    assert js(tmp_path, html.replace("const app = express();", "const app = express(); app.use(require('helmet')());"),
              "SECURITY_HEADER_MISSING", name="b.js") == []
    api = "const express = require('express'); const app = express();\napp.get('/a', (req, res) => res.json({}));\n"
    assert js(tmp_path, api, "SECURITY_HEADER_MISSING", name="c.js") == []


@pytest.mark.parametrize("opts,n", [("frameguard: false", 1), ("hsts: false", 1), ("noSniff: false", 1),
                                    ("contentSecurityPolicy: false", 0), ("frameguard: { action: 'deny' }", 0),
                                    ("contentSecurityPolicy: { directives: {} }", 0), ("xssFilter: false", 0),
                                    ("hidePoweredBy: false", 0)])
def test_js_helmet_disabled(tmp_path, opts, n):
    code = f"const helmet = require('helmet'); app.use(helmet({{ {opts} }}));\n"
    assert len(js(tmp_path, code, "SECURITY_HEADER_DISABLED")) == n


def test_js_helmet_dev_switch_quiet(tmp_path):
    code = "app.use(helmet({ contentSecurityPolicy: process.env.NODE_ENV === 'production' ? undefined : false }));\n"
    assert js(tmp_path, code, "SECURITY_HEADER_DISABLED") == []


def test_js_frame_header_calls(tmp_path):
    bad = "app.get('/', (req, res) => { res.setHeader('X-Frame-Options', 'ALLOWALL'); res.removeHeader('X-Frame-Options'); });\n"
    ok = "app.get('/', (req, res) => { res.setHeader('X-Frame-Options', 'DENY'); res.removeHeader('X-Powered-By'); });\n"
    assert len(js(tmp_path, bad, "SECURITY_HEADER_DISABLED")) == 2
    assert js(tmp_path, ok, "SECURITY_HEADER_DISABLED", name="b.js") == []


# ------------------------------------------------------------------ WEAK_CRYPTO variants
def cs_crypto(tmp_path, body: str):
    code = "using System.Security.Cryptography; class C { void M(Aes aes, RSA rsa, byte[] data) {\n" + body + "\n} }\n"
    return run(csharp, tmp_path, "C.cs", code, {"WEAK_CRYPTO"})


@pytest.mark.parametrize("body", [
    "aes.Mode = CipherMode.ECB;",
    "aes.EncryptEcb(data, PaddingMode.PKCS7);",
    "aes.IV = new byte[16];",
    "aes.IV = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };",
    'aes.IV = System.Text.Encoding.UTF8.GetBytes("0123456789abcdef");',
    'var iv = new byte[16]; aes.IV = iv;',
    'var iv = Convert.FromBase64String("AAAAAAAAAAAAAAAAAAAAAA=="); aes.CreateEncryptor(aes.Key, iv);',
    "var r = RSA.Create(1024);",
    "var r = new RSACryptoServiceProvider(512);",
    "rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);",
    "rsa.Decrypt(data, RSAEncryptionPadding.Pkcs1);",
    "var p = new Org.BouncyCastle.Crypto.Parameters.AeadParameters(key, 64, nonce);",
])
def test_cs_crypto_flagged(tmp_path, body):
    assert len(cs_crypto(tmp_path, body)) == 1


@pytest.mark.parametrize("body", [
    "aes.Mode = CipherMode.CBC;",
    "aes.GenerateIV(); aes.EncryptCbc(data, aes.IV);",
    "var iv = new byte[16]; RandomNumberGenerator.Fill(iv); aes.IV = iv;",
    "var iv = new byte[16]; stream.Read(iv, 0, 16); aes.IV = iv;",
    "var iv = RandomNumberGenerator.GetBytes(16); aes.IV = iv;",
    "aes.IV = data;",
    "var r = RSA.Create(2048);",
    "var r = new RSACryptoServiceProvider(4096);",
    "rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);",
    "rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);",
    "var p = new Org.BouncyCastle.Crypto.Parameters.AeadParameters(key, 128, nonce);",
    "var s = \"CipherMode.ECB\";",
])
def test_cs_crypto_quiet(tmp_path, body):
    assert cs_crypto(tmp_path, body) == []


def test_cs_ecb_pragma_ack(tmp_path):
    code = ("using System.Security.Cryptography; class C { void M(Aes aes) {\n#pragma warning disable CA5358\n"
            "aes.Mode = CipherMode.ECB;\n#pragma warning restore CA5358\n} }\n")
    assert run(csharp, tmp_path, "C.cs", code, {"WEAK_CRYPTO"}) == []


def js_crypto(tmp_path, body: str, name="a.js"):
    return js(tmp_path, "const crypto = require('crypto');\n" + body + "\n", "WEAK_CRYPTO", name)


@pytest.mark.parametrize("body", [
    "crypto.createCipheriv('aes-128-ecb', key, null);",
    "crypto.createDecipheriv('AES-256-ECB', key, null);",
    "crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16));",
    "crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16, 0));",
    "crypto.createCipheriv('aes-256-cbc', key, '0123456789abcdef');",
    "crypto.createCipheriv('aes-256-cbc', key, Buffer.from('0123456789abcdef'));",
    "const IV = Buffer.from('0123456789abcdef'); crypto.createCipheriv('aes-256-cbc', key, IV);",
    "const iv = new Uint8Array(16); crypto.createCipheriv('aes-256-cbc', key, iv);",
    "crypto.createCipher('aes-256-cbc', password);",
    "crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 4 });",
    "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
    "crypto.generateKeyPair('rsa', { modulusLength: 512 }, cb);",
    "new NodeRSA({ b: 1024 });",
    "forge.pki.rsa.generateKeyPair({ bits: 1024 });",
    "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);",
    "crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);",
    "CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.ECB });",
    "CryptoJS.AES.encrypt(m, k, { iv: CryptoJS.enc.Utf8.parse('0123456789abcdef') });",
    "new NodeRSA(k, { encryptionScheme: 'pkcs1' });",
    "key.encrypt(data, 'RSAES-PKCS1-V1_5');",
])
def test_js_crypto_flagged(tmp_path, body):
    assert len(js_crypto(tmp_path, body)) == 1


@pytest.mark.parametrize("body", [
    "crypto.createCipheriv('aes-256-cbc', key, crypto.randomBytes(16));",
    "const iv = crypto.randomBytes(16); crypto.createCipheriv('aes-256-cbc', key, iv);",
    "function f(key, iv) { return crypto.createCipheriv('aes-256-cbc', key, iv); }",
    "const iv = Buffer.from(process.env.IV, 'hex'); crypto.createCipheriv('aes-256-cbc', key, iv);",
    "let iv = Buffer.alloc(16); iv = crypto.randomBytes(16); crypto.createCipheriv('aes-256-cbc', key, iv);",
    "crypto.createCipheriv('aes-256-gcm', key, iv);",
    "crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });",
    "forge.cipher.createCipher('AES-CBC', key);",
    "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });",
    "forge.pki.rsa.generateKeyPair({ bits: 3072 });",
    "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, buf);",
    "crypto.privateEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);",
    "CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.CBC });",
    "const label = 'aes-ecb is bad';",
])
def test_js_crypto_quiet(tmp_path, body):
    assert js_crypto(tmp_path, body) == []


def php_crypto(tmp_path, body: str):
    return phpf(tmp_path, "class C { const IV = 'abcdefghijklmnop'; function m($d, $k, $iv) {\n" + body + "\n} }\n",
                "WEAK_CRYPTO")


@pytest.mark.parametrize("body,sev", [
    ("openssl_encrypt($d, 'aes-128-ecb', $k);", "medium"),
    ("openssl_decrypt($d, 'AES-256-ECB', $k);", "medium"),
    ("mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB);", "medium"),
    ("openssl_encrypt($d, 'aes-256-cbc', $k, 0, '1234567890123456');", "medium"),
    ("$v = str_repeat(\"\\0\", 16); openssl_encrypt($d, 'aes-256-cbc', $k, 0, $v);", "medium"),
    ("openssl_decrypt($d, 'aes-256-cbc', $k, 0, self::IV);", "medium"),
    ("openssl_encrypt($d, 'aes-256-cbc', $k);", "medium"),
    ("openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag, '', 4);", "medium"),
    ("openssl_pkey_new(['private_key_bits' => 1024]);", "medium"),
    ("openssl_public_encrypt($d, $o, $k, OPENSSL_PKCS1_PADDING);", "medium"),
    ("openssl_private_decrypt($d, $o, $k, OPENSSL_PKCS1_PADDING);", "medium"),
    ("openssl_public_encrypt($d, $o, $k);", "low"),
    ("$rsa->setEncryptionMode(RSA::ENCRYPTION_PKCS1);", "medium"),
])
def test_php_crypto_flagged(tmp_path, body, sev):
    f = php_crypto(tmp_path, body)
    assert len(f) == 1 and f[0]["severity"] == sev


@pytest.mark.parametrize("body", [
    "openssl_encrypt($d, 'aes-256-cbc', $k, 0, $iv);",
    "$v = random_bytes(16); openssl_encrypt($d, 'aes-256-cbc', $k, 0, $v);",
    "$v = openssl_random_pseudo_bytes(16); openssl_encrypt($d, 'aes-256-cbc', $k, 0, $v);",
    "openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag, '', 16);",
    "openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);",
    "openssl_pkey_new(['private_key_bits' => 4096]);",
    "openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);",
    "openssl_public_encrypt($d, $o, $k, OPENSSL_PKCS1_OAEP_PADDING);",
    "openssl_private_encrypt($d, $o, $k);",
    "$rsa->setEncryptionMode(RSA::ENCRYPTION_OAEP);",
    "$x = 'aes-128-ecb';",
])
def test_php_crypto_quiet(tmp_path, body):
    assert php_crypto(tmp_path, body) == []




# ------------------------------------------------------------------ project walk: full scan / commit vs hook / --diff
DIFF_MODES = [{"scope": "diff"}, {"project_walk": False}]  # hook, --diff / --files-from
CS_POST = "using Microsoft.AspNetCore.Mvc;\npublic class A : Controller { [HttpPost] public IActionResult P() { return View(); } }"
CS_PAGES = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddRazorPages();\n"
            "var app = builder.Build(); app.UseHttpsRedirection(); app.UseRouting(); app.MapRazorPages(); app.Run();\n")
JS_ROUTES = ("const express = require('express'); const router = express.Router();\n"
             "router.post('/a', (req, res) => { req.session.x = 1; res.end(); });\n")
JS_APP = SESSION_APP + "app.post('/a', (req, res) => { req.session.x = 1; res.end(); });\n"


def run_opts(pack, tmp_path, name, code, rule, options):
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    findings, _ = pack.analyze(p, p.read_bytes(), ["security"], options)
    return [f for f in findings if f["rule"] == rule]


@pytest.mark.parametrize("options", DIFF_MODES)
def test_walk_off_csrf_in_a_controller_is_silent(tmp_path, options):
    assert len(run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", {})) == 1  # full scan / commit: reported
    assert run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", options) == []
    assert run_opts(nodejs, tmp_path, "routes.js", JS_ROUTES, "CSRF_MISSING", options) == []


@pytest.mark.parametrize("options", DIFF_MODES)
def test_walk_off_config_file_is_still_evaluated_in_file(tmp_path, options):
    assert len(run_opts(csharp, tmp_path, "Program.cs", CS_PAGES, "SECURITY_HEADER_MISSING", options)) == 2
    assert len(run_opts(nodejs, tmp_path, "app.js", JS_APP, "CSRF_MISSING", options)) == 1
    html = ("const express = require('express');\nconst app = express();\napp.get('/', (req, res) => res.render('i'));\n")
    assert len(run_opts(nodejs, tmp_path, "server.js", html, "SECURITY_HEADER_MISSING", options)) == 1


def test_walk_off_never_touches_the_project(tmp_path, monkeypatch):
    from vetgate import projectfacts
    calls = []
    monkeypatch.setattr(projectfacts, "_walk", lambda root: calls.append(root))
    projectfacts._cache.clear()
    run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", {"scope": "diff"})
    run_opts(csharp, tmp_path, "Program.cs", CS_PAGES, "SECURITY_HEADER_MISSING", {"project_walk": False})
    assert calls == []
    run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", {})
    assert len(calls) == 1  # full scan walks once (cached per root)
    projectfacts._cache.clear()


def test_walk_off_scope_does_not_leak_into_the_next_full_scan(tmp_path):
    run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", {"scope": "diff"})
    assert len(run_opts(csharp, tmp_path, "A.cs", CS_POST, "CSRF_MISSING", {})) == 1


def test_walk_off_cli_diff_and_precommit_flags(tmp_path, capsys):
    from vetgate.cli import main
    (tmp_path / ".git").mkdir()
    (tmp_path / "A.cs").write_text(CS_POST, encoding="utf-8")
    lst = tmp_path / "l.txt"
    lst.write_text("A.cs", encoding="utf-8")
    base = [str(tmp_path), "--focus", "security", "--min-severity", "low", "--format", "compact", "--no-baseline",
            "--no-config", "--no-fail"]

    def reported(*extra):
        capsys.readouterr()
        main(base + list(extra))
        return "CSRF_MISSING" in capsys.readouterr().out
    assert reported() is True                                            # full scan
    assert reported("--files-from", str(lst)) is False                   # --files-from / --diff: touched file only
    assert reported("--files-from", str(lst), "--project-walk") is True  # commit gate (vetgate-pre-commit)


def test_php_laravel_session_config_found_by_path_without_keyword(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / "config" / "session.php"
    p.write_text("<?php\nreturn [\n 'driver' => 'file',\n 'domain' => '.example.com',\n];\n")
    findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
    assert len([f for f in findings if f["rule"] == "INSECURE_COOKIE"]) == 1


# ------------------------------------------------------------------ REDOS (PHP): a preg_match validator must not hide its own subject
def test_php_redos_variable_subject_checked_by_the_same_preg_match(tmp_path):
    code = "$q = $_GET['q'];\nif (preg_match('/^(a+)+$/', $q)) { echo 'ok'; }\n"
    assert len(phpf(tmp_path, code, "REDOS")) == 1


def test_php_redos_constant_variable_stays_quiet(tmp_path):
    code = "$q = 'aaaa!';\nif (preg_match('/^(a+)+$/', $q)) { echo 'ok'; }\n"
    assert phpf(tmp_path, code, "REDOS") == []


def _conn_pw_findings(tmp_path, rel):
    from vetgate.languages import nodejs
    code = ("const knex = require('knex');\n"
            "const opts = { password: process.env.DB_PASSWORD || 'root' };\n"
            "const db = knex({ client: 'mysql2', connection: { host: 'h', password: opts.password } });\n")
    f = tmp_path / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(code)
    findings, _ = nodejs.analyze(f, code.encode(), ["security"], {})
    return [x for x in findings if x["rule"] == "HARDCODED_SECRET"]


def test_js_connection_password_fallback_is_high_in_app_code_low_in_tooling(tmp_path):
    app = _conn_pw_findings(tmp_path, "src/db.js")
    tool = _conn_pw_findings(tmp_path, "scripts/db.js")
    assert [f["severity"] for f in app] == ["high"]
    assert [f["severity"] for f in tool] == ["low"]
