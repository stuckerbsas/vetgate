"""HARDCODED_SECRET in test files (vetgate/testsecret.py): fixture passwords sent to the code under test are quiet,
real-shaped credentials stay at their severity, non-test files are unchanged. All values are synthetic."""
import tempfile
from pathlib import Path

from vetgate.cli import build_parser, run
from vetgate.testsecret import real_credential

GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6"   # provider-shaped, synthetic
AWS = "AKIA" + "Z7Q2W4E6R8T1Y3U5"
ENTROPIC = "q8Vf2LmZ7xR4tN9bW3kP6sJ1hD5gC0aE"     # 32 random-looking characters, no provider prefix


def scan(files: dict[str, str], *extra: str) -> list[tuple[str, int, str, str]]:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".git").mkdir()
        for rel, text in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        args = build_parser().parse_args([d, "--focus", "all", "--min-severity", "low", "--no-baseline",
                                          "--no-config", "--format", "json", "--no-fail", *extra])
        report, _ = run(args)
        return sorted((Path(r["file"]).relative_to(d).as_posix(), f["line"], f["rule"], f["severity"])
                      for r in report["results"] for f in r["findings"])


def secrets(files: dict[str, str]) -> list[tuple[str, int, str]]:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".git").mkdir()  # project root: the C# cross-file index must not walk the temp folder
        for rel, text in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        args = build_parser().parse_args([d, "--focus", "security", "--min-severity", "low", "--no-baseline",
                                          "--no-config", "--format", "json", "--include-tests", "--no-fail"])
        report, _ = run(args)
        return sorted((Path(r["file"]).relative_to(d).as_posix(), f["line"], f["severity"])
                      for r in report["results"] for f in r["findings"] if f["rule"] == "HARDCODED_SECRET")


# ------------------------------------------------------------------ Node / TS
NODE_FIXTURE = """const request = require('supertest');
test('register and login', async () => {
  const password = 'clave-segura-1A9';
  await post('/api/register', { email: 'ana@test.com', password: 'clave-segura-1', name: 'Ana' });
  await post('/api/login', { email: 'nadie@test.com', password: 'Zx9!kq27pw' });
});
"""
NODE_REAL = f"""test('calls github', async () => {{
  const client = new Octokit({{ auth: '{GH}' }});
  const awsKey = '{AWS}';
}});
"""


def test_node_fixture_passwords_quiet_in_test_file_but_reported_in_app_code():
    got = secrets({"test/auth.test.js": NODE_FIXTURE, "src/auth.js": NODE_FIXTURE})
    assert [g for g in got if g[0] == "test/auth.test.js"] == []
    assert any(g[0] == "src/auth.js" and g[2] == "high" for g in got)


def test_node_real_keys_in_test_file_stay_high():
    got = secrets({"test/gh.test.js": NODE_REAL})
    assert ("test/gh.test.js", 3, "high") in got


# ------------------------------------------------------------------ C#
CS_FIXTURE = """public class LoginTests {
    [Fact] public void Logs_in() {
        var cs = "Server=localhost;Database=app;User Id=sa;Password=Fixture123!;";
        var conn = new SqlConnection("Server=localhost;Database=app;User Id=sa;Password=Fixture123!;");
    }
}
"""
CS_REAL = """public class LoginTests {
    [Fact] public void Logs_in() {
        var conn = new SqlConnection("Server=prod-sql.contoso.com;Database=app;User Id=sa;Password=Pr0dPassw0rdX;");
    }
}
"""


def test_csharp_local_fixture_connection_string_quiet_in_test_file():
    got = secrets({"tests/LoginTests.cs": CS_FIXTURE, "src/Db.cs": CS_FIXTURE})
    assert [g for g in got if g[0].startswith("tests/")] == []
    assert any(g[0] == "src/Db.cs" for g in got)


def test_csharp_connection_string_to_remote_host_in_test_file_is_kept():
    got = secrets({"tests/LoginTests.cs": CS_REAL})
    assert ("tests/LoginTests.cs", 3, "high") in got


# ------------------------------------------------------------------ PHP
PHP_FIXTURE = """<?php
class LoginTest extends TestCase {
    public function test_login() {
        $password = 'clave-segura-99';
        $this->post('/login', ['email' => 'ana@test.com', 'password' => 'clave-segura-99']);
    }
}
"""
PHP_REAL = f"""<?php
class GithubTest extends TestCase {{
    public function test_api() {{
        $apiKey = '{ENTROPIC}';
        $token = '{GH}';
    }}
}}
"""


def test_php_fixture_password_quiet_in_test_file():
    got = secrets({"tests/LoginTest.php": PHP_FIXTURE, "app/Login.php": PHP_FIXTURE})
    assert [g for g in got if g[0].startswith("tests/")] == []
    assert any(g[0] == "app/Login.php" for g in got)


def test_php_real_tokens_in_test_file_stay_high():
    got = secrets({"tests/GithubTest.php": PHP_REAL})
    assert ("tests/GithubTest.php", 4, "high") in got  # the high-entropy key


# ------------------------------------------------------------------ classifier boundaries
def test_real_credential_shapes():
    assert real_credential(f"x = '{GH}'")
    assert real_credential(f"k = '{AWS}'")
    assert real_credential("u = 'postgres://app:S3cr3tPw9@db.prod.example.com/app'")
    assert real_credential(f"k = '{ENTROPIC}'")
    assert real_credential("-----BEGIN RSA PRIVATE KEY-----")


def test_fixture_shapes_are_not_real():
    for v in ["password: 'clave-segura-1'", "password: 'xxxxxxxx'", "p = 'Str0ngP@ss!2024'",
              "u = 'postgres://app:S3cr3tPw9@localhost:5432/app'", "u = 'redis://:pw12345@redis:6379'",
              "cs = 'Server=localhost;Password=Fixture123!'", "s = 'test-secret-for-jwt-signing-0123456789'",
              "k = '-----BEGIN FAKE PRIVATE KEY-----'"]:
        assert real_credential(v) is None, v


# ------------------------------------------------------------------ default: test files report real credentials only
STRIPE_LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
RISKY_TEST = """const https = require('https');
const { exec } = require('child_process');
app.get('/run', (req, res) => {
  const agent = new https.Agent({ rejectUnauthorized: false });
  eval(req.query.code);
  exec('ls ' + req.query.dir);
  db.query("SELECT * FROM users WHERE id = " + req.params.id);
  res.send('ok');
});
"""
LIVE_KEY_TEST = f"""test('charges', async () => {{
  const stripe = require('stripe')('{STRIPE_LIVE}');
  const password = 'clave-segura-1';
}});
"""


def test_test_file_is_quiet_by_default_and_fully_scanned_with_include_tests():
    files = {"test/run.test.js": RISKY_TEST, "src/run.js": RISKY_TEST}
    default = scan(files)
    assert [g for g in default if g[0] == "test/run.test.js"] == []
    app_rules = {g[2] for g in default if g[0] == "src/run.js"}
    assert app_rules  # the same code outside a test file is reported
    full = {g[2] for g in scan(files, "--include-tests") if g[0] == "test/run.test.js"}
    assert full == app_rules


def test_real_key_in_test_file_is_reported_by_default():
    got = scan({"test/pay.test.js": LIVE_KEY_TEST})
    assert got == [("test/pay.test.js", 2, "HARDCODED_SECRET", "high")]


def test_hook_scan_follows_the_same_rule():
    from vetgate import hook
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".git").mkdir()
        for rel, text in {"test/run.test.js": RISKY_TEST, "test/pay.test.js": LIVE_KEY_TEST, "src/run.js": RISKY_TEST}.items():
            (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
            (Path(d) / rel).write_text(text, encoding="utf-8")
        assert hook.scan(Path(d) / "test" / "run.test.js", {}) == []
        assert [(f["line"], f["rule"]) for f in hook.scan(Path(d) / "test" / "pay.test.js", {})] == \
            [(2, "HARDCODED_SECRET")]
        assert hook.scan(Path(d) / "src" / "run.js", {})
        assert hook.scan(Path(d) / "test" / "run.test.js", {"include_tests": True})


def test_hook_keeps_test_weakened_in_test_files():
    from vetgate import hook
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".git").mkdir()
        p = Path(d) / "test" / "cart.test.js"
        p.parent.mkdir(parents=True)
        p.write_text("const test = require('node:test');\n"
                     "test.skip('checkout charges the card', async () => {\n"
                     "  const password = 'clave-segura-1';\n"
                     "});\n", encoding="utf-8")
        assert [f["rule"] for f in hook.scan(p, {})] == ["TEST_WEAKENED"]
