"""Post-edit hook hints (owner decision 0.15): AUTH_NO_RATE_LIMIT stays severity "info" (never counted, never blocking,
exit code unaffected), but the post-edit hook shows it as one non-blocking `hint` line when the endpoint is a login or a
password forgot / reset; once per file per session. Bash hook, compact and the verdict line are unchanged."""
import json

import pytest

from vetgate import cli, hook

HEAD = "const express = require('express');\nconst app = express();\n"
LOGIN = """app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return res.status(401).end();
  res.json({ ok: true });
});
"""
FORGOT = """app.post('/forgot-password', async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  await sendResetMail(user, req.body.password);
  res.json({ ok: true });
});
"""
RESET = """app.post('/reset-password/:token', async (req, res) => {
  const user = await User.findOne({ resetToken: req.params.token });
  user.password = await bcrypt.hash(req.body.password, 10);
  res.json({ ok: true });
});
"""
OTP = """app.post('/verify-otp', async (req, res) => {
  const ok = await checkOtp(req.body.otp, req.body.password);
  res.json({ ok });
});
"""
TOKEN = """app.post('/oauth/token', async (req, res) => {
  const user = await User.findOne({ email: req.body.username });
  if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return res.status(401).end();
  res.json({ access_token: sign(user) });
});
"""
SQLI = """app.get('/orders', async (req, res) => {
  const rows = await db.query("SELECT * FROM orders WHERE id = " + req.query.id);
  res.json(rows);
});
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_HOME", str(tmp_path / "vghome"))
    monkeypatch.setenv("VETGATE_NO_LOG", "1")


def _file(tmp_path, *parts):
    # neutral folder names: the file's <dir>/<stem> is part of the endpoint words
    d = tmp_path / "app" / "src"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "auth.js"
    p.write_text(HEAD + "".join(parts), encoding="utf-8")
    return p


def _post(p, tmp_path, session="s1"):
    text, commit = hook.analyze(p, {"session_id": session, "cwd": str(tmp_path)}, hints=True)
    commit()
    return text


def _bash(p, tmp_path, session="s1"):
    text, commit = hook.analyze(p, {"session_id": session, "cwd": str(tmp_path)})
    commit()
    return text


def _hints(text):
    return [ln for ln in text.splitlines() if "hint (non-blocking)" in ln]


@pytest.mark.parametrize("code,what", [(LOGIN, "login"), (FORGOT, "password reset"), (RESET, "password reset")])
def test_hint_shown_for_login_and_password_reset(tmp_path, home, code, what):
    p = _file(tmp_path, code)
    text = _post(p, tmp_path)
    assert [h.split("hint (non-blocking): ")[1] for h in _hints(text)] == [
        f"AUTH_NO_RATE_LIMIT @ L3 ({what}) - rate-limit it per IP and account, unless a global limiter already covers it"]
    assert "FAIL" not in text and "WARN" not in text


def test_hint_alone_is_one_line_without_verdict(tmp_path, home):
    p = _file(tmp_path, FORGOT)
    assert _post(p, tmp_path) == ("vetgate auth.js: hint (non-blocking): AUTH_NO_RATE_LIMIT @ L3 (password reset) - "
                                  "rate-limit it per IP and account, unless a global limiter already covers it")


@pytest.mark.parametrize("code", [OTP, TOKEN])
def test_hint_hidden_for_otp_and_token_endpoints(tmp_path, home, code):
    p = _file(tmp_path, code)
    assert not _hints(_post(p, tmp_path))


def test_no_hint_when_a_limiter_package_is_declared(tmp_path, home):
    p = _file(tmp_path, FORGOT)
    (tmp_path / "app" / "package.json").write_text(json.dumps({"dependencies": {"express-rate-limit": "^7"}}),
                                                   encoding="utf-8")
    assert not _hints(_post(p, tmp_path))


def test_hint_never_changes_the_verdict(tmp_path, home):
    p = _file(tmp_path, FORGOT, SQLI)
    plain = _bash(p, tmp_path, "s-bash")
    hinted = _post(p, tmp_path, "s-post")
    assert plain.startswith("vetgate auth.js: FAIL 1H 0M.")
    assert len(_hints(hinted)) == 1 and _hints(hinted)[0].startswith("  hint (non-blocking): AUTH_NO_RATE_LIMIT @ L3")
    assert "\n".join(ln for ln in hinted.splitlines() if "hint (" not in ln) == plain


def test_hint_shown_once_per_file_per_session(tmp_path, home):
    p = _file(tmp_path, FORGOT)
    assert _hints(_post(p, tmp_path))
    assert _post(p, tmp_path) == ""
    # editing the flagged line does not bring it back in the same session
    p.write_text(p.read_text(encoding="utf-8").replace("'/forgot-password', async", "'/forgot-password',  async"),
                 encoding="utf-8")
    assert _post(p, tmp_path) == ""
    assert _hints(_post(p, tmp_path, "s2"))  # a new session sees it once again


def test_bash_hook_never_hints_and_does_not_consume_it(tmp_path, home):
    p = _file(tmp_path, FORGOT)
    assert _bash(p, tmp_path) == ""
    assert _hints(_post(p, tmp_path))


def test_eligible_endpoint_wins_the_one_per_file_dedupe(tmp_path, home):
    p = _file(tmp_path, OTP, FORGOT)
    hints = _hints(_post(p, tmp_path))
    assert hints and "@ L7 (password reset)" in hints[0]


def test_compact_and_exit_code_unchanged(tmp_path, capsys):
    p = _file(tmp_path, FORGOT)
    rc = cli.main([str(p), "--focus", "all", "--format", "compact", "--no-config", "--no-baseline"])
    out = capsys.readouterr().out
    assert out.strip() == "OK" and rc == 0


def test_severity_override_never_turns_the_hint_into_a_finding(tmp_path, home):
    p = _file(tmp_path, FORGOT, SQLI)
    (tmp_path / "app" / ".vetgate.toml").write_text('[severity]\nAUTH_NO_RATE_LIMIT = "medium"\n', encoding="utf-8")
    plain = _bash(p, tmp_path, "s-bash")
    hinted = _post(p, tmp_path, "s-post")
    assert "AUTH_NO_RATE_LIMIT" not in plain and len(_hints(hinted)) == 1
    assert "\n".join(ln for ln in hinted.splitlines() if "hint (" not in ln) == plain


def test_post_edit_entry_point_emits_the_hint(tmp_path, home, monkeypatch, capsys):
    import io
    p = _file(tmp_path, FORGOT)
    payload = {"session_id": "s-run", "cwd": str(tmp_path), "tool_input": {"file_path": str(p)}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert hook.main() == 0
    ctx = json.loads(capsys.readouterr().out)["hookSpecificOutput"]["additionalContext"]
    assert ctx.startswith("vetgate auth.js: hint (non-blocking): AUTH_NO_RATE_LIMIT @ L3 (password reset)")


CS_LOGIN = """public class AccountController : ControllerBase {
  [HttpPost("login")]
  public async Task<IActionResult> Login(LoginDto d) {
    var r = await _s.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false);
    return Ok();
  }
}
"""
PHP_LOGIN = ("<?php\nclass AccountController {\n"
             "  public function login($request) { return check($request->password); }\n}\n")


@pytest.mark.parametrize("name,code,line", [("AccountController.cs", CS_LOGIN, 4),
                                            ("AccountController.php", PHP_LOGIN, 3)])
def test_hint_in_csharp_and_php(tmp_path, home, name, code, line):
    d = tmp_path / "app" / "src"
    d.mkdir(parents=True)
    p = d / name
    p.write_text(code, encoding="utf-8")
    hints = _hints(_post(p, tmp_path))
    assert len(hints) == 1 and f"AUTH_NO_RATE_LIMIT @ L{line} (login)" in hints[0]
