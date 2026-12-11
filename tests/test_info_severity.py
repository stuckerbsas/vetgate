"""Informational severity ("info", owner decision 0.15): shown in the full report (text / json / sarif), never shown to
the agent (post-edit hook, compact), never counted in total_findings and never failing a run.
AUTH_NO_RATE_LIMIT is the first info rule. The hook calls here are the default (Bash hook) path, hints=False; the
post-edit hint on login / reset endpoints is covered in test_hook_hints.py."""
import json
from pathlib import Path

import pytest

from vetgate import cli, hook, hookfmt
from vetgate.core import SEVERITY_RANK, finalize, render_compact, render_sarif

LOGIN_CS = """public class LoginController : ControllerBase {
  [HttpPost("login")]
  public async Task<IActionResult> Login(LoginDto d) {
    var r = await _s.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false);
    return Ok();
  }
}
"""
SQLI_CS = """
public class OrdersController : ControllerBase {
  [HttpGet("search")]
  public async Task<IActionResult> Search([FromQuery] string search) {
    var rows = await _db.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Name = '{search}'").ToListAsync();
    return Ok(rows);
  }
}
"""
LOGIN_NODE = """const express = require('express');
const app = express();
app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return res.status(401).end();
  res.json({ ok: true });
});
"""
LOGIN_PHP = ("<?php\nclass LoginController {\n"
             "  public function login($request) { return check($request->password); }\n}\n")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_HOME", str(tmp_path / "vghome"))
    monkeypatch.setenv("VETGATE_NO_LOG", "1")


def _rate(findings):
    return [f for f in findings if f["rule"] == "AUTH_NO_RATE_LIMIT"]


def test_info_is_the_lowest_tier():
    assert SEVERITY_RANK["info"] < SEVERITY_RANK["low"] < SEVERITY_RANK["medium"] < SEVERITY_RANK["high"]
    assert hookfmt.SEVERITY_RANK["info"] < hookfmt.SEVERITY_RANK["low"]


@pytest.mark.parametrize("lang,name,code", [
    ("csharp", "LoginController.cs", LOGIN_CS),
    ("nodejs", "auth.js", LOGIN_NODE),
    ("php", "LoginController.php", LOGIN_PHP),
])
def test_auth_no_rate_limit_is_info_in_every_pack(lang, name, code):
    from vetgate import languages
    pack = languages.get(lang)
    fs, _ = pack.analyze(Path(name), code.encode(), list(pack.FOCUSES), {})
    hits = _rate(fs)
    assert hits and {f["severity"] for f in hits} == {"info"}


def test_finalize_keeps_info_with_low_and_drops_it_above():
    fd = {"rule": "AUTH_NO_RATE_LIMIT", "line": 1, "severity": "info", "engine": "x", "confidence": 1.0}
    assert finalize(Path("a.cs"), [dict(fd)], "low")
    assert finalize(Path("a.cs"), [dict(fd)], "info")
    assert not finalize(Path("a.cs"), [dict(fd)], "medium")
    low = {**fd, "rule": "X", "severity": "low"}
    assert finalize(Path("a.cs"), [dict(low)], "info")  # info threshold: low still passes


def _scan(tmp_path, capsys, code, fmt, *extra):
    p = tmp_path / "LoginController.cs"
    p.write_text(code, encoding="utf-8")
    rc = cli.main([str(p), "--focus", "all", "--format", fmt, "--no-config", "--no-baseline", *extra])
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_cli_json_shows_info_counted_apart_and_exit_zero(tmp_path, capsys):
    rc, out, _ = _scan(tmp_path, capsys, LOGIN_CS, "json")
    report = json.loads(out)
    fs = [f for r in report["results"] for f in r["findings"]]
    assert [(f["rule"], f["severity"]) for f in fs] == [("AUTH_NO_RATE_LIMIT", "info")]
    assert report["total_findings"] == 0 and report["info_findings"] == 1
    assert rc == 0


def test_cli_text_labels_info(tmp_path, capsys):
    rc, out, err = _scan(tmp_path, capsys, LOGIN_CS, "text")
    assert "[INFO] AUTH_NO_RATE_LIMIT" in out
    assert "0 finding(s), 1 info, min-severity=low" in err
    assert rc == 0


def test_cli_compact_hides_info(tmp_path, capsys):
    rc, out, _ = _scan(tmp_path, capsys, LOGIN_CS, "compact")
    assert out.strip() == "OK" and rc == 0


def test_cli_sarif_info_is_note(tmp_path, capsys):
    rc, out, _ = _scan(tmp_path, capsys, LOGIN_CS, "sarif")
    res = json.loads(out)["runs"][0]["results"]
    assert [(r["ruleId"], r["level"], r["properties"]["severity"]) for r in res] == [("AUTH_NO_RATE_LIMIT", "note", "info")]
    assert rc == 0


def test_cli_medium_threshold_drops_info(tmp_path, capsys):
    rc, out, _ = _scan(tmp_path, capsys, LOGIN_CS, "json", "--min-severity", "medium")
    report = json.loads(out)
    assert report["results"] == [] and report["info_findings"] == 0 and rc == 0


def test_cli_info_does_not_hide_real_findings_exit(tmp_path, capsys):
    rc, out, _ = _scan(tmp_path, capsys, LOGIN_CS + SQLI_CS, "json")
    report = json.loads(out)
    assert report["info_findings"] == 1 and report["total_findings"] >= 1 and rc == 1


def test_render_helpers_skip_info_for_agents():
    fd = {"file": "a.cs", "rule": "AUTH_NO_RATE_LIMIT", "line": 3, "severity": "info", "engine": "x", "confidence": 1.0}
    assert render_compact([{"findings": [fd]}]) == "OK"
    assert render_sarif([{"findings": [fd]}])["runs"][0]["results"][0]["level"] == "note"
    assert hookfmt.render("a.cs", "a.cs", [fd], [fd], warnings=[fd]) == ("", [])


def test_hook_never_shows_info_but_keeps_blockers(tmp_path, home):
    p = tmp_path / "LoginController.cs"
    p.write_text(LOGIN_CS + SQLI_CS, encoding="utf-8")
    raw = hook.scan(p, {})
    assert {f["severity"] for f in _rate(raw)} == {"info"}  # the rule fires in the hook's scan: the filter is real
    text, commit = hook.analyze(p, {"session_id": "s-info", "cwd": str(tmp_path)})
    commit()
    assert "FAIL" in text and "SQL_INJ" in text
    assert "AUTH_NO_RATE_LIMIT" not in text and "WARN" not in text  # other lows (ENDPOINT_NO_AUTH) may still show


def test_hook_is_silent_on_info_only_file(tmp_path, home):
    p = tmp_path / "LoginController.cs"
    p.write_text(LOGIN_CS, encoding="utf-8")
    assert _rate(hook.scan(p, {}))
    text, commit = hook.analyze(p, {"session_id": "s-info2", "cwd": str(tmp_path)})
    commit()
    assert text == ""
