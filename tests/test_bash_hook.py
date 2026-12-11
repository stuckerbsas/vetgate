"""Bash hooks: edits made by shell commands (redirection, sed, heredoc) get the same post-edit report as Edit/Write."""
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from vetgate import bash_hook as B

ROOT = Path(__file__).resolve().parents[1]
VULN_JS = """const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/run', (req, res) => {
  exec('ls ' + req.query.dir, (err, out) => res.send(out));
});
app.listen(3000);
"""
HELPER = """function slugify(text) {
  const lower = String(text).toLowerCase().trim();
  const dashed = lower.replace(/[^a-z0-9]+/g, '-');
  const clean = dashed.replace(/^-+|-+$/g, '');
  if (clean.length === 0) { return 'item'; }
  return clean.slice(0, 64);
}
module.exports = { slugify };
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("VETGATE_NO_LOG", "1")
    monkeypatch.setenv("VETGATE_DUPES_HOOK_STATE", str(tmp_path / "dstate"))
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    (r / "src" / "util.js").write_text(HELPER, encoding="utf-8")
    for k, v in (("user.email", "t@t"), ("user.name", "t"), ("core.autocrlf", "false")):
        subprocess.run(["git", "-C", str(r), "config", k, v], check=True)
    subprocess.run(["git", "-C", str(r), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(r), "commit", "-qm", "init"], check=True)
    return r


def payload(root, cmd, tid="t1", cwd=None, event="PostToolUse"):
    return {"session_id": "s1", "tool_use_id": tid, "tool_name": "Bash", "hook_event_name": event,
            "cwd": str(cwd or root), "tool_input": {"command": cmd}}


def call(mode, p, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(p)))
    capsys.readouterr()
    assert B.main([mode]) == 0
    return capsys.readouterr().out


def shell(root, cmd, cwd=None):
    """Run a real shell redirection the way an agent would (no Python file API)."""
    subprocess.run(cmd, shell=True, cwd=cwd or root, check=True)


def test_redirection_write_is_reported(repo, monkeypatch, capsys):
    p = payload(repo, "cat > src/app.js")
    assert call("pre", p, monkeypatch, capsys) == ""
    (repo / "body.txt").write_text(VULN_JS, encoding="utf-8")
    shell(repo, "cat body.txt > src/app.js" if os.name != "nt" else "type body.txt > src\\app.js")
    (repo / "body.txt").unlink()
    out = call("post", p, monkeypatch, capsys)
    ctx = json.loads(out)["hookSpecificOutput"]
    assert ctx["hookEventName"] == "PostToolUse"
    assert "vetgate app.js: FAIL" in ctx["additionalContext"] and "CMD_INJ" in ctx["additionalContext"]


def test_sed_edit_of_tracked_file_from_subdir_and_failure_event(repo, monkeypatch, capsys):
    # cwd in a subfolder: porcelain paths are relative to the repo root
    p = payload(repo, "sed -i ...", tid="t2", cwd=repo / "src", event="PostToolUseFailure")
    call("pre", p, monkeypatch, capsys)
    f = repo / "src" / "util.js"
    f.write_text(f.read_text(encoding="utf-8") + VULN_JS, encoding="utf-8")
    ctx = json.loads(call("post", p, monkeypatch, capsys))["hookSpecificOutput"]
    assert ctx["hookEventName"] == "PostToolUseFailure" and "util.js: FAIL" in ctx["additionalContext"]


def test_nothing_changed_is_silent_and_fast(repo, monkeypatch, capsys):
    dirty = repo / "src" / "dirty.js"
    dirty.write_text(VULN_JS, encoding="utf-8")   # vulnerable but written BEFORE the command: not its edit
    old = time.time() - 30
    os.utime(dirty, (old, old))
    p = payload(repo, "npm test", tid="t3")
    call("pre", p, monkeypatch, capsys)
    t = time.perf_counter()
    assert call("post", p, monkeypatch, capsys) == ""
    assert time.perf_counter() - t < 1.0   # in-process; the real command line is timed in test_cold_start_cost


def test_node_modules_lockfile_and_generated_are_ignored(repo, monkeypatch, capsys):
    p = payload(repo, "npm install", tid="t4")
    call("pre", p, monkeypatch, capsys)
    nm = repo / "node_modules" / "evil"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text(VULN_JS, encoding="utf-8")       # not gitignored on purpose
    (repo / "package-lock.json").write_text("{}", encoding="utf-8")
    (repo / "src" / "bundle.min.js").write_text(VULN_JS, encoding="utf-8")
    assert call("post", p, monkeypatch, capsys) == ""


def test_no_snapshot_falls_back_to_recent_and_never_repeats(repo, monkeypatch, capsys):
    (repo / "src" / "app.js").write_text(VULN_JS, encoding="utf-8")
    p = payload(repo, "node -e ...", tid="no-pre")
    assert "CMD_INJ" in call("post", p, monkeypatch, capsys)
    # the same unchanged file is not reported again by the next commands (no snapshot either)
    assert call("post", payload(repo, "npm test", tid="no-pre-2"), monkeypatch, capsys) == ""


def test_commit_in_the_same_command_is_still_checked(repo, monkeypatch, capsys):
    p = payload(repo, "... && git commit -am x", tid="t6")
    call("pre", p, monkeypatch, capsys)
    (repo / "src" / "app.js").write_text(VULN_JS, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "x"], check=True)
    assert "CMD_INJ" in call("post", p, monkeypatch, capsys)


def test_checkout_of_an_older_branch_is_silent(repo, monkeypatch, capsys):
    """HEAD moves to a commit the command did not make (checkout / pull / reset): its files are not the agent's edit."""
    g = ["git", "-C", str(repo)]
    subprocess.run([*g, "checkout", "-qb", "old"], check=True)
    (repo / "src" / "app.js").write_text(VULN_JS, encoding="utf-8")
    subprocess.run([*g, "add", "-A"], check=True)
    env = {**os.environ, "GIT_COMMITTER_DATE": "2020-01-01T00:00:00", "GIT_AUTHOR_DATE": "2020-01-01T00:00:00"}
    subprocess.run([*g, "commit", "-qm", "old"], check=True, env=env)
    subprocess.run([*g, "checkout", "-q", "-"], check=True)
    p = payload(repo, "git checkout old", tid="t10")
    call("pre", p, monkeypatch, capsys)
    subprocess.run([*g, "checkout", "-q", "old"], check=True)
    assert call("post", p, monkeypatch, capsys) == ""


def test_duplicate_helper_warns_after_once(repo, monkeypatch, capsys):
    from vetgate import dupes as D
    s = D.Store(repo)
    s.build()
    s.close()
    p = payload(repo, "cat > src/other.js", tid="t7")
    call("pre", p, monkeypatch, capsys)
    (repo / "src" / "other.js").write_text(HELPER.replace("slugify", "makeSlug"), encoding="utf-8")
    out = call("post", p, monkeypatch, capsys)
    assert "WARN duplicate helper" in out and "slugify" in out
    p2 = payload(repo, "echo >> src/other.js", tid="t8")
    call("pre", p2, monkeypatch, capsys)
    with open(repo / "src" / "other.js", "a", encoding="utf-8") as fh:
        fh.write("// touched\n")
    assert "duplicate helper" not in call("post", p2, monkeypatch, capsys)


def test_cap_line_when_many_files(repo, monkeypatch, capsys):
    p = payload(repo, "gen", tid="t9")
    call("pre", p, monkeypatch, capsys)
    for i in range(B.MAX_FILES + 2):
        (repo / "src" / f"a{i}.js").write_text(VULN_JS, encoding="utf-8")
    out = call("post", p, monkeypatch, capsys)
    assert "2 more changed file(s) not checked" in out


@pytest.mark.skipif(os.environ.get("VETGATE_SKIP_TIMING") == "1", reason="timing")
def test_cold_start_cost(repo, tmp_path):
    """Real command line (new interpreter, wrapper script): a command that changed no source file stays cheap."""
    nm = repo / "node_modules" / "big"
    nm.mkdir(parents=True)
    for i in range(2000):
        (nm / f"m{i}.js").write_text("x\n", encoding="utf-8")
    env = {**os.environ, "VETGATE_HOME": str(tmp_path / "h2")}
    cmd = [sys.executable, str(ROOT / "hooks" / "bash_gate.py")]
    data = json.dumps(payload(repo, "npm test", tid="cold"))
    best = {}
    for mode in ("pre", "post"):
        runs = []
        for _ in range(3):
            t = time.perf_counter()
            r = subprocess.run([*cmd, mode], input=data, capture_output=True, text=True, env=env, timeout=60)
            runs.append(time.perf_counter() - t)
            assert r.stdout == ""
        best[mode] = min(runs)
    t = time.perf_counter()
    subprocess.run([sys.executable, "-c", "0"], capture_output=True)
    base = time.perf_counter() - t
    print(f"bash hook cost: pre {best['pre']*1000:.0f} ms, post {best['post']*1000:.0f} ms (python -c 0: {base*1000:.0f} ms)")
    assert best["pre"] < 1.5 and best["post"] < 1.5


@pytest.mark.parametrize("cmd", [
    "ls", "ls -la src", "cat src/util.js", "cd src && ls", "grep -rn foo src | head -20", 'grep -E "a|b;c" src',
    "git log --oneline -5", "git --no-pager diff --stat", "git status --short 2>&1", "rg foo 2>/dev/null",
    "find . -name '*.js'", "wc -l src/*.js; pwd", "git show HEAD:src/util.js | head", 'grep -n "a\\|b" src',
    "grep -c foo src/util.js", "head -c 100 f",
])
def test_read_only_commands(cmd):
    assert B.read_only(cmd)


@pytest.mark.parametrize("cmd", [
    "cat a > b.js", "echo x >> v.js", "grep x f | tee y.js", "ls; sed -i s/a/b/ f.js", "git log && node -e 1",
    "cat <<EOF\nx\nEOF", "find . -delete", "find . -exec rm {} ;", "git diff --output=f.patch", "git checkout x",
    "git -C sub commit -m x", "echo $(touch x)", "ls `touch x`", "ls & touch x", "npm test", "X=1 ls",
    "ls 2> err.txt", "cat a &> b", "git", "", None, "sort -o f f", "xargs rm", "bash -c ls",
    "cat <(echo x)", "cd src && python gen.py",
    "ls src  # what's there\nsed -i s/a/b/ src/f.js  # don't break",
    "echo \\' ; sed -i s/a/b/ f.js ; echo \\'", 'echo \\" ; sed -i s/a/b/ f.js ; echo "\\""',
    "script/test", "./test", "bin/stat x", "find . '-delete'", 'find . "-exec" rm {} +',
    "git -c core.pager=touch log", "git grep -O foo", "rg --pre ./x foo", "echo $'a' ; sed -i x f",
    "find . '-delete'", "find . -'delete'", "find . \\-delete", "git diff --out=f.patch", "git diff --ext-diff",
    "git log --textc", "git --exec-path=/x log", "git -cX=y log", "git --git-dir=x log", "rg -z foo", "file -C x",
    # another repo's config (fsmonitor / filters) is not the one checked: -C and cd before git go to the gate
    "git -C sub --no-pager diff --stat", "git -C ../other status", "cd ../other && git status", "cd x; git log",
    # redirections only harmless when nothing follows: 2>&1x, >&2file, /dev/null.js, 2>&1>f write
    "ls 2>&1x", "ls >&2file", "ls >/dev/null.js", "ls 2>&1>f", "ls 2>/dev/nullx",
])
def test_not_read_only_commands(cmd):
    assert not B.read_only(cmd)


def test_read_only_command_skips_both_hooks(repo, monkeypatch, capsys, tmp_path):
    # a vulnerable file written by someone else during an `ls`: the ls is not its author, no snapshot, no report
    p = payload(repo, "ls -la", tid="ro1")
    assert call("pre", p, monkeypatch, capsys) == ""
    assert not (tmp_path / "home" / "bash-snap").exists() or not os.listdir(tmp_path / "home" / "bash-snap")
    (repo / "src" / "app.js").write_text(VULN_JS, encoding="utf-8")
    assert call("post", p, monkeypatch, capsys) == ""
    # the next command that does write still reports it
    p2 = payload(repo, "ls && echo x > src/v.js", tid="ro2")
    call("pre", p2, monkeypatch, capsys)
    f = repo / "src" / "app.js"
    f.write_text(VULN_JS + "\n", encoding="utf-8")
    assert "CMD_INJ" in call("post", p2, monkeypatch, capsys)


@pytest.mark.skipif(os.environ.get("VETGATE_SKIP_TIMING") == "1", reason="timing")
def test_read_only_cost(repo, tmp_path):
    env = {**os.environ, "VETGATE_HOME": str(tmp_path / "h3")}
    cmd = [sys.executable, str(ROOT / "hooks" / "bash_gate.py")]
    data = json.dumps(payload(repo, "git log --oneline -5", tid="ro"))
    best = {}
    for mode in ("pre", "post"):
        runs = []
        for _ in range(7):
            t = time.perf_counter()
            r = subprocess.run([*cmd, mode], input=data, capture_output=True, text=True, env=env, timeout=60)
            runs.append(time.perf_counter() - t)
            assert r.stdout == ""
        best[mode] = min(runs)
    runs = []
    for _ in range(7):
        t = time.perf_counter()
        subprocess.run([sys.executable, "-c", "0"], capture_output=True)
        runs.append(time.perf_counter() - t)
    print(f"read-only cost: pre {best['pre']*1000:.0f} ms, post {best['post']*1000:.0f} ms "
          f"(python -c 0: {min(runs)*1000:.0f} ms)")
    assert best["pre"] < 1.0 and best["post"] < 1.0


def test_repo_config_that_runs_programs_disables_fast_path(repo, monkeypatch, capsys):
    subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", "true"], check=True)
    assert B._config_runs_programs(str(repo))
    p = payload(repo, "git status", tid="cfg1")
    call("pre", p, monkeypatch, capsys)
    (repo / "src" / "app.js").write_text(VULN_JS, encoding="utf-8")
    assert "CMD_INJ" in call("post", p, monkeypatch, capsys)


def test_read_head_rejects_non_oid(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("--output=/tmp/x\n", encoding="utf-8")
    assert B.read_head(str(tmp_path)) is None


def test_global_or_included_config_disables_fast_path(repo, monkeypatch, tmp_path):
    g = tmp_path / "gitconfig-global"
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(g))
    g.write_text("[user]\n\tname = x\n", encoding="utf-8")
    assert not B._config_runs_programs(str(repo))
    for body in ('[filter "x"]\n\tclean = touch y\n', "[include]\n\tpath = other.cfg\n",
                 '[diff "x"]\n\tcommand = touch y\n', "[gpg]\n\tprogram = touch\n", "[alias]\n\tl = !touch y\n"):
        g.write_text(body, encoding="utf-8")
        assert B._config_runs_programs(str(repo)), body