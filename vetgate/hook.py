"""Claude Code PostToolUse hook (`vetgate-hook`): run the gate on the file just edited and feed findings back to the agent.

Output (vetgate/hookfmt.py): `vetgate <file>: FAIL nH nM. Resolve blocking issues now.` with one group per rule +
severity (exact lines, one `cause:` and one complete, never-elided `fix:` line; the H and M groups of one rule
are shown as one `H/M RULE xN (aH @ ...; bM @ ...)` group when their cause and fix are identical), or `vetgate <file>: PASS. No blocking fixes required.`
  - blocking findings (medium+, or high+ when .vetgate.toml sets min_severity = "high") anywhere in the file,
    always shown, never deduplicated;
  - low (non-blocking) findings only on lines changed vs git HEAD (all lines if untracked / no git), and only the
    ones not yet shown in this session (vetgate/hookstate.py; per repo with a 12 h TTL when the payload has no
    session_id), summarised per rule, plus one `details:` command for the full report.
  - escalated lows (GATE_BYPASS, TEST_WEAKENED: `escalate` in vetgate/agentic.py) just added on a changed line:
    one `W` group each with cause / fix under a `WARN` header (non-blocking), shown once;
  - a `loop:` line when a rule stayed blocking for hookfmt.LOOP_MIN consecutive runs on the file.
  - informational findings (severity "info") are never counted or blocking and normally not shown; the one exception
    (post-edit hook only, `hints=True`): hookfmt.HINT_RULES on a login / password forgot-reset endpoint, as one
    `hint (non-blocking):` line, once per file per session (the Bash hook never shows it).
Test files (the pack's is_test_file, relative to the repo): only real-shaped credentials (HARDCODED_SECRET kept by
vetgate/testsecret.py) and TEST_WEAKENED / GATE_BYPASS are reported, nothing else, unless .vetgate.toml sets include_tests = true.
A bare PASS line only when the file was just fixed (it had blocking findings). Silent when the file has no
finding at all (and was not failing before in this session) or the file is not handled
by any language pack. The deps focus never runs here. VETGATE_NO_LOG=1 disables the findings log only; the
session state still applies. Never blocks; never fails the edit; any internal error prints nothing.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)


def changed_lines(path: Path) -> set[int] | None:
    """Lines added/modified vs HEAD; None means 'treat every line as changed'."""
    from .gitsafe import run as git
    tracked = git(path.parent, "ls-files", "--error-unmatch", path.name, timeout=5)
    if tracked is None or tracked.returncode != 0:
        return None
    diff = git(path.parent, "diff", "-U0", "HEAD", "--", path.name, timeout=5)
    if diff is None or diff.returncode != 0:
        return None
    lines: set[int] = set()
    for m in HUNK_RE.finditer(diff.stdout):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        lines.update(range(start, start + count))
    return lines


def display_path(path: Path, cwd: str | None) -> str:
    """Path for the `details:` command: relative to the session cwd, else to the git top-level, else absolute
    (a bare file name would not resolve from the agent's cwd); posix slashes."""
    from .gitsafe import toplevel
    p = path.resolve()
    for base in (cwd, toplevel(p.parent)):
        if not base:
            continue
        try:
            return p.relative_to(Path(base).resolve()).as_posix()
        except (ValueError, OSError):
            continue
    return p.as_posix()


def blocking_severity(cfg: dict) -> str:
    return "high" if cfg.get("min_severity") == "high" else "medium"


def scan(path: Path, cfg: dict, hints: bool = False) -> list[dict]:
    from . import languages
    from .config import apply_severity
    from .core import finalize
    lang = languages.for_path(path)
    focus = [x for x in (cfg.get("focus") or ["all"]) if x != "deps"]  # deps (network) never runs in hooks
    # seo is opt-in (never part of "all"); its project-level checks never run in hooks
    active = [x for x in lang.FOCUSES if x in focus or ("all" in focus and x != "seo")]
    from . import testsecret
    tests_only_secrets = not cfg.get("include_tests") and testsecret.is_test(path)
    # a test file: only real-shaped credentials and the test-suite rules (TEST_WEAKENED / GATE_BYPASS) are reported
    # (vetgate/testsecret.py); every focus still runs so those rules can fire, the rest is dropped below
    source = path.read_bytes()
    findings, _ = lang.analyze(path, source, active, {"thresholds": cfg.get("thresholds", {}), "scope": "diff",
                                                     "hints": hints})
    from .core import apply_path_context
    if tests_only_secrets:
        findings = [f for f in testsecret.secrets_only(path, findings, source=source) if not f.get("xfile")]
    else:
        findings = apply_path_context(path, findings, source=source)
    findings = finalize(path, apply_severity(findings, cfg), "low", source, set(cfg.get("disable", [])),
                        strict_ignores=bool(cfg.get("strict_ignores")))
    try:
        from . import baseline
        root = baseline.find_root(path)
        if (root / baseline.DEFAULT_NAME).is_file():
            findings, _ = baseline.filter_new(findings, baseline.load(root / baseline.DEFAULT_NAME), root)
    except Exception:  # noqa: BLE001  (a broken baseline must not hide the gate)
        pass
    return findings


def run() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    if not isinstance(payload, dict):
        return 0
    tool_input = payload.get("tool_input") or {}
    raw = tool_input.get("file_path") or (payload.get("tool_response") or {}).get("filePath")
    if not raw or not isinstance(raw, str):
        return 0
    text, commit = analyze(Path(raw), payload, hints=True)
    if text:
        # Report first: state and case log are best effort and must never suppress the gate's output.
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}))
        sys.stdout.flush()
    commit()
    return 0


def _noop():
    return None


def analyze(path: Path, payload: dict, hints: bool = False):
    """(report text or "", commit) for one edited file. The caller prints the text FIRST, then calls commit() to save
    the session state and the findings log (best effort). Shared by this hook and the Bash hook (bash_hook.py).
    `hints`: also show the hint-eligible info findings (hookfmt.is_hint), once per file per session (post-edit only)."""
    if not path.is_file():
        return "", _noop
    try:   # keep the code graph fresh (queue + detached worker; no output, no wait); only when this repo has a graph DB
        from .graph.posthook import touch
        touch(path)
    except Exception:  # noqa: BLE001
        pass

    from . import languages
    from .core import SEVERITY_RANK, _skip_dirs
    from .core import AGENT_COPY_DIRS
    # same directory rule as a scan: build output and fixtures are skipped, SQL migrations are not
    if languages.for_path(path) is None or any(part in _skip_dirs(path) - AGENT_COPY_DIRS for part in path.parts):
        return "", _noop  # unsupported language, build output, or intentionally-vulnerable fixtures

    from .config import discover, is_excluded
    cfg = discover(path)
    if is_excluded(path, cfg):
        return "", _noop
    try:
        findings = scan(path, cfg, hints)
    except OSError:
        return "", _noop  # unreadable file (antivirus, lock, permissions): nothing to judge, never break the edit
    # informational findings (severity "info") never count, block or join the lows; only hint-eligible ones may be
    # shown, apart, as a non-blocking hint (post-edit hook)
    from .hookfmt import is_hint
    hint_cands = [f for f in findings if hints and not f.get("xfile") and is_hint(f)]
    findings = [f for f in findings if f.get("severity") != "info" and not f.get("hint_only")]
    # cross-file findings sit at a line of ANOTHER file (the callee of what this edit calls): shown apart, never mixed
    # with this file's own lines (fingerprints, changed-line filter, streaks all refer to this file)
    cross = [f for f in findings if f.get("xfile")]
    findings = [f for f in findings if not f.get("xfile")]
    if path.suffix.lower() == ".sql" and "Migrations" in path.parts:
        # EF / framework migration folders: only the data-loss check here; the schema rules (RLS, keys) judge the
        # model across files and run in full scans, not on one generated migration being edited
        findings = [f for f in findings if f["rule"] == "MIGRATION_DESTRUCTIVE"]

    from . import baseline, hookfmt, hookstate
    block_sev = blocking_severity(cfg)
    rank = SEVERITY_RANK[block_sev]
    changed = changed_lines(path)
    blocking = [f for f in findings if SEVERITY_RANK[f["severity"]] >= rank]
    nonblocking = [f for f in findings if SEVERITY_RANK[f["severity"]] < rank]

    root = baseline.find_root(path)
    session = payload.get("session_id") if isinstance(payload.get("session_id"), str) else None
    scope = hookstate.scope_id(session, root)
    state = hookstate.load(scope, by_session=bool(session))
    key = hookstate.file_key(path)
    seen, prev_blocking = hookstate.file_entry(state, key)
    from collections import Counter
    counts = dict(Counter(f["rule"] for f in blocking))
    streak = hookstate.next_streak(hookstate.file_streak(state, key), counts, hookstate.file_counts(state, key))
    # Fingerprint every non-blocking finding of the file before the changed-lines filter: the occurrence index of
    # identical lines (two `catch (Exception)`) must not depend on which of them was edited.
    fp_of = {id(f): fp for f, fp in zip(nonblocking, baseline.fingerprints(nonblocking, root))} if nonblocking else {}
    low = [f for f in nonblocking if changed is None or f["line"] in changed]
    new_low = [f for f in low if fp_of[id(f)] not in seen]
    # Escalated lows (GATE_BYPASS, TEST_WEAKENED) just added on a changed line: shown once with cause and fix.
    warnings = [f for f in new_low if f.get("escalate")]
    new_low = [f for f in new_low if not f.get("escalate")]

    text, shown = hookfmt.render(path.name, display_path(path, payload.get("cwd")), blocking, new_low,
                                 blocking_severity=block_sev, announce_pass=prev_blocking > 0,   # PASS only confirms a fix; already-shown lows alone stay silent (tokens)
                                 warnings=warnings, loops=streak)
    xblock = [f for f in cross if SEVERITY_RANK[f["severity"]] >= rank]
    if xblock:
        xlines = [f"  cross-file {f['rule']} at {display_path(Path(f['file']), payload.get('cwd'))}:{f['line']}"
                  f" <- {f.get('source', '')}" for f in xblock[:5]]
        if not text:
            text = f"vetgate {path.name}: FAIL. Resolve blocking issues now."
        text = text.replace("PASS. No blocking fixes required.", "FAIL. Resolve blocking issues now.")
        text += "\n" + "\n".join(xlines)
    hint_shown = [f for f in hint_cands if hookfmt.hint_marker(f["rule"]) not in seen]
    if hint_shown:  # last, after the verdict is final: a hint never changes it
        hint_text = hookfmt.render_hints(path.name, hint_shown, bool(text))
        text = f"{text}\n{hint_text}" if text else hint_text
    hint_seen = sorted({hookfmt.hint_marker(f["rule"]) for f in hint_shown})

    def commit():
        hookstate.save(scope, hookstate.update(state, key, [fp_of[id(f)] for f in shown] + hint_seen, len(blocking),
                                               streak=streak, counts=counts))
        try:
            from .feedback import log_findings
            if blocking or low or prev_blocking or seen:  # a clean file never logged: skip reading the log
                log_findings(blocking + low, scanned=path, current=findings)  # local only; VETGATE_NO_LOG=1 disables
        except Exception:  # noqa: BLE001
            pass
    return text or "", commit


def main() -> int:
    """Entry point for the `vetgate-hook` command. Never raises and prints nothing on an internal error:
    a broken hook must not break the edit loop. Set VETGATE_HOOK_DEBUG=1 to see the error on stderr."""
    try:
        return run()
    except Exception as e:  # noqa: BLE001
        if os.environ.get("VETGATE_HOOK_DEBUG"):
            print(f"vetgate hook error: {e!r}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
