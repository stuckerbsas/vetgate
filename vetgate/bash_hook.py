"""Claude Code hooks for the Bash tool (`vetgate-bash-hook pre|post`): run the post-edit gate on files a shell command
changed (`node -e`, `sed -i`, heredocs, `tee`, `>` redirection ...), which the Edit|Write hooks never see.

No shell parsing. `pre` (PreToolUse Bash) records the start time and HEAD (read from .git in Python: no git spawn).
`post` (PostToolUse and PostToolUseFailure Bash) runs one `git status --porcelain=v2 -z --branch --untracked-files=all`
in the repo of the payload `cwd`; a dirty / untracked file is changed when its mtime is at or after the start, plus the
files of any commit the command made (HEAD moved). Each changed source file gets the Edit hook's own report
(hook.analyze: same text, same per-session "already shown" state, same findings log) and the duplicate-helper check in
its warn-after form (the write already happened, so it cannot block). One additionalContext for the whole command.

Cheap path: the analyzers are imported only when a source file changed. Skipped: gitignored paths (git never lists
them), build / vendor / dependency folders (excluded in the git call and again by path), lockfiles, minified and
generated files. At most MAX_FILES files per command (one line says how many more).

No snapshot (pre hook missing or a payload without a matching id): dirty / untracked files modified in the last
FALLBACK_SECONDS. Files already reported by this hook with the same stat in this session are never reported again.

Limits: not a git repo -> silent; only the repo of the payload cwd is checked; writes of a `run_in_background` command
that land after its post hook are missed; a tool that keeps old mtimes (`cp -p`, `tar x`) is missed; a moved HEAD
counts only when its committer time is after the start (checkout / pull of older commits stay silent). Never blocks;
any internal error prints nothing
(VETGATE_HOOK_DEBUG=1 shows it on stderr). VETGATE_BASH_HOOK=0 disables.
Read-only commands (every part on a short allowlist: ls, cat, grep, git log/status/diff ..., no redirection to a file,
no heredoc / substitution / background) exit at once in both hooks: no snapshot, no git status.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
MAX_FILES = 10
FALLBACK_SECONDS = 120
SLACK_NS = 100_000_000   # file system clock vs time.time_ns(): a write right at the start still counts
SNAP_TTL = 6 * 3600
# Excluded inside the git call (so a non-ignored node_modules is never listed or stat-ed) and again by path part.
HEAVY_DIRS = ("node_modules", "bower_components", "vendor", "dist", "build", ".next", ".nuxt", ".output",
              ".svelte-kit", ".turbo", ".yarn", ".venv", "venv", "__pycache__", "coverage", "bin", "obj",
              ".vetgate", "storybook-static", "TestResults", ".git")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "composer.lock",
             "packages.lock.json", "poetry.lock", "pipfile.lock", "cargo.lock", "gemfile.lock", "go.sum"}
GENERATED_SUFFIXES = (".min.js", ".min.css", ".map", ".bundle.js", ".g.cs", ".designer.cs", ".generated.cs",
                      ".generated.ts", ".generated.js", ".d.ts")


# Read-only commands skip both hooks (no snapshot, no git status). Allowlist, decided on the command text alone so pre
# and post always agree; anything not understood runs the gate (a wrong "read-only" would hide a real edit).
# Anchored on both sides: `2>&1` and `>/dev/null` only, never `2>&1x`, `>&2file` or `/dev/null.txt`.
_HARMLESS_REDIR = re.compile(r"(?<![\w>&])\d?>&[0-9](?=\s|$|[;&|)])|(?<![\w>&])\d?>>?\s*/dev/null(?=\s|$|[;&|)])")
# Also refused anywhere in the raw text (quoted or not): escaped / ANSI-C quotes that would confuse the quote mask, and
# options that write or run programs (find -exec/-delete, git --output / -c core.pager=..., git grep -O, rg --pre).
_UNSAFE = re.compile(r">|<<|<\(|\$\(|`|(?<![&|>])&(?![&>])|\\['\"]|\$'"
                     r"|(?<!\S)['\"]?(-exec|-execdir|-ok|-okdir|-delete|-fprint\w*|-fls|--output\S*|-O\S*"
                     r"|--open-files-in-pager\S*|--pre\S*)(?=['\"]?(\s|$|=))")
_QUOTED = re.compile(r"'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\"")
_SPLIT = re.compile(r"&&|\|\||\|&|[;|\n]")
READ_ONLY_CMDS = {"cd", "ls", "cat", "head", "tail", "wc", "pwd", "grep", "egrep", "fgrep", "rg", "which", "stat",
                  "echo", "du", "df", "true", "test", "["}
GIT_READ_ONLY = {"log", "status", "diff", "show", "rev-parse", "blame", "ls-files", "grep"}
GIT_GLOBAL_OK = {"--no-pager", "-P"}
# git accepts unique prefixes of long options (`--out=f` is --output): refuse any prefix of these
GIT_BAD_LONG = ("output", "open-files-in-pager", "ext-diff", "textconv", "exec-path", "config-env")
_OPT_QUOTED = re.compile(r"(?<!\S)['\"\\]+-|(?<!\S)-\S*['\"\\]")   # '-delete', -"delete": refused, never unquoted
_OID = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
# Config keys that make a plain git read run a program: fsmonitor, diff.external / diff.*.command, textconv, filters,
# hooksPath, gpg.*.program / log.showSignature, pager / alias with `!`, and [include] / [includeIf] (unread file: assume yes).
_CFG_RUNS = re.compile(r"fsmonitor|external|textconv|\[filter|hookspath|command|program|showsignature|pager"
                       r"|\[include|!", re.I)


def read_only(command) -> bool:
    """True only when every part of the command is a known read-only program (ls, cat, grep, git log ...)."""
    if not isinstance(command, str) or not command.strip():
        return False
    s = _HARMLESS_REDIR.sub(" ", command)
    if _UNSAFE.search(s) or _OPT_QUOTED.search(s):
        return False
    moved = False   # after a `cd` the repo config checked by the caller (cwd) is not the one git reads
    for seg in _SPLIT.split(_QUOTED.sub("Q", s)):   # `grep "a|b"`: a quoted | or ; does not split
        words = seg.split()
        if not words:
            continue
        cmd = words[0]   # bare names only: `script/test` or `./stat` is a repo program, not the builtin
        if cmd == "find":
            continue     # its writing options were refused above
        if cmd == "cd":
            moved = True
        if cmd == "git":
            if moved:
                return False
            i = 1
            while i < len(words) and words[i].startswith("-"):
                if words[i] in GIT_GLOBAL_OK:   # -C DIR: another repo's config -> gate
                    i += 1
                else:                     # -c core.pager=..., --exec-path, --git-dir ...: not understood -> gate
                    return False
            if i >= len(words) or words[i] not in GIT_READ_ONLY:
                return False
            for w in words[i + 1:]:
                name = w[2:].split("=", 1)[0] if w.startswith("--") else ""
                if name and any(b.startswith(name) for b in GIT_BAD_LONG):
                    return False
        elif cmd == "rg":
            if any(w.startswith(("--pre", "--hostname-bin", "--search-zip")) or (w.startswith("-") and not
                   w.startswith("--") and "z" in w) for w in words[1:]):
                return False
        elif cmd not in READ_ONLY_CMDS:
            return False
    return True


# The pre hook runs before EVERY Bash call: it uses os.path only (importing pathlib alone costs tens of ms on Windows).
def _dir() -> str:
    return os.path.join(os.environ.get("VETGATE_HOME") or os.path.join(os.path.expanduser("~"), ".vetgate"), "bash-snap")


def _snap(key: str) -> str:
    return os.path.join(_dir(), key + ".json")


def _h(*parts: str) -> str:
    import hashlib  # here, not at the top: a skipped read-only command never pays for it
    return hashlib.sha256("\0".join(parts).encode("utf-8", errors="replace")).hexdigest()[:32]


def snap_key(payload: dict) -> str | None:
    """Pre and post must agree: the tool_use_id when Claude Code sends it, else session + command text."""
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    tid = payload.get("tool_use_id")
    if isinstance(tid, str) and tid:
        return _h("id", sid, tid)
    cmd = (payload.get("tool_input") or {}).get("command")
    return _h("cmd", sid, cmd) if isinstance(cmd, str) and cmd else None


def find_root(cwd: str | None) -> str | None:
    """Nearest folder with a `.git` (dir, or file for worktrees / submodules); no git spawn."""
    if not cwd or not isinstance(cwd, str):
        return None
    try:
        d = os.path.realpath(cwd)
    except (OSError, ValueError):
        return None
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def skipped(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1].lower()
    return (any(x in HEAVY_DIRS for x in parts[:-1]) or name in LOCKFILES or name.endswith(GENERATED_SUFFIXES))


def listing(root) -> tuple[str | None, dict[str, list[int]]] | None:
    """(HEAD oid, {rel: [mtime_ns, size]}) of dirty / untracked files, or None when git failed."""
    from .gitsafe import run as git
    spec = [":/", *(f":(top,exclude,glob)**/{d}/**" for d in HEAVY_DIRS)]
    res = git(root, "status", "--porcelain=v2", "-z", "--branch", "--untracked-files=all", "--ignore-submodules=all",
              "--", *spec, timeout=10)
    if res is None or res.returncode != 0:
        return None
    head, files = None, {}
    items = res.stdout.split("\0")
    i = 0
    while i < len(items):
        e = items[i]
        i += 1
        if not e:
            continue
        if e.startswith("# branch.oid "):
            head = e.split(" ", 2)[2].strip()
            continue
        kind = e[0]
        if kind == "1":
            rel = e.split(" ", 8)[8]
        elif kind == "2":
            rel = e.split(" ", 9)[9]
            i += 1                      # the rename's original path is the next NUL field
        elif kind == "u":
            rel = e.split(" ", 10)[10]
        elif kind == "?":
            rel = e[2:]
        else:
            continue
        if skipped(rel):
            continue
        try:
            st = (root / rel).stat()
        except OSError:
            continue                    # deleted
        if not os.path.isfile(root / rel):
            continue
        files[rel] = [st.st_mtime_ns, st.st_size]
    return head, files


def _read(p: str) -> dict | None:
    try:
        with open(p, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _write(p: str, data: dict):
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = f"{p}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"))
        os.replace(tmp, p)
    except OSError:
        pass


def _prune(d: str):
    now = time.time()
    try:
        for name in os.listdir(d):
            p = os.path.join(d, name)
            try:
                if now - os.stat(p).st_mtime > SNAP_TTL:
                    os.unlink(p)
            except OSError:
                pass
    except OSError:
        pass


def _text(p: str) -> str:
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read().strip()


def read_head(root: str) -> str | None:
    """HEAD commit id read from the git dir (loose ref, then packed-refs); None when it cannot be read. No git spawn."""
    try:
        gd = os.path.join(root, ".git")
        if os.path.isfile(gd):
            line = _text(gd)
            if not line.startswith("gitdir:"):
                return None
            gd = os.path.normpath(os.path.join(root, line[7:].strip()))
        common = gd
        if os.path.isfile(os.path.join(gd, "commondir")):
            common = os.path.normpath(os.path.join(gd, _text(os.path.join(gd, "commondir"))))
        head = _text(os.path.join(gd, "HEAD"))
        if not head.startswith("ref:"):
            return head if _OID.fullmatch(head) else None
        ref = head[4:].strip()
        for base in (gd, common):
            f = os.path.join(base, *ref.split("/"))
            if os.path.isfile(f):
                oid = _text(f)
                return oid if _OID.fullmatch(oid) else None
        packed = os.path.join(common, "packed-refs")
        if os.path.isfile(packed):
            for line in _text(packed).splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2 and parts[1].strip() == ref:
                    return parts[0] if _OID.fullmatch(parts[0]) else None
    except OSError:
        return None
    return None


def pre(payload: dict) -> None:
    """Start time and HEAD only: the listing runs once, after the command."""
    key = snap_key(payload)
    root = find_root(payload.get("cwd"))
    if key is None or root is None:
        return
    _write(_snap(key), {"root": root, "head": read_head(root), "start": time.time_ns()})


def changed_files(payload: dict, root) -> list[str]:
    got = listing(root)
    if got is None:
        return []
    head, files = got
    key = snap_key(payload)
    snap = _read(_snap(key)) if key else None
    if snap is not None:
        try:
            os.unlink(_snap(key))
        except OSError:
            pass
    if snap is None or snap.get("root") != str(root) or not isinstance(snap.get("start"), int):
        cutoff = time.time_ns() - FALLBACK_SECONDS * 1_000_000_000
        return [rel for rel, st in files.items() if st[0] >= cutoff]
    cutoff = snap["start"] - SLACK_NS
    out = [rel for rel, st in files.items() if st[0] >= cutoff]
    old = snap.get("head")
    if isinstance(old, str) and _OID.fullmatch(old) and head and _OID.fullmatch(head) and old != head:
        # HEAD moved. Only a commit MADE by this command (committer time after the start) counts: checkout / pull /
        # reset / rebase onto older commits must not report files the agent never wrote.
        from .gitsafe import run as git
        # committer time from the raw commit object (cat-file runs no signature check, unlike log)
        cf = git(root, "cat-file", "commit", head, timeout=5)
        made_here = False
        if cf is not None and cf.returncode == 0:
            for line in cf.stdout.splitlines():
                if line.startswith("committer "):
                    try:
                        made_here = int(line.rsplit(" ", 2)[-2]) >= snap["start"] // 10**9 - 1
                    except (ValueError, IndexError):
                        pass
                    break
                if not line:
                    break
        res = git(root, "diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--end-of-options", old, head,
                  timeout=10) if made_here else None
        for rel in (res.stdout.split("\0") if res is not None and res.returncode == 0 else []):
            if rel and rel not in out and not skipped(rel) and (root / rel).is_file():
                out.append(rel)
    return out


def post(payload: dict) -> str:
    found = find_root(payload.get("cwd"))
    if found is None:
        return ""
    from pathlib import Path
    root = Path(found)
    rels = changed_files(payload, root)
    if not rels:
        return ""
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    reported_p = os.path.join(_dir(), _h("seen", sid or found) + ".json")
    reported = _read(reported_p) or {}
    todo = []
    for rel in rels:
        try:
            st = (root / rel).stat()
        except OSError:
            continue
        if reported.get(rel) != [st.st_mtime_ns, st.st_size]:
            todo.append((rel, [st.st_mtime_ns, st.st_size]))
    if not todo:
        return ""
    # only now the analyzers: a command that changed no source file never imports them
    from . import languages
    todo = [(rel, st) for rel, st in todo if languages.for_path(root / rel) is not None]
    if not todo:
        return ""
    more = max(0, len(todo) - MAX_FILES)
    todo = todo[:MAX_FILES]
    from . import hook
    texts, commits = [], []
    for rel, st in todo:
        path = root / rel
        try:
            from .graph.posthook import touch
            touch(path)
        except Exception:  # noqa: BLE001
            pass
        try:
            text, commit = hook.analyze(path, payload)
        except Exception:  # noqa: BLE001  (one bad file must not hide the others)
            text, commit = "", None
        if text:
            texts.append(text)
        if commit:
            commits.append(commit)
        dup = _dupes(root, rel, sid)
        if dup:
            texts.append(dup)
        reported[rel] = st
    if more and texts:
        texts.append(f"vetgate: {more} more changed file(s) not checked (limit {MAX_FILES} per command).")
    out = "\n".join(texts)
    if out:
        event = payload.get("hook_event_name") if payload.get("hook_event_name") in ("PostToolUse", "PostToolUseFailure") \
            else "PostToolUse"
        print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": out}}))
        sys.stdout.flush()
    for c in commits:   # state and findings log after the report, as in the Edit hook
        try:
            c()
        except Exception:  # noqa: BLE001
            pass
    if len(reported) > 500:
        reported = dict(list(reported.items())[-500:])
    _write(reported_p, reported)
    _prune(_dir())
    return out


def _dupes(root, rel: str, sid: str) -> str | None:
    if not sid:
        return None
    try:
        from .gitsafe import run as git
        res = git(root, "cat-file", "blob", f"HEAD:{rel}", timeout=5)
        before = res.stdout.encode("utf-8") if res is not None and res.returncode == 0 else None
        from .dupes_hook import warn_after
        return warn_after(root / rel, before, sid)
    except Exception:  # noqa: BLE001
        return None


def _config_runs_programs(cwd) -> bool:
    """A repo whose git config sets fsmonitor / external diff / textconv / filters / hooksPath can run a program on a
    plain `git status`: no read-only fast path there (cheap text check, no git spawn)."""
    root = find_root(cwd)
    if root is None:
        return False
    try:
        gd = os.path.join(root, ".git")
        if os.path.isfile(gd):
            line = _text(gd)
            gd = os.path.normpath(os.path.join(root, line[7:].strip())) if line.startswith("gitdir:") else gd
        if os.path.isfile(os.path.join(gd, "commondir")):
            gd = os.path.normpath(os.path.join(gd, _text(os.path.join(gd, "commondir"))))
        home = os.path.expanduser("~")
        xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        for f in (os.path.join(gd, "config"), os.path.join(gd, "config.worktree"), os.path.join(home, ".gitconfig"),
                  os.path.join(xdg, "git", "config"), os.environ.get("GIT_CONFIG_GLOBAL") or ""):
            if not f:
                continue
            if os.path.isfile(f) and _CFG_RUNS.search(_text(f)):
                return True
    except OSError:
        return True
    return False


def run(mode: str) -> int:
    if os.environ.get("VETGATE_BASH_HOOK") == "0":
        return 0
    try:
        buf = getattr(sys.stdin, "buffer", None)   # UTF-8 bytes: text-mode stdin is cp1252 on Windows (2.4)
        payload = json.loads((buf.read().decode("utf-8", errors="replace") if buf else sys.stdin.read()) or "{}")
    except ValueError:
        return 0
    if not isinstance(payload, dict) or payload.get("tool_name", "Bash") != "Bash":
        return 0
    cmd = (payload.get("tool_input") or {}).get("command")
    if read_only(cmd) and not ("git" in cmd and _config_runs_programs(payload.get("cwd"))):
        return 0
    if mode == "pre":
        pre(payload)
    elif mode == "post":
        post(payload)
    return 0


def main(argv=None) -> int:
    """Entry point for `vetgate-bash-hook pre|post`. Never raises, never blocks the command."""
    argv = sys.argv[1:] if argv is None else argv
    try:
        return run(argv[0] if argv else "post")
    except Exception as e:  # noqa: BLE001
        if os.environ.get("VETGATE_HOOK_DEBUG"):
            print(f"vetgate bash hook error: {e!r}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
