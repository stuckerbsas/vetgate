"""Language-agnostic core: finding schema, severities, file selection, diff mode, rendering."""
import re
import sys
from pathlib import Path

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
# "info": informational only. Shown in the full report (text / json / sarif) whenever low findings are, never in the
# agent-facing outputs (post-edit hook, --format compact), never counted in total_findings, never fails a run.
INFO = "info"


def is_info(f: dict) -> bool:
    return f.get("severity") == INFO
IGNORED_DIRS = {"bin", "obj", ".git", "node_modules", "Migrations", "TestResults", "vendor", "dist", "build",
                ".venv", "venv", "__pycache__", "fixtures", ".yarn", ".next", ".nuxt", ".output",
                "coverage", "storybook-static", ".turbo", ".svelte-kit", "bower_components"}
# Agent worktrees / scratch copies duplicate the repo. Skipped only below a directory being scanned
# (relative path), never for a file named explicitly, staged, or edited by the agent.
AGENT_COPY_DIRS = {".claude", ".worktrees", "worktrees"}
# A name alone never hides code from the scanner (anyone can call a folder `wt-x` or `publish`):
# - a git worktree below the scan target is skipped only when it is a verified worktree itself: its own `.git` *file*
#   says `gitdir: <repo>/.git/worktrees/<name>` (or `<bare-repo>/worktrees/<name>`, absolute or relative) and that
#   directory exists with a HEAD (the main repository lists it). A folder
#   holding worktrees (`.runner-wt/`) is walked: each worktree child is skipped, everything else is scanned.
#   Submodules (`gitdir: .../.git/modules/...`) and stale / fake gitdirs are scanned. A worktree named `*-wt` /
#   `wt-*`, or directly inside such a folder, is skipped wherever its main repository is; a worktree with any other
#   name only when it sits inside its own main repository's working tree (a copy of code that is scanned anyway);
# - `bin_*` and `publish` are skipped only when git ignores them (hardened `git check-ignore`, else the .gitignore
#   parser) and nothing in them is tracked. `publish/` is still scanned for config / env files: that folder is what
#   reaches the server.
WORKTREE_NAME_RE = re.compile(r"(?i)^(?:\.?[\w.-]*-wt|wt-[\w.-]+)$")
BUILD_COPY_RE = re.compile(r"(?i)^bin_[\w.-]+$")
# Runner / agent copy folders (`.runner-wt`, `.fix-wt`, `.runner-worktrees`, `.wt-swan`): skipped whole when git
# ignores them and nothing in them is tracked, even when the worktrees inside are stale, pruned or plain copies.
COPY_HOLDER_RE = re.compile(r"(?i)^\.?(?:[\w.-]*-(?:wt|worktrees?)|wt-[\w.-]+)$")
PUBLISH_DIRS = {"publish"}
# Directories skipped as copies during this run (CLI: `skipped_dirs` in the JSON report, one stderr line otherwise).
SKIPPED_DIRS: set[str] = set()
_copy_cache: dict[tuple[str, bool], bool] = {}


def reset_skipped() -> None:
    SKIPPED_DIRS.clear()
    _copy_cache.clear()


def _worktree_main(d: Path) -> Path | None:
    """Main repository working dir of `d` when `d` itself is a verified git worktree (see the comment above)."""
    g = d / ".git"
    try:
        if not g.is_file():
            return None
        text = g.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None
    if not text.startswith("gitdir:"):
        return None
    value = text[len("gitdir:"):].strip()
    if not value:
        return None
    gitdir = Path(value.splitlines()[0].strip())
    if not gitdir.is_absolute():
        gitdir = d / gitdir
    try:
        gitdir = gitdir.resolve()
        if gitdir.parent.name != "worktrees" or not gitdir.is_dir() or not (gitdir / "HEAD").is_file():
            return None
    except OSError:
        return None
    common = gitdir.parent.parent  # <repo>/.git, or a bare repository
    return common.parent if common.name == ".git" else common


def _is_worktree(d: Path, named: bool) -> bool:
    main = _worktree_main(d)
    if main is None:
        return False
    if named:
        return True
    try:
        d.resolve().relative_to(main.resolve())
        return True
    except (OSError, ValueError):
        return False


def is_copy_dir(path: Path, config_file: bool = False) -> bool:
    """Is directory `path` an agent / build copy to skip? Decisions are cached and recorded in SKIPPED_DIRS."""
    name = path.name
    key = (str(path), config_file)
    if key in _copy_cache:
        return _copy_cache[key]
    skip = False
    if name in AGENT_COPY_DIRS:
        skip = True
    elif BUILD_COPY_RE.match(name) or COPY_HOLDER_RE.match(name) or (not config_file and name in PUBLISH_DIRS):
        from .gitignore import dir_ignored
        skip = dir_ignored(path)
    if not skip and name not in IGNORED_DIRS:
        skip = _is_worktree(path, bool(WORKTREE_NAME_RE.match(name) or WORKTREE_NAME_RE.match(path.parent.name)))
    _copy_cache[key] = skip
    if skip:
        SKIPPED_DIRS.add(str(path))
    return skip


WHY_FIELDS = ("source", "guard", "sink", "reason")


def make_finding(rule: str, line: int, *, engine: str = "deterministic", confidence: float = 1.0,
                 severity: str | None = None, source: str | None = None, guard: str | None = None,
                 sink: str | None = None, reason: str = "") -> dict:
    """Every finding of every language/focus uses this shape."""
    f = {
        "rule": rule,
        "line": line,
        "engine": engine,
        "confidence": round(float(confidence), 4),
        "source": source,
        "guard": guard,
        "sink": sink,
        "reason": reason,
    }
    if severity:
        f["severity"] = severity
    return f


def short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


SUPPRESS_RE = re.compile(r"vetgate-ignore(?:\s*:\s*([A-Z_]+(?:\s*,\s*[A-Z_]+)*))?")
_COMMENT_CLOSERS_RE = re.compile(r"\*/|-->|\*@|--\}\}|\?>")


def ignore_reason(line: str, m: re.Match) -> str:
    """The reason written after `vetgate-ignore[: RULES]` (`-- reason`, `(reason)`, `: reason` or plain words);
    "" when there is none. Comment closers and separators do not count."""
    rest = line[m.end():]
    closer = _COMMENT_CLOSERS_RE.search(rest)
    if closer:  # code after `*/` / `-->` / `*@` is not a reason
        rest = rest[:closer.start()]
    rest = rest.strip(" \t-:;,()[]\u2013\u2014")
    return rest if re.search(r"[A-Za-z]{3,}", rest) else ""


def _ignores(source: bytes | None):
    """(line, rules or None = all, reason) for every `vetgate-ignore` comment."""
    if not source:
        return
    for i, line in enumerate(source.decode("utf-8", errors="ignore").splitlines(), start=1):
        m = SUPPRESS_RE.search(line)
        if not m or not any(t in line for t in ("//", "#", "/*", "@*", "<!--", "--")):
            continue
        yield i, ({r.strip() for r in m.group(1).split(",")} if m.group(1) else None), ignore_reason(line, m)


def suppressions(source: bytes | None, strict: bool = False) -> dict[int, set[str] | None]:
    """Line -> suppressed rules (None = all). A `vetgate-ignore[: RULE, ...]` comment covers its line and the next.
    `strict`: an ignore without a written reason suppresses nothing (see unreasoned_ignores)."""
    out: dict[int, set[str] | None] = {}
    for i, rules, reason in _ignores(source):
        if strict and not reason:
            continue
        for ln in (i, i + 1):
            prev = out.get(ln, set())
            out[ln] = None if rules is None or prev is None else (prev | rules)
    return out


def overlong_file(source: bytes, language: str, limit: int | None = None) -> list[dict]:
    """OVERLONG_FILE (quality, low): a source file over `limit` (default: thresholds.DEFAULTS) lines."""
    from .thresholds import DEFAULTS
    limit = limit or DEFAULTS["overlong_file_lines"]
    n = source.count(b"\n") + 1
    if n <= limit:
        return []
    f = make_finding("OVERLONG_FILE", 1, severity="low", source=f"file of {n} lines",
                     guard=f"exceeds {limit} lines", sink="maintainability",
                     reason="Large files mix responsibilities; split into modules with one responsibility each.")
    f["module"] = f"{language}-quality"
    return [f]


def unreasoned_ignores(source: bytes | None) -> list[dict]:
    """IGNORE_WITHOUT_REASON (medium, --strict-ignores / strict_ignores = true): a vetgate-ignore with no reason."""
    out = []
    for i, rules, reason in _ignores(source):
        if reason:
            continue
        what = ", ".join(sorted(rules)) if rules else "every rule"
        f = make_finding("IGNORE_WITHOUT_REASON", i, severity="medium", source=f"vetgate-ignore ({what})",
                         guard="no reason written next to the ignore", sink="suppressed finding",
                         reason="Write why the finding does not apply after the rule id "
                                "(vetgate-ignore: RULE -- reason), or fix the code.")
        f["module"] = "core-practices"
        f["unsuppressible"] = True  # the bare ignore on its own line must not hide it
        out.append(f)
    return out


def finalize(path: Path, findings: list[dict], min_severity: str, source: bytes | None = None,
             disabled: set[str] | None = None, strict_ignores: bool = False) -> list[dict]:
    """Dedupe by (line, rule) keeping the most severe, apply threshold, suppressions and disabled rules.
    `strict_ignores`: ignores without a reason do not suppress and are reported as IGNORE_WITHOUT_REASON."""
    # info findings travel with the low ones: kept whenever the threshold lets low through
    min_rank = SEVERITY_RANK[min_severity]
    info_ok = SEVERITY_RANK[min_severity] <= SEVERITY_RANK["low"]
    supp = suppressions(source, strict_ignores)
    if strict_ignores:
        findings = list(findings) + unreasoned_ignores(source)
    disabled = disabled or set()
    seen, kept = set(), []
    for f in sorted(findings, key=lambda f: (f["line"], f["rule"], -SEVERITY_RANK[f["severity"]])):
        key = (f["line"], f["rule"])
        if key in seen or (not info_ok if is_info(f) else SEVERITY_RANK[f["severity"]] < min_rank) \
                or f["rule"] in disabled:
            continue
        seen.add(key)
        locked = f.pop("unsuppressible", False)
        if not locked and f["line"] in supp and (supp[f["line"]] is None or f["rule"] in supp[f["line"]]):
            continue
        kept.append({"file": str(path), **f})
    return kept


# ------------------------------------------------------------------ path context

# Directory names that mark code which never runs in front of users' secrets or tokens.
SEED_DIR_RE = re.compile(r"(?i)^(?:seeders?|seeds?|seed[-_.]?data|dev[-_.]?tools?|devtools?)$")
SEED_FILE_RE = re.compile(r"(?i)(?:seeders?|seed[-_.]?data)\.\w+$|^seed\.\w+$")
DEMO_DIR_RE = re.compile(r"(?i)^(?:demos?|examples?|samples?)$")
SEED_NOISE_RULES = {"INSECURE_RANDOM"}  # data generators draw random values that are not secrets or tokens
DEMO_DOWNGRADE_RULES = {"HARDCODED_SECRET"}  # sample keys in demo code: still shown, but not a release blocker


def path_parts(path: Path, base: Path | None = None) -> tuple[str, ...]:
    """Directory parts of `path` relative to the scan root (or the cwd), so that a `demo` folder above the scanned
    project does not count. Falls back to no directories at all."""
    for root in (base, Path.cwd()):
        if root is None:
            continue
        try:
            return path.resolve().relative_to(root.resolve()).parts[:-1]
        except (ValueError, OSError):
            continue
    return ()


def apply_path_context(path: Path, findings: list[dict], base: Path | None = None,
                       source: bytes | None = None) -> list[dict]:
    """Seeder / seed-data / dev-tool code is treated like test code for INSECURE_RANDOM (dropped); findings of
    DEMO_DOWNGRADE_RULES under demo / example / sample directories are kept but reported at low. In test files,
    fixture credentials are not HARDCODED_SECRET (vetgate/testsecret.py)."""
    if not findings:
        return findings
    from .testsecret import apply as test_secrets
    findings = test_secrets(path, findings, base, source)
    dirs = path_parts(path, base)
    seed = any(SEED_DIR_RE.match(d) for d in dirs) or bool(SEED_FILE_RE.search(path.name))
    demo = any(DEMO_DIR_RE.match(d) for d in dirs)
    if not (seed or demo):
        return findings
    out = []
    for f in findings:
        if seed and f["rule"] in SEED_NOISE_RULES:
            continue
        if demo and f["rule"] in DEMO_DOWNGRADE_RULES and SEVERITY_RANK[f["severity"]] > SEVERITY_RANK["low"]:
            f = {**f, "severity": "low"}
        out.append(f)
    return out


# ------------------------------------------------------------------ file selection

def _git(cwd: Path, *args: str) -> str:
    from . import gitsafe
    res = gitsafe.run(cwd, *args, timeout=60)
    if res is None:
        raise RuntimeError(f"git {' '.join(args)} failed: git unavailable or timed out")
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def files_from_diff(target: Path, ref: str) -> list[Path]:
    """Files changed vs ref plus untracked files, restricted to target when it is a directory."""
    cwd = target if target.is_dir() else target.parent
    top = Path(_git(cwd, "rev-parse", "--show-toplevel").strip())
    names = set(_git(cwd, "diff", "--name-only", "--diff-filter=ACMR", ref, "--").splitlines())
    names |= set(_git(cwd, "ls-files", "--others", "--exclude-standard").splitlines())
    files = [top / n for n in sorted(names)]
    if target.is_dir():
        base = target.resolve()
        files = [f for f in files if f.resolve().is_relative_to(base)]
    return files


def files_from_list(spec: str, base: Path | None = None) -> list[Path]:
    text = sys.stdin.read() if spec == "-" else Path(spec).read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        p = Path(line)
        if not p.is_absolute() and base is not None and not p.exists():
            p = base / p
        out.append(p)
    return out


def _skip_dirs(f: Path) -> set:
    """SQL migrations are schema, not generated code: .sql files are scanned inside Migrations/."""
    skip = IGNORED_DIRS | AGENT_COPY_DIRS
    return skip - {"Migrations"} if f.suffix.lower() == ".sql" else skip


# Vendored third-party code (copied libraries, not the project's own code). Like IGNORED_DIRS these are skipped only
# below a scanned directory (and for --diff / --files-from lists), never for a file named explicitly. Kept out of
# IGNORED_DIRS on purpose: the hook and the deps / env walkers match that set and must keep their behavior.
# `vendor` is matched exact-case (like IGNORED_DIRS): `Views/Vendor/` is a domain folder in marketplace apps.
VENDORED_DIRS = {"third_party", "thirdparty"}
VENDORED_PATHS = {("wwwroot", "lib"), ("wwwroot", "lib_npm"), ("lib", "packages")}
VENDORED_FILE_RE = re.compile(r"(?i)\.(?:min|bundle)\.js$")


def is_vendored(dir_parts, name: str = "") -> bool:
    """`dir_parts`: the file's directories relative to the scan target; `name`: its file name."""
    low = [p.lower() for p in dir_parts]
    if "vendor" in dir_parts or any(p in VENDORED_DIRS for p in low) \
            or any(pair in VENDORED_PATHS for pair in zip(low, low[1:])):
        return True
    return bool(name and VENDORED_FILE_RE.search(name))


def expand_targets(targets: list[Path], extensions: set[str], accept=None) -> list[Path]:
    """Files below the targets with one of `extensions`, or for which `accept(path)` is true (name-based packs)."""
    files = []
    for t in targets:
        if t.is_file():
            files.append(t)
        elif t.is_dir():
            for f in t.rglob("*"):
                by_ext = f.suffix.lower() in extensions
                by_name = not by_ext and bool(accept and accept(f))
                if not (by_ext or by_name):
                    continue
                parts = f.relative_to(t).parts[:-1]
                if any(p in _skip_dirs(f) - AGENT_COPY_DIRS for p in parts) or is_vendored(parts, f.name):
                    continue
                d, copy = t, False
                for p in parts:
                    d = d / p
                    if is_copy_dir(d, by_name):
                        copy = True
                        break
                if not copy:
                    files.append(f)
        else:
            raise FileNotFoundError(f"Target not found: {t}")
    return files


def keep_file(f: Path, explicit: bool, include_tests: bool, is_test, listed: bool = False,
              base: Path | None = None) -> bool:
    """`listed`: the file comes from a --diff / --files-from list (vendored paths are judged relative to `base`, the
    repo / target directory; a full directory scan already dropped them in expand_targets)."""
    if not f.is_file():
        return False
    try:
        rel = f.resolve().relative_to(Path.cwd().resolve()).parts
    except ValueError:
        rel = f.parts
    if not explicit and any(part in _skip_dirs(f) - AGENT_COPY_DIRS for part in rel[:-1]):
        return False
    if listed and not explicit:
        try:
            vrel = f.resolve().relative_to(base.resolve()).parts if base is not None else rel
        except ValueError:
            vrel = rel
        if is_vendored(vrel[:-1], f.name):
            return False
    if not include_tests and not explicit and is_test(f):
        return False
    return True


# ------------------------------------------------------------------ rendering

def render_text(results: list[dict]) -> str:
    lines = []
    for r in results:
        for f in r["findings"]:
            lines.append(f"{f['file']}:{f['line']}: [{f['severity'].upper()}] {f['rule']} ({f['engine']}, {f['confidence']})")
            for k in WHY_FIELDS:
                if f.get(k):
                    lines.append(f"    {k:<6}: {f[k]}")
    return "\n".join(lines) if lines else "No findings."


def render_compact(results: list[dict]) -> str:
    """One line per finding, tuned for agents: minimal tokens, still actionable."""
    lines = []
    for r in results:
        for f in r["findings"]:
            if is_info(f):  # agent-facing: informational findings never nag the agent
                continue
            src = f" src={short(f['source'], 50)}" if f.get("source") else ""
            lines.append(f"{f['file']}:{f['line']} {f['severity'][0].upper()} {f['rule']}{src} | {short(f.get('guard') or '', 80)}")
    return "\n".join(lines) if lines else "OK"


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def _sarif_uri(file: str) -> str:
    """Repo-relative URI when possible (code scanning ignores absolute paths, e.g. from --diff)."""
    p = Path(file)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(Path.cwd().resolve())
        except ValueError:
            pass
    return p.as_posix()


def render_sarif(results: list[dict], tool_version: str = "0.1.0") -> dict:
    """SARIF 2.1.0 for GitHub code scanning and IDEs."""
    rules: dict[str, dict] = {}
    sarif_results = []
    for r in results:
        for f in r["findings"]:
            rules.setdefault(f["rule"], {
                "id": f["rule"],
                "name": f["rule"].title().replace("_", ""),
                "shortDescription": {"text": f["rule"].replace("_", " ").lower()},
                "fullDescription": {"text": f.get("reason") or f["rule"]},
                "defaultConfiguration": {"level": SARIF_LEVEL[f["severity"]]},
                "properties": {"tags": [t for t in (f.get("module"), f.get("language")) if t]},
            })
            msg = " | ".join(f"{k}: {f[k]}" for k in WHY_FIELDS if f.get(k))
            sarif_results.append({
                "ruleId": f["rule"],
                "level": SARIF_LEVEL[f["severity"]],
                "message": {"text": msg},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f["file"])},
                    "region": {"startLine": f["line"]},
                }}],
                "properties": {"confidence": f["confidence"], "engine": f["engine"], "severity": f["severity"]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vetgate", "version": tool_version, "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }
