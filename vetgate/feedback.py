"""Local findings log and user-reviewed reports. Nothing is ever sent automatically.

- Log:    every finding the post-edit hook reports is appended to ~/.vetgate/findings.jsonl (local only;
          set VETGATE_NO_LOG=1 to disable, VETGATE_HOME to move it): rule, severity, language, file, line, a hash
          of the line, the vetgate version, the why-fields and a small code window, so each case can later become
          training data.
- Identity: a record is identified by (repo id, repo-relative POSIX path, rule, line_hash), not by absolute path, so
          the same file edited in a temporary git worktree and in the main checkout is one case. The repo id is the
          first 12 hex chars of sha256 over the repository's root commit hash(es) (`git rev-list --max-parents=0`):
          identical for every worktree and clone of a repo, and it contains no path, name or URL. Outside git
          (or in a repo without commits) the id is absent and the absolute path is the identity, as for old records.
          Each record also gets a short id (8 hex chars) shown by `vetgate feedback --list`.
- Resolve: `vetgate feedback` re-checks logged findings and labels them (automatic, "weak" labels):
          fixed        the finding is gone AND the flagged line was edited or removed (in the same checkout) ->
                       likely true positive
          suppressed   a vetgate-ignore now covers the line -> likely false positive
          rule_changed the finding is gone but the flagged line is unchanged: vetgate's rules changed, no evidence
                       either way; never exported
          open / file_gone / unverified (an old "fixed" that cannot be re-checked) / superseded
          A finding that vanished in another checkout than the one it was logged from is never "fixed": the line
          may simply not exist there.
- Mark:   `vetgate mark fp|tp FILE:LINE|ID [--reason TEXT]` is an explicit ("strong") label. It is appended as an
          event, folded in by _load() and overrides the automatic outcome in the exported dataset.
- Auto:   the hook appends a resolution event ({"event": "resolved", ...}) when a logged finding of the file it
          just scanned is gone; _load() folds the events into the records, so no full re-check is needed.
- Export: `vetgate feedback --export F` writes label 1 (tp / fixed) or 0 (fp / suppressed) with
          "label_strength": "strong" (explicit mark) or "weak" (automatic outcome).
- Stats:  `vetgate stats` summarises the log (counts, fix rate, top rules): no paths, nothing sent.
- Report: `vetgate report FILE:LINE` prepares a GitHub issue (false positive / missed issue) with a short
          snippet the user reviews; it only prints/opens a URL, the user decides whether to submit it.
"""
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import webbrowser
from functools import lru_cache
from pathlib import Path

REPO_ISSUES = "https://github.com/stuckerbsas/vetgate/issues/new"
_TRAILING_COMMENT_RE = re.compile(r"\s*(?://.*|/\*.*?\*/|@\*.*?\*@|<!--.*?-->)\s*$")
_RUNNER_WT_RE = re.compile(r"^(?P<root>.*?)[/\\]\.runner-wt[/\\][^/\\]+[/\\](?P<rest>.*)$")
_RESOLVED = {"fixed", "suppressed", "rule_changed", "superseded"}
_RECHECK = {"open", "file_gone", "unverified"}


def _norm_hash(text: str) -> str:
    """Hash of a source line without its trailing comment, so adding `// vetgate-ignore` keeps the identity."""
    return hashlib.sha256(_TRAILING_COMMENT_RE.sub("", text).strip().encode("utf-8")).hexdigest()[:16]


def home() -> Path:
    return Path(os.environ.get("VETGATE_HOME") or Path.home() / ".vetgate")


def log_path() -> Path:
    return home() / "findings.jsonl"


def _line_hash(path: Path, line: int) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    if not 1 <= line <= len(lines):
        return None
    return _norm_hash(lines[line - 1])


# ---- identity ---------------------------------------------------------------------------------------------------

@lru_cache(maxsize=64)
def _repo_of_top(top: str) -> tuple[str | None, str | None]:
    """(repo id, main checkout root) for a git top-level. The id hashes the root commit(s): shared by every
    worktree and clone, free of paths and URLs. The main root is the parent of the common git dir."""
    from . import gitsafe
    res = gitsafe.run(Path(top), "rev-list", "--max-parents=0", "HEAD", timeout=10)
    roots = sorted(res.stdout.split()) if res is not None and res.returncode == 0 else []
    repo = hashlib.sha256("\n".join(roots).encode()).hexdigest()[:12] if roots else None
    main_root = None
    res = gitsafe.run(Path(top), "rev-parse", "--path-format=absolute", "--git-common-dir", timeout=5)
    if res is not None and res.returncode == 0 and res.stdout.strip():
        common = Path(res.stdout.strip())
        if common.name == ".git":
            main_root = str(common.parent)
    return repo, main_root


@lru_cache(maxsize=256)
def _top_of_dir(d: str) -> str | None:
    from . import gitsafe
    top = gitsafe.toplevel(Path(d))
    return str(top.resolve()) if top is not None else None


def repo_info(path: Path) -> dict:
    """{"repo", "rel", "main_root"} of a file (all None outside a git repo or in one without commits)."""
    none = {"repo": None, "rel": None, "main_root": None}
    try:
        p = path.resolve()
        top = _top_of_dir(str(p if p.is_dir() else p.parent))
        if top is None:
            return none
        repo, main_root = _repo_of_top(top)
        if repo is None:
            return none
        return {"repo": repo, "rel": p.relative_to(top).as_posix(), "main_root": main_root}
    except (OSError, ValueError):
        return none


def _ident(r: dict) -> tuple:
    """Identity of a case: (repo id, relative path, rule, line_hash); the absolute path for records without them."""
    if r.get("repo") and r.get("rel"):
        return ("rel", r["repo"], r["rel"], r.get("rule"), r.get("line_hash"))
    return ("abs", r.get("file"), r.get("rule"), r.get("line_hash"))


def _rec_id(r: dict) -> str:
    return hashlib.sha1(json.dumps([_ident(r), r.get("ts")], default=str).encode("utf-8")).hexdigest()[:8]


def _language_of(path: Path) -> str | None:
    """Language pack name vetgate uses for this file (csharp, nodejs, ...), from its extension."""
    try:
        from . import languages
        lang = languages.for_path(path)
        return getattr(lang, "NAME", None) if lang is not None else None
    except Exception:  # noqa: BLE001
        return None


def log_findings(findings: list[dict], scanned: Path | None = None, current: list[dict] | None = None) -> None:
    """Append findings to the local log (best effort, never raises).

    `scanned` + `current` (the hook: the file just scanned and every finding it has now, any severity): open records
    of that file that are no longer reported get a resolution event (fixed, suppressed or rule_changed)."""
    if os.environ.get("VETGATE_NO_LOG") or not (findings or scanned is not None):
        return
    try:
        from . import __version__
        home().mkdir(parents=True, exist_ok=True)
        now = int(time.time())
        records = _load()
        seen = {_ident(r) for r in records if r.get("outcome") == "open"}
        events = _resolution_events(records, scanned, current or [], now) if scanned is not None else []
        if not findings and not events:
            return
        with log_path().open("a", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev) + "\n")
                seen.discard(_ident(ev))
            for f in findings:
                p = Path(f["file"])
                rec = {
                    "ts": now, "file": str(p.resolve()), **repo_info(p), "line": f["line"], "rule": f["rule"],
                    "severity": f["severity"], "language": f.get("language") or _language_of(p),
                    "line_hash": _line_hash(p, f["line"]), "vetgate_version": __version__,
                    "source": f.get("source"), "guard": f.get("guard"), "outcome": "open",
                    "snippet": _window(p, f["line"], f["rule"]),
                }
                key = _ident(rec)
                if key in seen:
                    continue  # same open finding reported again on a later edit (or from another worktree)
                seen.add(key)
                rec["id"] = _rec_id(rec)
                fh.write(json.dumps(rec) + "\n")
        try:
            os.chmod(log_path(), 0o600)  # owner-only where the OS supports it
        except OSError:
            pass
    except Exception:  # noqa: BLE001  best effort: logging must never affect the gate
        pass


def _is_config_file(path: Path) -> bool:
    """Config / env / container files hold secrets by nature: never keep a snippet of them (fail closed)."""
    try:
        from .languages import config
        return config.accepts(path) or path.name.lower().startswith(".env")
    except Exception:  # noqa: BLE001
        return True


def _window(path: Path, line: int, rule: str, context: int = 6) -> str:
    """Code around the finding, kept locally so the case survives later edits of the file.

    Never stored for secret-related rules or config files, and every window is passed through redact()
    so credentials in surrounding lines do not end up in the log or an exported dataset.
    """
    if rule in NO_SNIPPET_RULES or path.suffix.lower() in NO_SNIPPET_SUFFIXES or _is_config_file(path):
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
    # Fail closed: multi-line key blocks are dropped as a whole, then any credential-looking line, then the
    # remaining text is redacted.
    window = redact("\n".join(lines[lo:hi]))
    kept, in_block = [], False
    for t in window.splitlines():
        if _PEM_EDGE_RE.search(t):
            in_block = "BEGIN" in t
            kept.append("<line redacted>")
            continue
        if in_block or _SENSITIVE_LINE_RE.search(t) or _HIGH_ENTROPY_RE.search(t):
            kept.append("<line redacted>")
        else:
            kept.append(t)
    return "\n".join(kept)


NO_SNIPPET_RULES = {"HARDCODED_SECRET", "LOG_SENSITIVE_DATA", "TEST_STUB_LEAK", "CONFIG_HARDCODED_SECRET",
                    "ENV_FILE_NOT_GITIGNORED", "ENV_GITIGNORE_GAP"}
NO_SNIPPET_SUFFIXES = {".json", ".config", ".env", ".yml", ".yaml", ".properties", ".local", ".pem", ".key",
                       ".pfx", ".p12", ""}
_REDACT_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"gh[pousr]_[0-9A-Za-z]{36}"),
    re.compile(r"sk[-_](?:live_|test_|ant-)?[0-9A-Za-z\-_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{5,}"),  # JWT
]
_SENSITIVE_LINE_RE = re.compile(
    r"(?i)passw|\bpwd\b|secret|token|api[_ ]?key|credential|connection[_ ]?string|private[_ ]?key|accountkey|"
    r"sharedaccess|bearer|authorization|signing[_ ]?key|client[_ ]?secret|-----(?:BEGIN|END)")
_HIGH_ENTROPY_RE = re.compile(r"[\"'][A-Za-z0-9+/=_\-]{24,}[\"']|[A-Za-z0-9+/=]{40,}")
_PEM_EDGE_RE = re.compile(r"-----(?:BEGIN|END) [A-Z ]*-----")
_REDACT_KV = re.compile(
    r"(?i)((?:password|pwd|secret|api_?key|token|accountkey|sharedaccesskey|client_?secret)\s*[=:]\s*[\"']?)"
    r"([^\"';\s,)]{4,})")


def redact(text: str) -> str:
    for pat in _REDACT_PATTERNS:
        text = pat.sub("<redacted>", text)
    return _REDACT_KV.sub(lambda m: m.group(1) + "<redacted>", text)



def _label_of(r: dict) -> tuple[int, str] | None:
    """(label, strength) of a record for the dataset, or None. Explicit marks beat automatic outcomes."""
    if r.get("mark") in {"fp", "tp"}:
        return (1 if r["mark"] == "tp" else 0), "strong"
    if r.get("outcome") == "fixed" and r.get("verified"):
        return 1, "weak"
    if r.get("outcome") == "suppressed":
        return 0, "weak"
    return None


def export_dataset(dest: Path) -> int:
    """Write labeled cases: label 1 = true positive (explicit tp, or a finding whose flagged line was edited away),
    label 0 = false positive (explicit fp, or a vetgate-ignore). "label_strength" is "strong" for an explicit mark and
    "weak" for an automatic outcome. rule_changed / unverified / open / file_gone cases are left out.

    Local JSONL for training a learned second layer; never uploaded.
    """
    n = 0
    with dest.open("w", encoding="utf-8") as fh:
        for r in _load():
            lab = _label_of(r)
            if lab is None:
                continue
            fh.write(json.dumps({
                "rule": r["rule"], "language": r.get("language"), "severity": r["severity"],
                "label": lab[0], "label_strength": lab[1], "outcome": r.get("outcome"), "mark": r.get("mark"),
                "reason": r.get("mark_reason"), "vetgate_version": r.get("vetgate_version"),
                "source": r.get("source"), "guard": r.get("guard"), "code": r.get("snippet", ""),
            }) + "\n")
            n += 1
    return n


def _suppressed_at(supp: dict, rule: str, lines: list[int]) -> bool:
    return any(ln in supp and (supp[ln] is None or rule in supp[ln]) for ln in lines)


def _resolution_events(records: list[dict], scanned: Path, current: list[dict], now: int) -> list[dict]:
    """Events for the open records of the scanned file (matched by identity, so another worktree of the same repo
    counts) whose finding is gone. "fixed" needs the flagged line to be edited/removed in the SAME checkout the
    record came from; elsewhere the line may never have existed, so only suppressed / rule_changed (line present
    and unchanged) are decided."""
    from .core import suppressions
    try:
        p = scanned.resolve()
        text = p.read_text(encoding="utf-8", errors="ignore")
        supp = suppressions(p.read_bytes())
    except OSError:
        return []
    info = repo_info(p)
    lines = text.splitlines()
    hashes: dict[str, list[int]] = {}
    for i, t in enumerate(lines, start=1):
        hashes.setdefault(_norm_hash(t), []).append(i)
    present = {(f["rule"], _line_hash(Path(f["file"]), f["line"])) for f in current}
    now_count: dict[str, int] = {}
    for f in current:
        now_count[f["rule"]] = now_count.get(f["rule"], 0) + 1
    open_recs: dict[str, list[dict]] = {}
    for r in records:
        if r.get("outcome") != "open":
            continue
        if r["file"] == str(p) or (info["repo"] and r.get("repo") == info["repo"] and r.get("rel") == info["rel"]):
            open_recs.setdefault(r["rule"], []).append(r)
    out = []

    def event(r: dict, outcome: str) -> dict:
        return {"event": "resolved", "v": 2, "ts": now, "file": r["file"], "rel": r.get("rel"), "repo": r.get("repo"),
                "rule": r["rule"], "line_hash": r.get("line_hash"), "outcome": outcome}

    for rule, recs in open_recs.items():
        pending = []  # same checkout, flagged line gone from the file
        decided = 0
        for r in recs:
            if (rule, r.get("line_hash")) in present:
                continue
            moved_to = hashes.get(r.get("line_hash") or "", [])
            if moved_to:  # line unchanged: ignored by the user, or the rules changed
                out.append(event(r, "suppressed" if _suppressed_at(supp, rule, moved_to) else "rule_changed"))
                decided += 1
            elif r["file"] == str(p) and r.get("line_hash"):
                pending.append(r)
        # A flagged line that was only rewritten keeps the rule's count: its old record is superseded by the new one,
        # never counted as a fix. Only a drop in the count is a fix.
        resolved = max(0, len(recs) - now_count.get(rule, 0) - decided)
        for i, r in enumerate(pending):
            out.append(event(r, "fixed" if i < resolved else "superseded"))
    return out


def _load() -> list[dict]:
    """Logged findings with resolution and mark events folded in (the latest event wins). Every record gets an id.
    An old "fixed" (no evidence the line was edited) loads as "unverified"."""
    if not log_path().exists():
        return []
    out = []
    try:
        raw = log_path().read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    open_by_key: dict[tuple, dict] = {}
    marks: list[dict] = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("event") == "resolved":
            target = open_by_key.pop(_ident(rec), None)
            if target is not None and rec.get("outcome") in _RESOLVED:
                target["outcome"] = rec["outcome"]
                target["resolved_ts"] = rec.get("ts")
                if rec["outcome"] == "fixed" and rec.get("v", 1) >= 2:
                    target["verified"] = True
            continue
        if rec.get("event") == "mark":
            if rec.get("label") in {"fp", "tp"}:
                marks.append(rec)
            continue
        if {"file", "line", "rule", "severity"} <= rec.keys():
            out.append(rec)
            if rec.get("outcome") == "open":
                open_by_key[_ident(rec)] = rec
    for r in out:
        r.setdefault("id", _rec_id(r))
        if r.get("outcome") == "fixed" and not r.get("verified"):
            r["outcome"] = "unverified"  # old code: finding gone, but nothing says the code was edited
    for m in marks:
        for r in out:
            if r["id"] == m.get("id") or _ident(r) == _ident(m):
                r["mark"], r["mark_reason"], r["mark_ts"] = m["label"], m.get("reason"), m.get("ts")
    return out


OUTCOMES = ("fixed", "suppressed", "rule_changed", "open", "file_gone", "unverified")


def stats(records: list[dict]) -> dict:
    """Aggregate counts for `vetgate stats` (no file paths: safe to paste into a README). Superseded records (a
    flagged line rewritten, still flagged) are duplicates of a newer record and are left out."""
    from collections import Counter
    records = [r for r in records if r.get("outcome") != "superseded"]
    by_outcome = Counter(r.get("outcome", "open") for r in records)
    by_sev = Counter(r["severity"] for r in records)
    blocking = [r for r in records if r["severity"] in {"medium", "high"}]
    closed_blocking = [r for r in blocking if r.get("outcome") in {"fixed", "suppressed"}]
    rules: dict[str, Counter] = {}
    for r in records:
        rules.setdefault(r["rule"], Counter())[r.get("outcome", "open")] += 1
    top = sorted(rules.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))[:10]
    ts = [r["ts"] for r in records if isinstance(r.get("ts"), int)]
    marked = Counter(r["mark"] for r in records if r.get("mark"))
    return {
        "findings": len(records),
        "by_severity": {k: by_sev.get(k, 0) for k in ("high", "medium", "low", "info")},
        "by_outcome": {k: by_outcome.get(k, 0) for k in OUTCOMES},
        "marked": {"fp": marked.get("fp", 0), "tp": marked.get("tp", 0)},
        "blocking": len(blocking),
        "blocking_fixed": sum(1 for r in blocking if r.get("outcome") == "fixed"),
        "blocking_fix_rate": round(sum(1 for r in closed_blocking if r["outcome"] == "fixed") / len(closed_blocking), 3)
        if closed_blocking else None,
        "top_rules": [{"rule": k, "count": sum(v.values()), "fixed": v.get("fixed", 0),
                       "suppressed": v.get("suppressed", 0)} for k, v in top],
        "since": time.strftime("%Y-%m-%d", time.gmtime(min(ts))) if ts else None,
    }


def main_stats(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="vetgate stats",
                                 description="Summarise the local findings log (no paths; nothing is sent).")
    ap.add_argument("--json", action="store_true", help="Machine-readable output.")
    ap.add_argument("--resolve", action="store_true",
                    help="Re-check every open finding first (slow; same as `vetgate feedback`).")
    a = ap.parse_args(argv)
    if a.resolve:
        resolve()
    s = stats(_load())
    if a.json:
        print(json.dumps(s, indent=2))
        return 0
    if not s["findings"]:
        print(f"No findings logged yet ({log_path()}). The post-edit hook fills the log.")
        return 0
    o, sev = s["by_outcome"], s["by_severity"]
    print(f"vetgate stats (local log since {s['since']}, nothing sent)")
    print(f"  findings: {s['findings']}  (high {sev['high']}, medium {sev['medium']}, low {sev['low']})")
    print(f"  fixed {o['fixed']}, suppressed {o['suppressed']}, open {o['open']}, rule changed {o['rule_changed']}, "
          f"unverified {o['unverified']}, file gone {o['file_gone']}")
    if s["marked"]["fp"] or s["marked"]["tp"]:
        print(f"  marked by you: {s['marked']['fp']} false positive, {s['marked']['tp']} true positive")
    if s["blocking"]:
        rate = f", {s['blocking_fix_rate']:.0%} of the closed ones" if s["blocking_fix_rate"] is not None else ""
        print(f"  blocking (medium+): {s['blocking']}, fixed {s['blocking_fixed']}{rate}")
    print("  top rules: " + ", ".join(f"{t['rule']} {t['count']} ({t['fixed']} fixed)" for t in s["top_rules"][:5]))
    return 0


def _enrich(r: dict) -> None:
    """Fill repo id / relative path / main root / language of an old record. A file under <repo>/.runner-wt/<x>/ maps
    to <repo>/<rest>, so its deleted worktree still resolves to the main checkout."""
    if not r.get("repo"):
        info = {"repo": None}
        f = Path(r["file"])
        if f.exists():
            info = repo_info(f)
        else:
            m = _RUNNER_WT_RE.match(r["file"])
            if m and Path(m["root"]).is_dir():
                info = repo_info(Path(m["root"]) / m["rest"])
        if info["repo"]:
            r.update(info)
    if not r.get("language"):
        r["language"] = _language_of(Path(r["file"]))


def _candidates(r: dict) -> list[tuple[Path, bool]]:
    """Where to re-check a record: its own path (same checkout), then the same relative path in the main checkout."""
    out = [(Path(r["file"]), True)]
    if r.get("main_root") and r.get("rel"):
        alt = Path(r["main_root"]) / r["rel"]
        if str(alt) != r["file"]:
            out.append((alt, False))
    return out


def resolve() -> dict:
    """Re-check every open / file_gone / unverified finding and update its outcome. Returns counts per outcome.

    fixed needs the flagged line to be edited or removed in the checkout the finding came from. A finding that is
    gone while its line is unchanged is rule_changed. A record whose checkout is deleted is looked up by
    (repo id, relative path) in the main checkout; there it can become open, suppressed or rule_changed, never fixed."""
    from . import languages
    from .core import finalize, suppressions

    records = _load()
    cache: dict[str, tuple | None] = {}

    def state(p: Path):
        k = str(p)
        if k not in cache:
            lang = languages.for_path(p)
            try:
                if lang is None:
                    cache[k] = None
                else:
                    source = p.read_bytes()
                    raw, _ = lang.analyze(p, source, [x for x in lang.FOCUSES if x != "seo"], {})
                    raw = [x for x in raw if not x.get("xfile")]
                    current = {(f["rule"], _line_hash(p, f["line"])) for f in finalize(p, raw, "low", source)}
                    hashes: dict[str, list[int]] = {}
                    for i, t in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                        hashes.setdefault(_norm_hash(t), []).append(i)
                    cache[k] = (current, suppressions(source), hashes)
            except OSError:
                cache[k] = None
        return cache[k]

    relocated: list[dict] = []
    for r in records:
        if r.get("outcome") not in _RECHECK:
            continue
        _enrich(r)
        was = r["outcome"]
        found = None
        for p, same in _candidates(r):
            if p.exists():
                found = (p, same)
                break
        if found is None:
            if was == "open":
                r["outcome"] = "file_gone"
            continue
        p, same = found
        st = state(p)
        if st is None:
            if was == "open":
                r["outcome"] = "file_gone"
            continue
        current, supp, hashes = st
        lh, rule = r.get("line_hash"), r["rule"]
        moved_to = hashes.get(lh or "", [])
        if (rule, lh) in current:
            new = "open"
        elif moved_to:
            new = "suppressed" if _suppressed_at(supp, rule, moved_to) else "rule_changed"
        elif same and lh:
            new = "fixed"
            r["verified"] = True
        else:
            new = None  # cannot tell (other checkout, line absent): keep what we had
        if new is None:
            continue
        r["outcome"] = new
        if new != "open":
            r["resolved_ts"] = int(time.time())
        if not same:
            relocated.append(r)
    # Records brought back from another checkout duplicate any case already known under the same identity.
    moved = {id(r) for r in relocated}
    known = {(_ident(r), r["outcome"]) for r in records if id(r) not in moved}
    for r in sorted(relocated, key=lambda x: x.get("ts") or 0):
        k = (_ident(r), r["outcome"])
        if k in known:
            r["outcome"] = "superseded"
        known.add(k)
    if records:
        tmp = log_path().with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        tmp.replace(log_path())
    counts: dict[str, int] = {}
    for r in records:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    return counts


# ---- explicit labels ----------------------------------------------------------------------------------------------

def _find_records(records: list[dict], target: str, rule: str | None = None) -> list[dict]:
    """Records addressed by a record id (or unique id prefix) or by FILE:LINE; newest record per case."""
    file_part, _, line_part = target.rpartition(":")
    if file_part and line_part.isdigit():
        p = Path(file_part)
        info = repo_info(p) if p.exists() else {"repo": None, "rel": None}
        line = int(line_part)
        hits = [r for r in records if r.get("line") == line and (rule is None or r["rule"] == rule) and (
            r["file"] == str(p.resolve()) or (info["repo"] and r.get("repo") == info["repo"]
                                               and r.get("rel") == info["rel"]))]
    else:
        hits = [r for r in records if r["id"].startswith(target.lower())]
        if len({_ident(r) for r in hits}) > 1:
            raise ValueError(f"id prefix {target!r} is ambiguous")
    newest: dict[tuple, dict] = {}
    for r in sorted(hits, key=lambda x: x.get("ts") or 0):
        newest[_ident(r)] = r
    return list(newest.values())


def mark(label: str, target: str, reason: str | None = None, rule: str | None = None) -> list[dict]:
    """Append an explicit fp/tp label for the findings at `target`; returns the records marked."""
    if label not in {"fp", "tp"}:
        raise ValueError("label must be fp or tp")
    hits = _find_records(_load(), target, rule)
    if not hits:
        raise ValueError(f"no logged finding for {target!r} (see `vetgate feedback --list`)")
    home().mkdir(parents=True, exist_ok=True)
    now = int(time.time())
    with log_path().open("a", encoding="utf-8") as fh:
        for r in hits:
            fh.write(json.dumps({"event": "mark", "ts": now, "id": r["id"], "file": r["file"], "rel": r.get("rel"),
                                 "repo": r.get("repo"), "rule": r["rule"], "line_hash": r.get("line_hash"),
                                 "label": label, "reason": reason}) + "\n")
    try:
        os.chmod(log_path(), 0o600)
    except OSError:
        pass
    return hits


def main_mark(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="vetgate mark", description="Label a logged finding as a false or true "
                                 "positive (local only; becomes a strong label in `vetgate feedback --export`).")
    ap.add_argument("label", choices=["fp", "tp"], help="fp = false positive, tp = true positive.")
    ap.add_argument("target", help="FILE:LINE or a record id from `vetgate feedback --list`.")
    ap.add_argument("--reason", default=None, help="Why (optional, stored in the log and the dataset).")
    ap.add_argument("--rule", default=None, help="Only the finding of this rule when FILE:LINE has several.")
    a = ap.parse_args(argv)
    try:
        hits = mark(a.label, a.target, a.reason, a.rule)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    for r in hits:
        print(f"marked {a.label}: {r['id']} {r['rule']} {Path(r['file']).name}:{r['line']}")
    return 0


def list_records(records: list[dict], limit: int = 50) -> list[str]:
    rows = []
    for r in sorted((x for x in records if x.get("outcome") != "superseded"),
                    key=lambda x: x.get("ts") or 0, reverse=True)[:limit]:
        label = r.get("mark") and f"{r['mark']}*" or r.get("outcome", "open")
        where = f"{r.get('rel') or r['file']}:{r['line']}"
        rows.append(f"{r['id']}  {label:<12} {r['severity']:<6} {r['rule']}  {where}")
    return rows


def build_report(target: str, kind: str = "false-positive", rule: str | None = None, context: int = 3) -> tuple[str, str]:
    """Return (issue_url, body) for FILE:LINE. The snippet is shown to the user before anything is sent."""
    from . import __version__, languages
    from .core import finalize

    file_part, _, line_part = target.rpartition(":")
    if not file_part or not line_part.isdigit():
        raise ValueError("expected FILE:LINE")
    path, line = Path(file_part), int(line_part)
    text = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    lo, hi = max(0, line - 1 - context), min(len(text), line + context)
    snippet = "\n".join(text[lo:hi])
    finding = None
    lang = languages.for_path(path)
    if lang is not None:
        source = path.read_bytes()
        raw, _ = lang.analyze(path, source, [x for x in lang.FOCUSES if x != "seo"], {})
        raw = [x for x in raw if not x.get("xfile")]
        for f in finalize(path, raw, "low"):
            if f["line"] == line and (rule is None or f["rule"] == rule):
                finding = f
                break
    rule_id = (finding or {}).get("rule") or rule or "UNKNOWN"
    lang_name = getattr(lang, "NAME", "unknown")
    title = f"[{kind}] {rule_id} ({lang_name})"
    why = "\n".join(f"- **{k}**: {finding[k]}" for k in ("source", "guard", "sink") if finding and finding.get(k))
    body = (f"**Kind:** {kind}\n**Rule:** {rule_id}\n**vetgate:** {__version__}\n**Language pack:** {lang_name}\n\n"
            f"{why}\n\n**Minimal snippet** (please remove anything confidential):\n\n```\n{snippet}\n```\n\n"
            "**Why is this wrong?**\n\n")
    url = REPO_ISSUES + "?" + urllib.parse.urlencode({"title": title, "body": body, "labels": kind})
    return url, body


def main_feedback(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="vetgate feedback", description="Label logged findings; optionally export a dataset.")
    ap.add_argument("--export", metavar="FILE", help="Write labeled cases (JSONL) for training a second layer.")
    ap.add_argument("--list", action="store_true", help="List logged findings with their short ids (for `vetgate mark`).")
    ap.add_argument("--limit", type=int, default=50, help="Rows shown by --list (newest first).")
    a = ap.parse_args(argv)
    counts = resolve()
    if a.list:
        print("\n".join(list_records(_load(), a.limit)) or "No findings logged yet.")
        print("id  outcome (* = marked by you)  severity  rule  where. Label one: vetgate mark fp|tp ID")
    if a.export:
        n = export_dataset(Path(a.export))
        print(f"Exported {n} labeled cases to {a.export} (local file, nothing uploaded).")
    if not counts:
        print(f"No findings logged yet ({log_path()}).")
        return 0
    total = sum(counts.values())
    print(f"{total} logged findings in {log_path()}")
    for k in (*OUTCOMES, "superseded"):
        if counts.get(k):
            print(f"  {k:<12} {counts[k]}")
    print("fixed ~ true positive (line edited), suppressed ~ false positive, rule_changed = no evidence. "
          "Label one yourself: vetgate mark fp|tp FILE:LINE")
    return 0


def main_report(argv: list[str]) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="vetgate report", description="Prepare a GitHub issue for a finding (you review it first).")
    p.add_argument("target", help="FILE:LINE")
    p.add_argument("--kind", choices=["false-positive", "missed-issue"], default="false-positive")
    p.add_argument("--rule", default=None)
    p.add_argument("--open", action="store_true", help="Open the prefilled issue in your browser.")
    a = p.parse_args(argv)
    try:
        url, body = build_report(a.target, a.kind, a.rule)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    print(body)
    print("Review the snippet above. Nothing has been sent.")
    if a.open:
        webbrowser.open(url)
    else:
        print(f"To submit, open:\n{url}")
    return 0
