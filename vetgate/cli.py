"""vetgate: multi-language, multi-focus local code gate.

  vetgate [targets...]
  vetgate run -- CMD...            run CMD, save the full log, print a compact summary (exit code = CMD's)
  vetgate feedback [--list]        label logged findings (fixed / suppressed / rule_changed / open); --list shows ids
  vetgate mark fp|tp FILE:LINE|ID  explicit label for a logged finding [--reason TEXT]
  vetgate report FILE:LINE         prepare a reviewed GitHub issue for a false positive / missed issue --focus security,quality,performance [--lang auto|csharp,...] [--diff [REF]] [--files-from PATH]

Files are routed to a language pack by extension; each pack runs only the focuses it supports.
Exit codes: 0 = no findings at/above threshold, 1 = findings, 2 = usage/runtime error.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from . import languages
from . import testsecret
from . import __version__
from .core import (
    SEVERITY_RANK, expand_targets, files_from_diff, files_from_list, finalize, keep_file, render_compact, render_sarif, render_text,
)

ALL_FOCUSES = ("security", "debug", "quality", "practices", "performance")


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vetgate", description="Local multi-language security & quality gate.")
    p.add_argument("targets", nargs="*", default=["."], help="Files or directories (default: current directory).")
    p.add_argument("--focus", type=_csv, default=None,
                   help="Comma list of: security, debug, quality, practices, performance, all (default: security); "
                        "deps (vulnerable dependencies via OSV.dev, network, never part of 'all').")
    p.add_argument("--offline", action="store_true", help="[deps] No network: use only the local OSV cache.")
    p.add_argument("--lang", type=_csv, default=["auto"],
                   help=f"Comma list of language packs or 'auto' (available: {', '.join(languages.LANGUAGE_PACKAGES)}).")
    p.add_argument("--min-severity", choices=["info", "low", "medium", "high"], default=None,
                   help="Default: medium for security-only runs, low when debug/quality are selected. "
                        "Informational (info) findings are shown whenever low ones are; they never fail the run.")
    p.add_argument("--files-from", metavar="PATH", help="Scan only the paths listed in PATH ('-' = stdin).")
    p.add_argument("--diff", nargs="?", const="HEAD", metavar="REF",
                   help="Scan only files changed vs REF (default HEAD) plus untracked files.")
    p.add_argument("--project-walk", action="store_true", help=argparse.SUPPRESS)  # pre-commit: repo-wide checks stay on
    p.add_argument("--include-tests", action="store_true", help="Scan test projects/files fully (default: only real-shaped credentials are reported there).")
    p.add_argument("--format", choices=["json", "text", "compact", "sarif"], default="json")
    p.add_argument("--disable", type=_csv, default=[], metavar="RULES", help="Comma list of rule ids to skip.")
    p.add_argument("--strict-ignores", action="store_true",
                   help="A vetgate-ignore without a written reason suppresses nothing and is reported "
                        "(IGNORE_WITHOUT_REASON). Also: strict_ignores = true in .vetgate.toml.")
    p.add_argument("--version", action="version", version=f"vetgate {__version__}")
    p.add_argument("--baseline", nargs="?", const="", metavar="FILE",
                   help="Hide findings recorded in FILE (default: .vetgate-baseline.json, auto-used if present).")
    p.add_argument("--write-baseline", nargs="?", const="", metavar="FILE",
                   help="Record current findings as the baseline (default: .vetgate-baseline.json at the scan root).")
    p.add_argument("--no-baseline", action="store_true", help="Ignore any baseline file.")
    p.add_argument("--no-fail", action="store_true", help="Always exit 0 (report-only).")
    p.add_argument("--config", metavar="FILE", help="Read this config file instead of .vetgate.toml in the repo root.")
    p.add_argument("--no-config", action="store_true", help="Ignore .vetgate.toml.")
    g = p.add_argument_group("language-specific options")
    g.add_argument("--include-dapper", action="store_true", help="[csharp] Include dynamic Dapper SQL calls.")
    return p


def apply_baseline(args, results: list[dict]) -> dict:
    """--write-baseline / --baseline handling; mutates results in place and returns report fields."""
    from . import baseline
    targets = [Path(t) for t in args.targets] or [Path(".")]
    root = baseline.find_root(targets[0])
    findings = [f for r in results for f in r["findings"]]
    if getattr(args, "write_baseline", None) is not None:
        path = Path(args.write_baseline) if args.write_baseline else root / baseline.DEFAULT_NAME
        return {"baseline_written": str(path), "baseline_size": baseline.write(path, findings, root)}
    if getattr(args, "no_baseline", False):
        return {}
    spec = getattr(args, "baseline", None)
    path = Path(spec) if spec else root / baseline.DEFAULT_NAME
    if not path.is_file():
        if spec:
            raise FileNotFoundError(f"baseline not found: {path}")
        return {}
    known = baseline.load(path)
    hidden = 0
    for r in results:
        r["findings"], n = baseline.filter_new(r["findings"], known, root)
        hidden += n
    return {"baseline": str(path), "baseline_hidden": hidden}


def load_config(args) -> dict:
    """Merge .vetgate.toml (or --config FILE) into args; explicit CLI flags win, --disable lists are combined."""
    from . import config
    if getattr(args, "no_config", False):
        cfg = {}
    elif getattr(args, "config", None):
        cfg = config.load(Path(args.config))
    else:
        cfg = config.discover(Path(args.targets[0]) if args.targets else Path("."))
    args.focus = args.focus or cfg.get("focus") or ["security"]
    args.min_severity = args.min_severity or cfg.get("min_severity")
    args.disable = list(dict.fromkeys([*cfg.get("disable", []), *args.disable]))
    args.include_tests = args.include_tests or cfg.get("include_tests", False)
    args.strict_ignores = getattr(args, "strict_ignores", False) or cfg.get("strict_ignores", False)
    return cfg


def _env_checks(args, cfg, targets, candidates, full_scan: bool, results: list[dict], min_sev: str) -> None:
    from . import envfiles
    from .config import apply_severity, is_excluded
    if full_scan:
        files, gitignores = envfiles.walk(targets, args.include_tests)
    else:
        files = [f for f in candidates if f.is_file() and envfiles.candidate_kind(f)]
        gitignores = []
    files = [f for f in files if not is_excluded(f, cfg)]
    gitignores = [g for g in gitignores if not is_excluded(g, cfg)]
    by_file = {r["file"]: r for r in results}
    for fpath, fd in envfiles.analyze(files, gitignores):
        apply_severity([fd], cfg)
        p = Path(fpath)
        try:
            src = p.read_bytes() if p.stat().st_size <= envfiles.MAX_BYTES and p.suffix.lower() not in {".pfx", ".p12"} else None
        except OSError:
            src = None
        kept = finalize(p, [fd], min_sev, src, set(args.disable))
        if not kept:
            continue
        if fpath not in by_file:
            by_file[fpath] = {"file": fpath, "language": "config", "syntax_errors": False, "findings": []}
            results.append(by_file[fpath])
        by_file[fpath]["findings"].extend(kept)


def _seo_checks(args, cfg, targets, repo_files, results: list[dict], min_sev: str) -> None:
    from . import seo
    from .config import apply_severity
    roots = [t for t in targets if t.is_dir()]
    by_file = {r["file"]: r for r in results}
    for fpath, fd in seo.project_findings(roots, repo_files):
        apply_severity([fd], cfg)
        p = Path(fpath)
        try:
            src = p.read_bytes()
        except OSError:
            src = None
        kept = finalize(p, [fd], min_sev, src, set(args.disable))
        if not kept:
            continue
        if fpath not in by_file:
            by_file[fpath] = {"file": fpath, "language": "html", "syntax_errors": False, "findings": []}
            results.append(by_file[fpath])
        by_file[fpath]["findings"].extend(kept)


def _merge_foreign(foreign: dict, results: list[dict], args, cfg, min_sev: str, langs, targets) -> None:
    """Findings the analysis of one file reported at a line of another file (callee side of a cross-file flow): they join
    that file's result, skipping files a scan would not look at and lines the file's own analysis already reports."""
    from .config import apply_severity, is_excluded
    by_real = {}
    for r in results:
        try:
            by_real[str(Path(r["file"]).resolve())] = r
        except OSError:
            continue
    base = targets[0] if targets and targets[0].is_dir() else None
    for real, fds in foreign.items():
        p = Path(real)
        lang = languages.for_path(p, langs)
        if lang is None or is_excluded(p, cfg) or not keep_file(p, False, args.include_tests, lang.is_test_file, base=base):
            continue
        try:
            src = p.read_bytes()
        except OSError:
            continue
        r = by_real.get(real)
        # the file's own analysis already reports (line, rule): the cross-file one only replaces it when it is more severe
        # (a low "dynamic SQL" hint becomes the high finding with its request source)
        have = {(x["line"], x["rule"]): x for x in r["findings"]} if r else {}
        fds = [fd for fd in fds if (fd["line"], fd["rule"]) not in have or
               SEVERITY_RANK[fd["severity"]] > SEVERITY_RANK[have[(fd["line"], fd["rule"])]["severity"]]]
        if r and fds:
            drop = {(fd["line"], fd["rule"]) for fd in fds}
            r["findings"] = [x for x in r["findings"] if (x["line"], x["rule"]) not in drop]
        for fd in fds:
            fd.pop("file", None)
            fd.setdefault("language", lang.NAME)
        apply_severity(fds, cfg)
        kept = finalize(p, fds, min_sev, src, set(args.disable), strict_ignores=args.strict_ignores)
        if not kept:
            continue
        if r is None:
            r = {"file": real, "language": lang.NAME, "syntax_errors": False, "findings": []}
            results.append(r)
            by_real[real] = r
        r["findings"] = sorted([*r["findings"], *kept], key=lambda x: (x["line"], x["rule"]))


def _display_dir(d: str) -> str:
    try:
        return Path(d).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return Path(d).as_posix()


def _skipped_note(dirs: list[str], limit: int = 5) -> str:
    shown = ", ".join(dirs[:limit]) + (f" +{len(dirs) - limit} more" if len(dirs) > limit else "")
    return f"-- skipped {len(dirs)} worktree / build-copy dir(s): {shown} (see skipped_dirs in --format json)"


def _read_error(e: OSError) -> str:
    return f"{type(e).__name__}: {e.strerror or e}" + (f" (errno {e.errno})" if e.errno is not None else "")


def _unreadable_note(items: list[dict], limit: int = 5) -> str:
    shown = ", ".join(i["file"] for i in items[:limit]) + (f" +{len(items) - limit} more" if len(items) > limit else "")
    return f"-- skipped {len(items)} unreadable file(s): {shown} (see unreadable_files in --format json)"


def run(args) -> tuple[dict, int]:
    from .config import apply_severity, is_excluded
    from .crossfile import reset_budgets
    reset_budgets()  # each scan gets its own cross-file time budget, even in a long-lived process
    cfg = load_config(args)
    focuses = list(ALL_FOCUSES) if "all" in args.focus else args.focus
    if "all" in args.focus and "deps" in args.focus:  # deps (network) only when named explicitly
        focuses.append("deps")
    if "all" in args.focus and "seo" in args.focus:  # seo is opt-in too: only when named
        focuses.append("seo")
    bad = [f for f in focuses if f not in (*ALL_FOCUSES, "deps", "seo")]
    if bad:
        raise ValueError(f"unknown focus: {', '.join(bad)}")
    langs = languages.all_languages() if "auto" in args.lang else [languages.get(n) for n in args.lang]
    min_sev = args.min_severity or ("medium" if set(focuses) <= {"security", "deps"} else "low")
    options = {"include_dapper": args.include_dapper, "thresholds": cfg.get("thresholds", {})}
    if args.files_from or args.diff is not None:  # touched files only: absence rules never walk the project...
        options["project_walk"] = args.project_walk  # ...except at commit time (vetgate-pre-commit)
    ext_map = {ext: lang for lang in langs for ext in lang.EXTENSIONS}

    t0 = time.perf_counter()
    targets = [Path(t) for t in args.targets]
    options["scan_roots"] = [str(t.resolve()) for t in targets if t.is_dir()]  # where a pack may look for sibling project files
    if "seo" in focuses and not (args.files_from or args.diff is not None):
        options["seo_project"] = True  # templates are judged together (layouts + views) in _seo_checks
    from . import core, gitignore
    core.reset_skipped()
    gitignore.trust_roots(targets)  # git runs only in the repositories that hold the targets
    if args.files_from or args.diff is not None:
        base = targets[0] if targets and targets[0].is_dir() else None
        candidates = files_from_list(args.files_from, base) if args.files_from else files_from_diff(targets[0], args.diff)
        explicit = False
    else:
        by_name = [lang for lang in langs if getattr(lang, "MATCH_BY_NAME", False)]
        by_ext = {e for lang in langs if not getattr(lang, "MATCH_BY_NAME", False) for e in lang.EXTENSIONS}
        candidates = expand_targets(targets, by_ext,
                                    (lambda f: any(lang.accepts(f) for lang in by_name)) if by_name else None) \
            if focuses != ["deps"] else []  # deps-only: manifests are discovered by vetgate/deps
        explicit_files = {t.resolve() for t in targets if t.is_file()}
        explicit = None  # decided per file below

    if explicit is None:  # full scan: the db pack builds one schema model across every scanned .sql file
        dbp = languages.get("db")
        options["db_files"] = [f for f in candidates if f.suffix.lower() == ".sql" and not is_excluded(f, cfg)
                               and (args.include_tests or not dbp.is_test_file(f))]
    results, skipped, repo_files, unreadable = [], {}, [], []
    foreign: dict[str, list[dict]] = {}
    for f in (sorted(set(candidates)) if focuses != ["deps"] else []):  # deps-only: no code analysis
        lang = languages.for_path(f, langs)
        if lang is None:
            continue
        is_explicit = explicit if explicit is not None else f.resolve() in explicit_files
        scan_base = targets[0] if targets and targets[0].is_dir() else None
        if not keep_file(f, is_explicit, True, lang.is_test_file,  # test files are kept: see tests_only_secrets
                         listed=explicit is False, base=scan_base) or is_excluded(f, cfg):
            continue
        # test files without --include-tests: only real-shaped credentials are reported (vetgate/testsecret.py)
        tests_only_secrets = not args.include_tests and (
            (not is_explicit and lang.is_test_file(f)) or testsecret.is_test(f, scan_base))
        active = [x for x in focuses if x in lang.FOCUSES]
        if tests_only_secrets:
            active = [x for x in active if x == "security"]
            if not active:
                continue
        for x in focuses:
            if x not in lang.FOCUSES and x != "deps":
                skipped.setdefault(lang.NAME, set()).add(x)
        try:
            source = f.read_bytes()
        except OSError as e:  # blocked by antivirus, locked, permission denied, cloud placeholder: skip, keep scanning
            unreadable.append({"file": str(f), "error": _read_error(e)})
            continue
        findings, syntax_errors = lang.analyze(f, source, active, options)
        if tests_only_secrets:
            findings = [x for x in testsecret.secrets_only(f, findings, scan_base, source) if not x.get("file")]
            for fd in findings:
                fd.setdefault("language", lang.NAME)
            apply_severity(findings, cfg)
            results.append({"file": str(f), "language": lang.NAME, "syntax_errors": False,
                            "findings": finalize(f, findings, min_sev, source, set(args.disable),
                                                 strict_ignores=args.strict_ignores)})
            continue
        # cross-file findings (vetgate/crossfile.py) sit at a line of another file: routed to that file's result below
        for fd in [x for x in findings if x.get("file")]:
            foreign.setdefault(str(Path(fd["file"]).resolve()), []).append(fd)
        findings = [x for x in findings if not x.get("file")]
        findings = core.apply_path_context(f, findings, targets[0] if targets and targets[0].is_dir() else None, source)
        for fd in findings:
            fd.setdefault("language", lang.NAME)
        apply_severity(findings, cfg)
        repo_files.append((f, lang.NAME, source))
        results.append({"file": str(f), "language": lang.NAME, "syntax_errors": syntax_errors,
                        "findings": finalize(f, findings, min_sev, source, set(args.disable),
                                             strict_ignores=args.strict_ignores)})

    if foreign:
        _merge_foreign(foreign, results, args, cfg, min_sev, langs, targets)

    # Repo-level helper checks need every file at once: only on a full scan, never on --diff / --files-from.
    if "quality" in focuses and explicit is None and repo_files:
        from .repo import analyze as repo_analyze
        by_file = {r["file"]: r for r in results}
        sources = {str(f): src for f, _, src in repo_files}
        for fpath, fd in repo_analyze(repo_files, cfg.get("thresholds", {}).get("grab_bag_max")):
            apply_severity([fd], cfg)
            kept = finalize(Path(fpath), [fd], min_sev, sources.get(fpath), set(args.disable))
            if kept and fpath in by_file:
                by_file[fpath]["findings"].extend(kept)

    # Env / secret file presence (security): every file on a full scan, only the listed files on --diff/--files-from.
    if "security" in focuses and ("auto" in args.lang or "config" in args.lang):
        _env_checks(args, cfg, targets, candidates, explicit is None, results, min_sev)

    # SEO project-level checks (robots.txt, sitemap, llms.txt, favicon): full scan only, never --diff / --files-from.
    if "seo" in focuses and explicit is None:
        _seo_checks(args, cfg, targets, repo_files, results, min_sev)

    deps_info = {}
    # Manifests: DEPENDENCY_UNPINNED (security, offline); DEPENDENCY_VULNERABLE only with the opt-in deps focus.
    if "deps" in focuses or ("security" in focuses and "auto" in args.lang):
        from .deps import run_cli
        deps_info = run_cli(args, cfg, targets, candidates, explicit is None, results, min_sev)

    base_info = apply_baseline(args, results)
    info = sum(1 for r in results for f in r["findings"] if f["severity"] == "info")
    total = sum(len(r["findings"]) for r in results) - info  # informational findings are counted apart
    report = {
        "focus": focuses,
        "languages": sorted({r["language"] for r in results}),
        "min_severity": min_sev,
        "scanned_files": len(results),
        "total_findings": total,
        "info_findings": info,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000),
        "unsupported_focus": {k: sorted(v) for k, v in skipped.items()},
        "results": [r for r in results if r["findings"]],
        "skipped_dirs": sorted(_display_dir(d) for d in core.SKIPPED_DIRS),
        "unreadable_files": unreadable,
        **base_info,
        **deps_info,
    }
    return report, (0 if args.no_fail or total == 0 or "baseline_written" in base_info else 1)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in {"report", "feedback", "stats", "mark"}:
        from . import feedback
        return {"report": feedback.main_report, "feedback": feedback.main_feedback, "mark": feedback.main_mark,
                "stats": feedback.main_stats}[argv[0]](argv[1:])
    if argv and argv[0] == "run":  # `vetgate run [--max-tokens N] -- <command...>`: condensed command output for agents
        from .condense.cli import main as run_main
        return run_main(argv[1:])
    if argv and argv[0] == "graph":  # `vetgate graph build|update|where|callers|callees|file|route|show|tests ...`
        from .graph.cli import main as graph_main
        return graph_main(argv[1:])
    if argv and argv[0] == "init":  # `vetgate init [repo] [--local] [--dry-run]`: skill, hooks, graph, dupes index, MCP
        from .init import main as init_main
        return init_main(argv[1:])
    if argv and argv[0] == "rules":  # `vetgate rules split [CLAUDE.md] ...`
        from .rules.cli import main as rules_main
        return rules_main(argv[1:])
    if argv and argv[0] == "dupes":  # `vetgate dupes build|update|check ...`
        from .dupes_cli import main as dupes_main
        return dupes_main(argv[1:])
    if argv and argv[0] == "sessions":  # `vetgate sessions index|search|show|stats ...`
        from .sessions.cli import main as sessions_main
        return sessions_main(argv[1:])
    if argv and argv[0] == "memory":  # `vetgate memory distill|show|confirm|reject|check|import|digest|stats ...`
        from .memory.cli import main as memory_main
        return memory_main(argv[1:])
    if argv and argv[0] == "deps":  # `vetgate deps [targets] [--offline]` == `vetgate [targets] --focus deps`
        argv = [*argv[1:], "--focus", "deps"] if "--focus" not in argv else argv[1:]
    args = build_parser().parse_args(argv)
    try:
        report, code = run(args)
    except (FileNotFoundError, RuntimeError, ValueError, ModuleNotFoundError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if args.format in ("text", "compact", "sarif"):  # json carries them in "notes"
        for note in report.get("notes", []):
            print(f"-- {note}", file=sys.stderr)
    if args.format in ("text", "compact") and report.get("skipped_dirs"):
        print(_skipped_note(report["skipped_dirs"]), file=sys.stderr)
    if args.format in ("text", "compact") and report.get("unreadable_files"):
        print(_unreadable_note(report["unreadable_files"]), file=sys.stderr)
    if args.format == "text":
        print(render_text(report["results"]))
        print(f"-- {report['scanned_files']} file(s), {report['total_findings']} finding(s)"
              + (f", {report['info_findings']} info" if report.get("info_findings") else "")
              + f", min-severity={report['min_severity']}, {report['elapsed_ms']} ms"
              + (f", {report['baseline_hidden']} hidden by baseline" if report.get("baseline_hidden") else ""), file=sys.stderr)
    elif args.format == "compact":
        print(render_compact(report["results"]))
        if report.get("baseline_hidden"):
            print(f"-- {report['baseline_hidden']} finding(s) hidden by baseline", file=sys.stderr)
    elif args.format == "sarif":
        print(json.dumps(render_sarif(report["results"], __version__), indent=2))
    else:
        print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
