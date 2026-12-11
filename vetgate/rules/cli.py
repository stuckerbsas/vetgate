"""`vetgate rules split [CLAUDE.md] [--root DIR] [--write | --out DIR] ...`
`vetgate rules for FILE [--max N | --all]`: only the rule traps that apply to FILE (rules on demand).
`vetgate rules usage <report.json...> [--known ids.txt]`"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import split as S


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vetgate rules", description="Path-scoped rules for coding agents.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("split", help="move the long detail of CLAUDE.md rules into .claude/rules/*.md with paths: "
                                     "(plan only unless --write or --out)")
    s.add_argument("file", nargs="?", default="CLAUDE.md")
    s.add_argument("--root", help="repo root (default: the CLAUDE.md folder)")
    s.add_argument("--db", help="vetgate graph database (default <root>/.vetgate/graph.db when present)")
    s.add_argument("--min-bytes", type=int, default=3000, help="only rules at least this large are moved (default 3000)")
    s.add_argument("--max-cover", type=float, default=0.25, help="keep a rule inline when its paths match more than "
                                                                  "this share of the files (default 0.25)")
    s.add_argument("--max-token-files", type=int, default=25, help="a name found in more files than this is too generic (default 25)")
    s.add_argument("--git-days", type=int, default=0, help="also report the share of recent commits that would load each rule")
    s.add_argument("--rules-dir", default=".claude/rules")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true", help="rewrite CLAUDE.md in place and write the rule files")
    g.add_argument("--out", help="write the slim CLAUDE.md and the rule files under this folder instead")
    s.add_argument("--force", action="store_true", help="overwrite existing rule files")
    s.add_argument("-v", "--verbose", action="store_true", help="list globs and trigger names")
    f = sub.add_parser("for", help="rules on demand: print only the rule traps that apply to FILE (from .agent-rules/ "
                                   "when it exists, else .claude/rules/)")
    f.add_argument("file")
    f.add_argument("--root", help="repo root (default: git top level of FILE, else the current folder)")
    f.add_argument("--rules-dir", help="folder with the rule files (default .agent-rules if present, else .claude/rules)")
    f.add_argument("--max", type=int, default=3, help="most traps to print (default 3)")
    f.add_argument("--all", action="store_true", help="every trap of the matching rules")
    f.add_argument("--no-cache", action="store_true", help="do not read or write .vetgate/rules-index.json")
    x = sub.add_parser("index", help="build .vetgate/rules-index.json for `rules for` and the rules hook")
    x.add_argument("--root", default=".")
    x.add_argument("--rules-dir")
    u = sub.add_parser("usage", help="hits per rule id across vetgate JSON reports")
    u.add_argument("reports", nargs="+", help="files written by `vetgate ... --format json`")
    u.add_argument("--known", help="file with one rule id per line: ids with no hit are listed with 0")
    a = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    if a.cmd == "usage":
        return _usage(a)

    if a.cmd == "for":
        return _for(a)
    if a.cmd == "index":
        from . import ondemand as O
        root = Path(a.root).resolve()
        rdir = O.rules_dir(root, a.rules_dir)
        cache = root / ".vetgate" / "rules-index.json"
        try:
            cache.unlink()
        except OSError:
            pass
        rules = O.load_index(root, rdir, cache)
        (root / ".vetgate" / "rules-index.building").unlink(missing_ok=True)
        print(f"rules index: {len(rules)} rules, {sum(len(r.traps) for r in rules)} traps from {rdir}")
        return 0
    f = Path(a.file).resolve()
    if not f.is_file():
        print(f"vetgate rules: {f} not found", file=sys.stderr)
        return 2
    root = Path(a.root).resolve() if a.root else f.parent
    db = Path(a.db) if a.db else (root / ".vetgate" / "graph.db")
    p = S.plan(f, root, db=db if db.exists() else None, min_bytes=a.min_bytes, max_token_files=a.max_token_files,
               max_cover=a.max_cover, git_days=a.git_days, rules_dir=a.rules_dir)
    print(S.report(p, verbose=a.verbose))
    if a.write or a.out:
        if f.parent != root and a.write:
            print("vetgate rules: --write needs CLAUDE.md at the repo root (use --out)", file=sys.stderr)
            return 2
        try:
            written = S.apply(p, Path(a.out).resolve() if a.out else root, a.rules_dir, force=a.force)
        except FileExistsError as e:
            print(f"vetgate rules: {e}", file=sys.stderr)
            return 2
        for w in written:
            print(f"wrote {w}")
    return 0


def _usage(a) -> int:
    from . import usage as U
    try:
        names, per_rule = U.count(a.reports)
        known = []
        if a.known:
            known = [ln.strip() for ln in Path(a.known).read_text(encoding="utf-8").splitlines()
                     if ln.strip() and not ln.lstrip().startswith("#")]
    except (OSError, ValueError, KeyError) as e:
        print(f"vetgate rules usage: {e}", file=sys.stderr)
        return 2
    print(U.report(names, per_rule, known))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def _for(a) -> int:
    from . import ondemand as O
    import subprocess
    f = Path(a.file)
    if a.root:
        root = Path(a.root).resolve()
    else:
        start = (f.resolve().parent if f.is_absolute() or f.exists() else Path.cwd())
        while not start.is_dir() and start != start.parent:
            start = start.parent
        try:
            top = subprocess.run(["git", "-C", str(start), "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=15)
            root = Path(top.stdout.strip()).resolve() if top.returncode == 0 and top.stdout.strip() else Path.cwd()
        except OSError:
            root = Path.cwd()
    try:
        rel = (f.resolve().relative_to(root) if f.is_absolute() or f.exists() else f).as_posix()
    except ValueError:
        print(f"vetgate rules: {f} is outside {root}", file=sys.stderr)
        return 2
    rdir = O.rules_dir(root, a.rules_dir)
    rules = O.build(root, rdir, root / ".vetgate" / "graph.db") if a.no_cache else O.load_index(root, rdir)
    res = O.for_file(rules, rel, 0 if a.all else a.max)
    print(O.render(res, rel) or f"no rule in {rdir} applies to {rel}")
    return 0
