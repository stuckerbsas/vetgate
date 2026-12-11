"""Fixture-driven regression suite for every language pack.

Layout: fixtures/<language>/*_fixture.<ext>. Each fixture declares the rules it owns with a
`FIXTURE-RULES: A, B` comment and marks every expected finding with `EXPECT: RULE` on the finding's line.
For owned rules the reported (line, rule) set must match the markers exactly.

False-positive targets are real codebases scanned with the default gate (focus security, min-severity medium);
they must produce 0 findings. Sources, combined: --fp-target (repeatable; replaces the others), $VETGATE_FP_TARGETS
(os.pathsep-separated) and the untracked, gitignored vetgate.local.json ({"fp_targets": ["/path/to/codebase"]}).
With none configured the step is skipped with a message.

Exit code 0 = all green, 1 = any regression.
"""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from vetgate import languages
from vetgate.core import IGNORED_DIRS, WHY_FIELDS, finalize

HERE = Path(__file__).parent
RULES_RE = re.compile(r"FIXTURE-RULES:\s*([A-Z0-9_,\s]+)")
EXPECT_RE = re.compile(r"EXPECT:\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)")
LOCAL_CONFIG = HERE / "vetgate.local.json"  # gitignored: {"fp_targets": ["C:/path/to/real/codebase"]}


def default_fp_targets() -> list[Path]:
    targets = [Path(t) for t in os.environ.get("VETGATE_FP_TARGETS", "").split(os.pathsep) if t.strip()]
    if LOCAL_CONFIG.exists():
        targets += [Path(t) for t in json.loads(LOCAL_CONFIG.read_text(encoding="utf-8")).get("fp_targets", [])]
    return targets


ALL_OPTIONS = {"include_dapper": True}


def check_fixture(path: Path, lang) -> list[str]:
    text = path.read_text(encoding="utf-8")
    m = RULES_RE.search(text)
    if not m:
        return [f"{path.name}: missing FIXTURE-RULES header"]
    owned = {r.strip() for r in m.group(1).split(",") if r.strip()}
    expected = set()
    for i, line in enumerate(text.splitlines(), start=1):
        if "FIXTURE-RULES" in line:
            continue
        em = EXPECT_RE.search(line)
        if em:
            expected |= {(i, r.strip()) for r in em.group(1).split(",")}
    source = path.read_bytes()
    findings, _ = lang.analyze(path, source, list(lang.FOCUSES), ALL_OPTIONS)
    ms = re.search(r"FIXTURE-MIN-SEVERITY:\s*(low|medium|high)", text)  # taint-decision fixtures: dynamic-string hints (low) are not judged
    findings = finalize(path, findings, ms.group(1) if ms else "low", source)
    actual = {(f["line"], f["rule"]) for f in findings if f["rule"] in owned}
    errors = [f"{lang.NAME}/{path.name}:{ln}: MISSED {r} (false negative)" for ln, r in sorted(expected - actual)]
    errors += [f"{lang.NAME}/{path.name}:{ln}: UNEXPECTED {r} (false positive)" for ln, r in sorted(actual - expected)]
    errors += [f"{lang.NAME}/{path.name}:{f['line']}: {f['rule']} has an empty why-field"
               for f in findings if f["rule"] in owned and not all(f.get(k) for k in WHY_FIELDS)]
    print(f"  [{'ok ' if not errors else 'FAIL'}] {lang.NAME}/{path.name}: {len(expected)} expected, "
          f"{len(actual)} reported ({', '.join(sorted(owned))})")
    return errors


# rules whose medium hits on the calibration target were reviewed and confirmed as real issues
CONFIRMED_REAL = {"DB_RLS_MISSING"}


def check_fp_target(target: Path) -> list[str]:
    t0 = time.perf_counter()
    errors, n = [], 0
    for lang in languages.all_languages():
        if "security" not in lang.FOCUSES:
            continue
        for f in sorted(target.rglob("*")):
            if languages.for_path(f, [lang]) is None or not f.is_file():
                continue
            if lang.is_test_file(f) or any(p in IGNORED_DIRS for p in f.parts):
                continue
            n += 1
            source = f.read_bytes()
            findings, _ = lang.analyze(f, source, ["security"], {})
            for x in finalize(f, findings, "medium", source):
                if x["rule"] in CONFIRMED_REAL:
                    continue
                errors.append(f"{f}:{x['line']}: {x['rule']} [{x['severity']}] on real codebase: {x['source']}")
    print(f"  [{'ok ' if not errors else 'FAIL'}] {target}: {n} files, {len(errors)} medium+ findings, "
          f"{time.perf_counter() - t0:.1f}s")
    return errors


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--fixtures", default=str(HERE / "fixtures"), help="Root with one subfolder per language.")
    p.add_argument("--lang", default=None, help="Only this language pack.")
    p.add_argument("--fp-target", action="append", default=None, help="Real codebase that must yield 0 medium+ findings (default: $VETGATE_FP_TARGETS and vetgate.local.json).")
    p.add_argument("--skip-fp", action="store_true", help="Only run fixtures.")
    args = p.parse_args()

    errors: list[str] = []
    print("Fixtures:")
    names = [args.lang] if args.lang else languages.LANGUAGE_PACKAGES
    for name in names:
        lang = languages.get(name)
        for fx in sorted((Path(args.fixtures) / name).glob("*_fixture.*")):
            if fx.suffix.lower() in lang.EXTENSIONS or getattr(lang, "MATCH_BY_NAME", False):
                # fixtures may not match accepts() name filters
                errors += check_fixture(fx, lang)
    if not args.lang:  # manifests / lockfiles, offline mock OSV (never the network)
        import tempfile
        from vetgate.deps.testing import check_fixtures as check_deps
        with tempfile.TemporaryDirectory() as cache:
            errors += check_deps(Path(args.fixtures) / "deps", Path(cache))

    if not args.skip_fp:
        targets = [Path(t) for t in args.fp_target] if args.fp_target else default_fp_targets()
        missing = [t for t in targets if not t.exists()]
        targets = [t for t in targets if t.exists()]
        for t in missing:
            print(f"False-positive target not found, skipped: {t}")
        if targets:
            print("False-positive targets (security, min-severity medium):")
        else:
            print("False-positive step skipped: no existing target configured (--fp-target, $VETGATE_FP_TARGETS "
                  "or vetgate.local.json with {\"fp_targets\": [...]}).")
        for t in targets:
            errors += check_fp_target(t)

    if errors:
        print("\nRegressions:")
        for e in errors:
            print("  " + e)
        return 1
    print("\nAll green.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
