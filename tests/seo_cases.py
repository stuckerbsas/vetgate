"""Scores the SEO mini-project fixtures (fixtures/seo_projects/<case>/, EXPECT = 'clean' or 'relpath:line' lines).
Each case is copied to a temp dir and scanned with `--focus all,seo` like a real project. A bad case is detected when
an SEO_* finding sits within +-3 lines of a marked line of that file; a clean case fails on any SEO_* finding."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "fixtures" / "seo_projects"


def scan_dir(target: Path, cwd: Path) -> list[dict]:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    r = subprocess.run([sys.executable, "-m", "vetgate", str(target), "--focus", os.environ.get("SEO_CASES_FOCUS", "all,seo"), "--min-severity", "low",
                        "--no-config", "--no-baseline", "--format", "json", "--no-fail"],
                       cwd=cwd, capture_output=True, text=True, encoding="utf-8", env=env)
    data = json.loads(r.stdout)
    return [{**f, "file": Path(res["file"]).resolve().relative_to(target.resolve()).as_posix()}
            for res in data["results"] for f in res["findings"] if f["rule"].startswith("SEO_")]


def score_case(case: Path) -> tuple[str, bool, list[dict], list[str]]:
    expect = (case / "EXPECT").read_text(encoding="utf-8").split()
    with tempfile.TemporaryDirectory() as d:
        dst = Path(d) / case.name
        shutil.copytree(case, dst, ignore=shutil.ignore_patterns("EXPECT"))
        found = scan_dir(dst, Path(d))
    if expect == ["clean"]:
        return case.name, not found, found, expect
    ok = all(any(f["file"] == rel and abs(f["line"] - int(ln)) <= 3 for f in found)
             for rel, ln in (e.rsplit(":", 1) for e in expect)) if False else \
        any(f["file"] == rel and abs(f["line"] - int(ln)) <= 3 for rel, ln in (e.rsplit(":", 1) for e in expect)
            for f in found)
    return case.name, ok, found, expect


def score_all(jobs: int = 2):
    cases = sorted(p for p in CASES.iterdir() if p.is_dir())
    with ThreadPoolExecutor(jobs) as ex:
        return list(ex.map(score_case, cases))


if __name__ == "__main__":
    res = score_all()
    bad = [r for r in res if r[3] != ["clean"]]
    clean = [r for r in res if r[3] == ["clean"]]
    for name, ok, found, expect in res:
        tag = "ok  " if ok else "FAIL"
        got = ", ".join(f"{f['rule']}@{f['file']}:{f['line']}" for f in found)
        print(f"{tag} {name}  expect={','.join(expect)}  got=[{got}]")
    print(f"bad detected {sum(r[1] for r in bad)}/{len(bad)}; clean quiet {sum(r[1] for r in clean)}/{len(clean)}")
