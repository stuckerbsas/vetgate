"""Run the r3-err own corpus (tests/r3err_cases.py) through the CLI with the scorer's flags and print per-case results."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
from r3err_cases import AREA, CASES, MARK  # noqa: E402

FLAGS = ["--focus", "all,seo", "--min-severity", "low", "--no-config", "--no-baseline", "--include-tests",
         "--format", "json", "--no-fail"]


def scan(d: Path) -> list[dict]:
    env = dict(os.environ, PYTHONPATH=os.environ.get("VG_ROOT", str(ROOT)), VETGATE_NO_NETWORK="1")
    for attempt in range(5):  # Windows: CreateProcess intermittently denied while other scans run
        try:
            out = subprocess.run([sys.executable, "-m", "vetgate", str(d), *FLAGS], capture_output=True, text=True,
                                 env=env, cwd=os.environ.get("VG_ROOT", str(ROOT)))
            break
        except PermissionError:
            if attempt == 4:
                raise
    data = json.loads(out.stdout)
    return [f for r in data.get("results", []) for f in r.get("findings", [])]


def run_case(c, base: Path):
    d = base / c["id"]
    (d / ".git").mkdir(parents=True)
    target = None
    for rel, text in c["files"].items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            if MARK in ln:
                target = (rel, i + 1)
        p.write_text(text.replace(MARK, ""), encoding="utf-8", newline="\n")
    found = [f for f in scan(d) if AREA.search(f["rule"])]
    rows = [(Path(f["file"]).relative_to(d).as_posix(), f["line"], f["rule"], f["severity"]) for f in found]
    if c["problem"]:
        hit = [r for r in rows if r[0] == target[0] and abs(r[1] - target[1]) <= 3]
        return bool(hit), rows, target
    return not rows, rows, None


def main():
    global CASES
    only = sys.argv[1:]
    if only[:1] == ["--holdout"]:  # second batch written by a fresh agent from the spec only; run once, not tuned
        from r3err_holdout_cases import CASES
        only = only[1:]
    with tempfile.TemporaryDirectory() as tmp:
        ok_p = n_p = ok_c = n_c = 0
        for c in CASES:
            if only and not any(o in c["id"] for o in only):
                continue
            good, rows, target = run_case(c, Path(tmp))
            if c["problem"]:
                n_p += 1; ok_p += good
            else:
                n_c += 1; ok_c += good
            tag = ("HIT " if good else "MISS") if c["problem"] else ("ok  " if good else "FA  ")
            print(f"{tag} k{c['kind']:<2} {c['id']:<32} {target[1] if target else ''} {rows}")
        print(f"problem {ok_p}/{n_p}  clean {ok_c}/{n_c}")


if __name__ == "__main__":
    main()
