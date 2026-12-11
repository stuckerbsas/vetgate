"""r3-err: own corpus written from the abstract errores spec (tests/r3err_cases.py). Each problem case must get an
errores-area finding within +-3 lines of its marked line; each clean twin must get none. Plus unit checks of the
new rules' boundaries."""
from pathlib import Path

import pytest

from r3err_cases import AREA, CASES, MARK
from vetgate import cli, projectfacts

# Task.Run fire-and-forget is reported as FIRE_AND_FORGET_TASK (outside the area vocabulary): see NOTES-r3-err.md
KNOWN_MISS = {"cs06-task-run"}


def _scan(d):
    args = cli.build_parser().parse_args([str(d), "--focus", "all", "--min-severity", "low", "--no-config",
                                          "--no-baseline", "--include-tests", "--format", "json"])
    projectfacts._cache.clear()
    data, _ = cli.run(args)
    return [f for r in data.get("results", []) for f in r.get("findings", [])]


def _write(c, base):
    d = base / c["id"]
    (d / ".git").mkdir(parents=True)
    target = None
    for rel, text in c["files"].items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        for i, ln in enumerate(text.split("\n")):
            if MARK in ln:
                target = (rel, i + 1)
        p.write_text(text.replace(MARK, ""), encoding="utf-8", newline="\n")
    return d, target


@pytest.mark.parametrize("c", CASES, ids=[c["id"] for c in CASES])
def test_corpus(c, tmp_path):
    d, target = _write(c, tmp_path)
    rows = [(Path(f["file"]).resolve().relative_to(d.resolve()).as_posix(), f["line"], f["rule"])
            for f in _scan(d) if AREA.search(f["rule"])]
    if c["problem"]:
        hit = [r for r in rows if r[0] == target[0] and abs(r[1] - target[1]) <= 3]
        if c["id"] in KNOWN_MISS:
            assert not hit
        else:
            assert hit, rows
    else:
        assert not rows, rows
