"""A/B for 6.3: fixtures/csharp_xfile cases scanned with a graph.db built inside each temp project.

Usage: PYTHONPATH=<code> python ab_fixtures.py <cases_dir> <out.json> [--no-graph]
Directory scan + per-file scan, like tests/test_crossfile_cs.py. Prints misses / false alarms and graph stats if the code
under test exposes them (vetgate.languages.csharp.xfile.GRAPH_STATS).
"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from vetgate import crossfile
from vetgate.cli import build_parser, run
from vetgate.languages.csharp import xfile as cs_xfile

SINK_RULES = {"SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL", "SSRF", "OPEN_REDIRECT", "XSS_RAW_HTML", "CODE_INJECTION", "NOSQL_INJ",
              "LDAP_INJ", "XPATH_INJ", "INSECURE_DESERIALIZATION", "REGEX_INJECTION"}
EXPECT_RE = re.compile(r"EXPECT:\s*([A-Z_]+)")


def expected_of(case: Path):
    out = set()
    for f in case.rglob("*.cs"):
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), start=1):
            m = EXPECT_RE.search(line)
            if m:
                out.add((f.relative_to(case).as_posix(), i, m.group(1)))
    return out


def scan(target: Path, base: Path):
    old = os.getcwd()
    os.chdir(base)
    try:
        args = build_parser().parse_args([str(target), "--focus", "security", "--min-severity", "medium", "--no-config",
                                          "--no-baseline", "--include-tests", "--no-fail"])
        report, _ = run(args)
    finally:
        os.chdir(old)
    out = set()
    for r in report["results"]:
        for f in r["findings"]:
            if f["rule"] in SINK_RULES:
                out.add((Path(r["file"]).resolve().relative_to(base.resolve()).as_posix(), f["line"], f["rule"]))
    return out


def reset():
    crossfile.reset()
    cs_xfile.reset()


def main():
    cases_dir, out_json = Path(sys.argv[1]), Path(sys.argv[2])
    with_graph = "--no-graph" not in sys.argv
    rows = []
    t0 = time.perf_counter()
    for case in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
        tmp = Path(tempfile.mkdtemp(prefix="ab63_"))
        try:
            proj = tmp / "proj"
            shutil.copytree(case, proj)
            (proj / ".git").mkdir()
            if with_graph:
                from vetgate.graph.store import Graph
                g = Graph(proj)
                g.update()
                g.close()
            exp = expected_of(case)
            for mode in ("dir", "file"):
                reset()
                if mode == "dir":
                    act = scan(proj, proj)
                else:
                    act = set()
                    for f in sorted(proj.rglob("*.cs")):
                        reset()
                        act |= scan(f, proj)
                rows.append({"case": case.name, "mode": mode, "miss": sorted(exp - act), "extra": sorted(act - exp),
                             "expected": len(exp), "found": len(exp & act)})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    stats = getattr(cs_xfile, "GRAPH_STATS", None)
    res = {"rows": rows, "graph_stats": stats, "seconds": round(time.perf_counter() - t0, 1),
           "misses": sum(len(r["miss"]) for r in rows), "extras": sum(len(r["extra"]) for r in rows),
           "expected": sum(r["expected"] for r in rows), "found": sum(r["found"] for r in rows)}
    out_json.write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "rows"}))
    for r in rows:
        if r["miss"] or r["extra"]:
            print(r["case"], r["mode"], "MISS", r["miss"], "EXTRA", r["extra"])


if __name__ == "__main__":
    main()
