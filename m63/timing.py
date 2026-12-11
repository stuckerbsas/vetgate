"""One-file scan timing in Project Kryoss, T4 graph lookup on vs off (alternating), new code. Read-only on Kryoss."""
import json
import os
import statistics
import subprocess
import sys
import time

PY = r"C:\Users\Feder\ai-lab\.venv\Scripts\python.exe"
CODE = r"C:\Users\Feder\wt-vetgate-t4graph63"
ROOT = r"C:\Users\Feder\Project Kryoss"
FILE = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 5
STATS = ("import sys,runpy,json;sys.argv=['vetgate']+sys.argv[1:];"
         "from vetgate.languages.csharp import xfile as x;\n"
         "try:\n runpy.run_module('vetgate',run_name='__main__')\n"
         "except SystemExit: pass\n"
         "sys.stderr.write('STATS'+json.dumps(x.GRAPH_STATS)+'\\n')")

times = {"on": [], "off": []}
stats = {}
findings = {}
for i in range(N):
    for arm in ("off", "on") if i % 2 == 0 else ("on", "off"):
        env = dict(os.environ, PYTHONPATH=CODE, VETGATE_T4_GRAPH="1" if arm == "on" else "0")
        t0 = time.perf_counter()
        r = subprocess.run([PY, "-c", STATS, FILE, "--focus", "security", "--no-config", "--no-baseline", "--no-fail",
                            "--format", "json"], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        times[arm].append(time.perf_counter() - t0)
        for line in r.stderr.splitlines():
            if line.startswith("STATS"):
                stats[arm] = json.loads(line[5:])
        try:
            rep = json.loads(r.stdout)
            findings[arm] = sorted((x["file"], f["line"], f["rule"]) for x in rep["results"] for f in x["findings"])
        except Exception as e:  # noqa: BLE001
            findings[arm] = f"no json: {e} {r.stderr[-300:]}"
out = {"file": FILE, "runs": N, "median_off": statistics.median(times["off"]), "median_on": statistics.median(times["on"]),
       "times": times, "stats": stats, "same_findings": findings.get("on") == findings.get("off"),
       "findings_on": findings.get("on"), "findings_off": findings.get("off")}
print(json.dumps(out, indent=1, default=str))
