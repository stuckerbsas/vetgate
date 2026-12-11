"""Scan real repos and save errores-area findings as (file, rule, line text) for a before/after diff."""
import json, os, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
AREA = __import__("re").compile(r"CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED")
FLAGS = ["--focus", "all", "--min-severity", "low", "--no-config", "--no-baseline", "--include-tests",
         "--format", "json", "--no-fail"]
out_path, targets = sys.argv[1], sys.argv[2:]
rows = []
for t in targets:
    env = dict(os.environ, PYTHONPATH=str(ROOT), VETGATE_NO_NETWORK="1")
    r = subprocess.run([sys.executable, "-m", "vetgate", t, *FLAGS], capture_output=True, text=True, env=env,
                       cwd=str(ROOT), encoding="utf-8", errors="replace")
    data = json.loads(r.stdout)
    for res in data.get("results", []):
        for f in res.get("findings", []):
            if not AREA.search(f["rule"]):
                continue
            try:
                text = Path(f["file"]).read_text(encoding="utf-8", errors="replace").split("\n")[f["line"] - 1].strip()
            except Exception:
                text = ""
            rows.append({"target": Path(t).name, "file": os.path.relpath(f["file"], t), "rule": f["rule"],
                         "line": f["line"], "text": text, "sev": f["severity"]})
Path(out_path).write_text(json.dumps(rows, indent=1), encoding="utf-8")
from collections import Counter
print(Counter((r["target"]) for r in rows))
