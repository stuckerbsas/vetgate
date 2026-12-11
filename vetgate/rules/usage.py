"""`vetgate rules usage <report.json...>`: hits per rule id across vetgate JSON reports."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path


def count(paths) -> tuple[list[str], dict[str, Counter]]:
    """Return (report names, {rule: Counter(report name -> hits)}). Reads `vetgate --format json` output."""
    names, per_rule = [], {}
    for p in paths:
        p = Path(p)
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        names.append(p.stem)
        for r in data.get("results", []):
            for f in r.get("findings", []):
                per_rule.setdefault(f["rule"], Counter())[p.stem] += 1
    return names, per_rule


def report(names, per_rule, known=()) -> str:
    """Table sorted by total hits (desc), then rule id. Ids in `known` with no hit are listed with 0."""
    rows = {r: c for r, c in per_rule.items()}
    for k in known:
        rows.setdefault(k, Counter())
    order = sorted(rows, key=lambda r: (-sum(rows[r].values()), r))
    w = max([len("rule")] + [len(r) for r in order])
    out = ["  ".join(["rule".ljust(w), "total"] + names)]
    for r in order:
        c = rows[r]
        out.append("  ".join([r.ljust(w), str(sum(c.values())).rjust(5)] + [str(c[n]).rjust(len(n)) for n in names]))
    zero = [r for r in order if not rows[r]]
    out.append(f"{len(order) - len(zero)} rules with hits, {len(zero)} with 0")
    return "\n".join(out)
