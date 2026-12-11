import json

from vetgate.rules import usage as U
from vetgate.rules.cli import main


def _report(path, rules):
    results = [{"file": f"f{i}.cs", "findings": [{"rule": r, "line": 1}]} for i, r in enumerate(rules)]
    path.write_text(json.dumps({"results": results, "total_findings": len(rules)}), encoding="utf-8")
    return path


def test_count_and_report(tmp_path):
    a = _report(tmp_path / "a.json", ["SQL_INJ", "SQL_INJ", "XXE"])
    b = _report(tmp_path / "b.json", ["XXE"])
    names, per = U.count([a, b])
    assert names == ["a", "b"]
    assert per["SQL_INJ"]["a"] == 2 and per["XXE"]["a"] == 1 and per["XXE"]["b"] == 1
    out = U.report(names, per, known=["MONEY_FLOAT", "XXE"]).splitlines()
    assert out[0].split() == ["rule", "total", "a", "b"]
    assert out[1].split() == ["SQL_INJ", "2", "2", "0"]
    assert out[2].split() == ["XXE", "2", "1", "1"]
    assert out[3].split() == ["MONEY_FLOAT", "0", "0", "0"]
    assert out[-1] == "2 rules with hits, 1 with 0"


def test_cli(tmp_path, capsys):
    a = _report(tmp_path / "a.json", ["SQL_INJ"])
    known = tmp_path / "ids.txt"
    known.write_text("# ids\nSQL_INJ\nWEAK_CRYPTO\n", encoding="utf-8")
    assert main(["usage", str(a), "--known", str(known)]) == 0
    out = capsys.readouterr().out
    assert "WEAK_CRYPTO" in out and "1 rules with hits, 1 with 0" in out
    assert main(["usage", str(tmp_path / "missing.json")]) == 2
