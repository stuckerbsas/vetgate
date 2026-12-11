"""C# cross-file taint asks the code graph for the class a call lands in (6.3).

`using static` + a bare call is resolved by the graph (`Resolver.static_member`) and not by T4's own type walk: with a
fresh `.vetgate/graph.db` the sink in the other file is reported, without one (or with VETGATE_T4_GRAPH=0) it is not.
A stale graph (file edited after the build) is ignored.
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import crossfile  # noqa: E402
from vetgate.cli import build_parser, run  # noqa: E402
from vetgate.graph.store import Graph  # noqa: E402
from vetgate.languages.csharp import xfile as cs_xfile  # noqa: E402

CONTROLLER = """using Microsoft.AspNetCore.Mvc;
using static Shop.Infrastructure.FileTools;

namespace Shop.Controllers;

[ApiController]
public class FilesController : ControllerBase
{
    [HttpGet("files/read")]
    public IActionResult Read([FromQuery] string name)
    {
        var text = LoadUserFile(name);
        return Ok(text);
    }
}
"""
TOOLS = """using System.IO;

namespace Shop.Infrastructure;

public static class FileTools
{
    public static string LoadUserFile(string name)
    {
        var full = Path.Combine("/srv/uploads", name);
        return File.ReadAllText(full);
    }
}
"""


class GraphTargets(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xfg_"))
        self.proj = self.tmp / "proj"
        (self.proj / "Controllers").mkdir(parents=True)
        (self.proj / "Infrastructure").mkdir()
        (self.proj / ".git").mkdir()
        (self.proj / "Controllers" / "FilesController.cs").write_text(CONTROLLER, encoding="utf-8")
        (self.proj / "Infrastructure" / "FileTools.cs").write_text(TOOLS, encoding="utf-8")
        self.old_env = os.environ.get("VETGATE_T4_GRAPH")

    def tearDown(self):
        if self.old_env is None:
            os.environ.pop("VETGATE_T4_GRAPH", None)
        else:
            os.environ["VETGATE_T4_GRAPH"] = self.old_env
        crossfile.reset()
        cs_xfile.reset()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build_graph(self):
        g = Graph(self.proj)
        g.update()
        g.close()

    def sinks(self):
        crossfile.reset()
        cs_xfile.reset()
        old = os.getcwd()
        os.chdir(self.proj)
        try:
            args = build_parser().parse_args([str(self.proj / "Controllers" / "FilesController.cs"), "--focus", "security",
                                              "--min-severity", "medium", "--no-config", "--no-baseline", "--no-fail"])
            report, _ = run(args)
        finally:
            os.chdir(old)
        return {(Path(r["file"]).name, f["line"], f["rule"]) for r in report["results"] for f in r["findings"]}

    def test_graph_resolves_using_static(self):
        self.build_graph()
        self.assertIn(("FileTools.cs", 10, "PATH_TRAVERSAL"), self.sinks())

    def test_schema_pin_matches_graph_store(self):
        """T4 reads a graph.db only at its pinned schema: a store bump must update the pin (6.3 + 5.1 merge broke this)."""
        from vetgate.graph.store import SCHEMA_VERSION
        self.assertEqual(cs_xfile.GRAPH_SCHEMA, SCHEMA_VERSION)

    def test_kill_switch_and_no_graph_fall_back(self):
        self.assertNotIn(("FileTools.cs", 10, "PATH_TRAVERSAL"), self.sinks())   # no graph.db
        self.build_graph()
        os.environ["VETGATE_T4_GRAPH"] = "0"
        self.assertNotIn(("FileTools.cs", 10, "PATH_TRAVERSAL"), self.sinks())

    def test_graph_error_falls_back(self):
        """A failing graph (locked / broken db) must give exactly the no-graph answer, never an unresolved call."""
        os.environ["VETGATE_T4_GRAPH"] = "0"
        qualified = CONTROLLER.replace("LoadUserFile(name)", "Shop.Infrastructure.FileTools.LoadUserFile(name)")
        (self.proj / "Controllers" / "FilesController.cs").write_text(qualified, encoding="utf-8")
        plain = self.sinks()
        self.assertIn(("FileTools.cs", 10, "PATH_TRAVERSAL"), plain)   # T4's own resolver finds the static call
        self.build_graph()
        os.environ["VETGATE_T4_GRAPH"] = "1"
        orig = cs_xfile._GraphView.call_target

        def boom(*a, **k):
            raise RuntimeError("database is locked")
        cs_xfile._GraphView.call_target = boom
        try:
            self.assertEqual(self.sinks(), plain)
        finally:
            cs_xfile._GraphView.call_target = orig

    def test_hook_scope_never_reaches_the_graph(self):
        self.build_graph()
        from vetgate.languages import csharp
        crossfile.reset()
        cs_xfile.reset()
        before = dict(cs_xfile.GRAPH_STATS)
        f = self.proj / "Controllers" / "FilesController.cs"
        csharp.analyze(f, f.read_bytes(), {"security"}, {"thresholds": {}, "scope": "diff"})
        self.assertEqual(cs_xfile.GRAPH_STATS, before)

    def test_stale_graph_is_ignored(self):
        self.build_graph()
        f = self.proj / "Controllers" / "FilesController.cs"
        time.sleep(0.05)
        f.write_text(CONTROLLER + "\n", encoding="utf-8")   # edited after the build: lines may have moved
        self.assertNotIn(("FileTools.cs", 10, "PATH_TRAVERSAL"), self.sinks())


if __name__ == "__main__":
    unittest.main()
