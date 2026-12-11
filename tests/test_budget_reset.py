"""6.22: a scan must not inherit the cross-file time budget of an earlier scan in the same process."""
import tempfile
import time
import unittest
from pathlib import Path

from vetgate import crossfile as cf
from vetgate.languages.csharp import xfile as cs_xfile


class BudgetReset(unittest.TestCase):
    def _exhaust(self):
        old = time.monotonic() - 10_000
        cf._started["js"] = old
        cf._last["js"] = time.monotonic()
        cf._spent["js"] = 9_999.0
        cs_xfile._STARTED["root"] = old
        cs_xfile._SPENT["root"] = 9_999.0

    def setUp(self):  # conftest lifts the limits for the rest of the suite: put the real ones back here
        from unittest import mock
        for obj, name, val in ((cs_xfile, "BUDGET_SECONDS", 3.0), (cf, "GRACE_S", 30.0)):
            p = mock.patch.object(obj, name, val)
            p.start()
            self.addCleanup(p.stop)

    def test_reset_budgets_clears_js_and_csharp_clocks(self):
        self._exhaust()
        self.assertTrue(cf.over_budget("js", 0.08, 3.0))
        self._exhaust()
        self.assertTrue(cs_xfile._over_budget("root"))
        cf.reset_budgets()
        self.assertFalse(cf.over_budget("js", 0.08, 3.0))
        self.assertFalse(cs_xfile._over_budget("root"))

    def test_cli_run_starts_with_fresh_budgets(self):
        from vetgate import cli
        self._exhaust()
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.js").write_text("console.log(1);\n", encoding="utf-8")
            cli.run(cli.build_parser().parse_args([d, "--no-config", "--no-baseline", "--format", "json"]))
        self.assertNotIn("root", cs_xfile._SPENT)
        self.assertLess(cf._spent.get("js", 0.0), 9_999.0)


if __name__ == "__main__":
    unittest.main()
