"""r3 pagos: the 9 payment problem kinds and their clean traps (tests/r3_pagos/<kind>/<bad|ok>/<case>/...).

Each case is copied to a temporary git project (the project walk of vetgate/projectdefs.py is on) and every source
file is analyzed. A bad case must produce its kind's rule; an ok case must produce no payment finding at all."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "r3_pagos"))

from run_cases import KIND_RULES, all_cases, scan_case  # noqa: E402



class R3PaymentKinds(unittest.TestCase):
    def test_cases(self):
        for kind, label, case in all_cases():
            with self.subTest(case=f"{kind}/{label}/{case.name}"):
                found = scan_case(case)
                rules = {r for _, _, r, _ in found}
                if label == "bad":
                    self.assertTrue(rules & KIND_RULES[kind], f"missed: {found}")
                else:
                    self.assertEqual(found, [], "false alarm")


if __name__ == "__main__":
    unittest.main()
