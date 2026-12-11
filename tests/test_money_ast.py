"""money.py on the syntax tree (roadmap 6.20): the packs pass their tree, and the regex accidents stay fixed."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate import money  # noqa: E402
from vetgate.languages.csharp.common import cs_parser  # noqa: E402
from vetgate.languages.nodejs.common import parser_for  # noqa: E402
from vetgate.languages.php.common import parser as php_parser  # noqa: E402


def run(lang: str, text: str, tree: bool = True) -> set[tuple[int, str]]:
    src = text.encode("utf-8")
    parser = cs_parser if lang == "csharp" else php_parser if lang == "php" else parser_for(Path("x.ts"))
    root = parser.parse(src).root_node if tree else None
    out = {(f["line"], f["rule"]) for f in money.analyze(text, lang, ["practices"], root, src)}
    assert money.LAST_MODE == ("ast" if tree else "regex"), money.LAST_MODE
    return out


class MoneyAstTest(unittest.TestCase):
    def test_enrollment_is_not_an_llm(self):
        cs = ("public class A { public async Task Loop(List<User> us) {\n"
              "  foreach (var u in us) { await _enrollmentService.SendAsync(u); } } }\n")
        self.assertIn((2, "PAID_CALL_UNCAPPED"), run("csharp", cs, tree=False))  # the regex accident
        self.assertEqual(run("csharp", cs), set())
        self.assertEqual(run("csharp", cs.replace("_enrollmentService", "_llmService")), {(2, "PAID_CALL_UNCAPPED")})

    def test_csharp_decimal_literals_and_generic_calls(self):
        cs = ("public class A {\n"
              "  public long Minor(Order o) { var currency = o.Currency; return (long)(o.Price * 100M); }\n"
              # retried: an app wrapper outside a retry / job is the wrapper's business (r1 pagos)
              "  public async Task Charge(Order o) { foreach (var attempt in Retries) await _gateway.ChargeAsync<Result>(o.Total); }\n"
              "  void IGateway.Charge(decimal amount) { }\n"
              "  public decimal Pct(decimal p, decimal discount) { return p * discount / 100M; }\n}\n")
        self.assertEqual(run("csharp", cs), {(2, "CURRENCY_MINOR_UNITS"), (3, "CHARGE_NO_IDEMPOTENCY"),
                                             (5, "CLIENT_DISCOUNT_UNBOUNDED")})

    def test_comments_and_strings_are_not_code(self):
        ts = ("export function f(order: any) {\n  const currency = order.currency;\n"
              "  // legacy: amountMinor = price * 100\n  const sql = 'select price * 100 from t';\n"
              "  const d = '(1 - discount)';\n}\n")
        self.assertEqual(run("nodejs", ts), set())
        php = "<?php\nfunction a($order) {\n  $currency = $order->currency;\n  # $cents = $amount * 100;\n}\n"
        self.assertEqual(run("php", php), set())

    def test_route_handler_body(self):
        ts = ("router.get('/pay', async (req: any, res: any) => {\n"
              "  await stripe.charges.create({ amount: req.body.amountCents, currency: 'usd' });\n});\n")
        self.assertEqual(run("nodejs", ts), {(2, "CHARGE_NO_IDEMPOTENCY")})

    def test_packs_pass_their_tree(self):
        from vetgate import languages
        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "nodejs" / "money_fixture.ts"
        lang = languages.get("nodejs")
        money.LAST_MODE = None
        lang.analyze(fixture, fixture.read_bytes(), ["practices"], {})
        self.assertEqual(money.LAST_MODE, "ast")


if __name__ == "__main__":
    unittest.main()
