"""r1 pagos false alarms: cross-file guards read through vetgate/projectdefs.py (a wrapper's declaration, an entity's
concurrency token) and the single-file shapes of fixtures/*/money_r1_fixture.*."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages, projectfacts  # noqa: E402
from vetgate.core import finalize  # noqa: E402

PAY = ("CHARGE_NO_IDEMPOTENCY", "BALANCE_LOST_UPDATE", "CLIENT_TRUSTED_PRICE", "REFUND_UNBOUNDED",
       "PAYMENT_WEBHOOK_UNVERIFIED", "COUPON_REUSE_RACE", "PAID_API_UNBOUNDED")


def project(files: dict[str, str]) -> Path:
    d = Path(tempfile.mkdtemp(prefix="vg-r1-"))
    (d / ".git").mkdir()
    for name, text in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return d


def scan(path: Path, options: dict | None = None) -> set[tuple[int, str]]:
    lang = languages.for_path(path, languages.all_languages())
    src = path.read_bytes()
    findings, _ = lang.analyze(path, src, ["security", "practices"], options or {})
    return {(f["line"], f["rule"]) for f in finalize(path, findings, "low", src) if f["rule"] in PAY}


CS_SERVICE = """using Microsoft.EntityFrameworkCore;
public sealed class SeatBookingService
{
    public async Task<bool> BookAsync(int memberId, int cost, CancellationToken ct)
    {
        var account = await _db.CreditAccounts.FirstAsync(a => a.MemberId == memberId, ct);
        if (account.Balance < cost) return false;
        account.Balance -= cost;
        await _db.SaveChangesAsync(ct);
        return true;
    }
}
"""
CS_ENTITY = """public sealed class CreditAccount
{
    public int Id { get; set; }
    public int Balance { get; set; }
%s}
"""


class EntityTokenTest(unittest.TestCase):
    def test_row_version_on_the_entity_file(self):
        d = project({"Credits/SeatBookingService.cs": CS_SERVICE,
                     "Credits/CreditAccount.cs": CS_ENTITY % "    [Timestamp]\n    public byte[] RowVersion { get; set; }\n"})
        self.assertEqual(scan(d / "Credits/SeatBookingService.cs"), set())

    def test_no_token_still_reported(self):
        d = project({"Credits/SeatBookingService.cs": CS_SERVICE, "Credits/CreditAccount.cs": CS_ENTITY % ""})
        self.assertEqual(scan(d / "Credits/SeatBookingService.cs"), {(8, "BALANCE_LOST_UPDATE")})

    def test_token_on_another_entity_does_not_count(self):
        other = "public sealed class Invoice\n{\n    public int Balance { get; set; }\n    [Timestamp]\n" \
                "    public byte[] RowVersion { get; set; }\n}\n"
        d = project({"Credits/SeatBookingService.cs": CS_SERVICE, "Credits/CreditAccount.cs": CS_ENTITY % "",
                     "Billing/Invoice.cs": other})
        self.assertEqual(scan(d / "Credits/SeatBookingService.cs"), {(8, "BALANCE_LOST_UPDATE")})


PHP_CLIENT = """<?php
namespace App\\Payment;
final class DepositGatewayClient
{
    public function charge(int $amountCents, string $cardToken, ?string $idempotencyKey = null): array
    {
        $headers = $idempotencyKey !== null ? ['Idempotency-Key' => $idempotencyKey] : [];
        return $this->http->request('POST', '/v1/charges', ['headers' => $headers, 'json' => ['amount' => $amountCents]])->toArray();
    }
}
"""
PHP_CONTROLLER = """<?php
namespace App\\Controller;
final class QuoteDepositController
{
    public function pay(Request $request, int $id): JsonResponse
    {
        $quote = $this->quotes->find($id);
        $charge = $this->gateway->charge($quote->getDepositCents(), (string) $request->toArray()['card']%s);
        return new JsonResponse($charge);
    }
}
"""


class WrapperDeclarationTest(unittest.TestCase):
    def test_php_key_offered_and_passed_by_position(self):
        d = project({"src/Payment/DepositGatewayClient.php": PHP_CLIENT,
                     "src/Controller/QuoteDepositController.php": PHP_CONTROLLER % ", 'deposit-' . $id"})
        self.assertEqual(scan(d / "src/Controller/QuoteDepositController.php"), set())
        self.assertEqual(scan(d / "src/Payment/DepositGatewayClient.php"), set())  # `= null` default is not a null key

    def test_php_key_offered_and_left_out(self):
        d = project({"src/Payment/DepositGatewayClient.php": PHP_CLIENT,
                     "src/Controller/QuoteDepositController.php": PHP_CONTROLLER % ""})
        self.assertEqual(scan(d / "src/Controller/QuoteDepositController.php"), {(8, "CHARGE_NO_IDEMPOTENCY")})

    def test_opaque_wrapper_in_a_request_handler_is_quiet(self):
        d = project({"src/Controller/QuoteDepositController.php": PHP_CONTROLLER % ""})
        self.assertEqual(scan(d / "src/Controller/QuoteDepositController.php"), set())

    def test_ts_key_inside_the_input_object(self):
        helper = ("export interface ChargeInput { amountCents: number; idempotencyKey?: string }\n"
                  "export async function createCharge(input: ChargeInput) {\n"
                  "  const headers: Record<string, string> = {};\n"
                  "  if (input.idempotencyKey) headers['idempotency-key'] = input.idempotencyKey;\n"
                  "  return fetch('https://pay.example/v1/charges', { method: 'POST', headers });\n}\n")
        route = ("import { createCharge } from './gatewayClient';\n"
                 "router.post('/permits/:id/pay', async (req, res) => {\n"
                 "  const permit = await db.permit.findFirst({ where: { id: req.params.id } });\n"
                 "  const charge = await createCharge({ amountCents: permit.feeCents });\n"
                 "  res.json(charge);\n});\n")
        d = project({"src/gatewayClient.ts": helper, "src/payPermit.ts": route})
        self.assertEqual(scan(d / "src/payPermit.ts"), {(4, "CHARGE_NO_IDEMPOTENCY")})
        self.assertEqual(scan(d / "src/gatewayClient.ts"), set())

    def test_wrapper_that_sets_its_own_key(self):
        charger = ("public class RenewalCharger {\n"
                   "  public async Task<PaymentIntent> ChargeAsync(string customerId, long amountCents, string period) {\n"
                   "    var options = new PaymentIntentCreateOptions { Customer = customerId, Amount = amountCents, Confirm = true };\n"
                   "    var requestOptions = new RequestOptions { IdempotencyKey = $\"renewal:{customerId}:{period}\" };\n"
                   "    return await _intents.CreateAsync(options, requestOptions);\n  }\n}\n")
        job = ("public class RenewalJob {\n  public async Task RunAsync(Sub s) {\n"
               "    for (var attempt = 1; attempt <= 3; attempt++) {\n"
               "      try { await _charger.ChargeAsync(s.CustomerId, s.AmountCents, s.Period); return; } catch { }\n"
               "    }\n  }\n}\n")
        d = project({"Services/RenewalCharger.cs": charger, "Jobs/RenewalJob.cs": job})
        self.assertEqual(scan(d / "Jobs/RenewalJob.cs"), set())
        d2 = project({"Jobs/RenewalJob.cs": job})  # declaration not visible: a retried charge is reported
        self.assertEqual(scan(d2 / "Jobs/RenewalJob.cs"), {(4, "CHARGE_NO_IDEMPOTENCY")})

    def test_hook_scope_reads_only_the_file(self):
        d = project({"src/Payment/DepositGatewayClient.php": PHP_CLIENT,
                     "src/Controller/QuoteDepositController.php": PHP_CONTROLLER % ""})
        try:
            self.assertEqual(scan(d / "src/Controller/QuoteDepositController.php", {"scope": "diff"}), set())
        finally:
            projectfacts.set_scope({})


class WebhookVerifierSlotTest(unittest.TestCase):
    def test_php_function_named_verify_is_not_a_verifier(self):
        # the PHP pack keeps the unit's own name / file in guard_text: a verify* name there checks nothing
        d = project({"payment_webhook.php": "<?php\nfunction verifyAndMarkPaid()\n{\n"
                     "    $data = json_decode(file_get_contents('php://input'), true);\n"
                     "    $order = Order::find($data['order_id']);\n    $order->status = 'paid';\n    $order->save();\n}\n"})
        self.assertIn((6, "PAYMENT_WEBHOOK_UNVERIFIED"), scan(d / "payment_webhook.php"))


class FixtureTest(unittest.TestCase):
    def test_r1_fixtures_are_green(self):
        import run_fixtures
        for lang_name, name in (("csharp", "money_r1_fixture.cs"), ("nodejs", "money_r1_fixture.ts"),
                                ("php", "money_r1_fixture.php"), ("php", "cost_cap_r1_fixture.php"),
                                ("nodejs", "cost_cache_r1_fixture.ts"), ("php", "cost_cap2_r1_fixture.php")):
            lang = languages.get(lang_name)
            self.assertEqual(run_fixtures.check_fixture(ROOT / "fixtures" / lang_name / name, lang), [], name)


if __name__ == "__main__":
    unittest.main()
