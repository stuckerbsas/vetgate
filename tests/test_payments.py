"""Payment rules: severity tiers, guards and false-positive shapes (docs/rules/payments.md)."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import finalize  # noqa: E402
from vetgate.payments import is_money, tokens  # noqa: E402

RULES = {"CLIENT_TRUSTED_PRICE", "PAYMENT_WEBHOOK_UNVERIFIED", "COUPON_REUSE_RACE", "DB_COUPON_NO_UNIQUE"}


def scan(path: Path, src: bytes | None = None) -> list[dict]:
    lang = languages.for_path(path, languages.all_languages())
    src = path.read_bytes() if src is None else src
    findings, _ = lang.analyze(path, src, ["security"], {})
    return [f for f in finalize(path, findings, "low", src) if f["rule"] in RULES]


def code(name: str, text: str) -> list[dict]:
    return scan(Path("src") / name, text.encode())


def sev(findings, rule, line=None) -> set:
    return {f["severity"] for f in findings if f["rule"] == rule and (line is None or f["line"] == line)}


class FixtureSeverityTests(unittest.TestCase):
    def test_csharp_tiers(self):
        f = scan(ROOT / "fixtures" / "csharp" / "payments_test_fixture.cs")
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 21), {"high"})    # Stripe unit_amount from the DTO
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 75), {"medium"})  # persisted order total
        self.assertEqual(sev(f, "PAYMENT_WEBHOOK_UNVERIFIED", 104), {"high"})
        self.assertEqual(sev(f, "PAYMENT_WEBHOOK_UNVERIFIED", 113), {"medium"})  # fetch after the status write
        self.assertEqual(sev(f, "COUPON_REUSE_RACE"), {"medium"})

    def test_nodejs_tiers(self):
        f = scan(ROOT / "fixtures" / "nodejs" / "payments_test_fixture.ts")
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 32), {"high"})  # MercadoPago transaction_amount
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 50), {"low"})   # donation: amount chosen by the payer
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 55), {"medium"})
        self.assertEqual(sev(f, "PAYMENT_WEBHOOK_UNVERIFIED"), {"high"})

    def test_php_tiers(self):
        f = scan(ROOT / "fixtures" / "php" / "payments_test_fixture.php")
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 14), {"high"})
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE", 50), {"medium"})
        self.assertEqual(sev(f, "COUPON_REUSE_RACE", 84), {"medium"})

    def test_why_fields(self):
        for fx in ("csharp/payments_test_fixture.cs", "nodejs/payments_test_fixture.ts",
                   "php/payments_test_fixture.php", "db/coupon_fixture.sql"):
            for f in scan(ROOT / "fixtures" / fx):
                self.assertTrue(all(f.get(k) for k in ("source", "guard", "sink", "reason")), f)


class HelperTests(unittest.TestCase):
    def test_money_names(self):
        for n in ("price", "unitPrice", "unit_amount", "TotalAmount", "discount", "shipping_fee", "taxAmount"):
            self.assertTrue(is_money(n), n)
        for n in ("quantity", "discountCode", "totalPages", "priceId", "currency", "totalCount", "costCenter",
                  "hasDiscount"):
            self.assertFalse(is_money(n), n)

    def test_tokens(self):
        self.assertEqual(tokens("PayPalIPNHandler"), ["pay", "pal", "ipn", "handler"])
        self.assertNotIn("pay", tokens("payloadHash"))


class FalsePositiveTests(unittest.TestCase):
    def test_sort_order_and_cost_reports_are_not_checkout(self):
        f = code("ReportsController.cs", """
public class ReportsController : ControllerBase {
    [HttpPost("api/reports/order-by")]
    public IActionResult SaveSortOrder([FromBody] SortDto dto) {
        _db.Prefs.Add(new Pref { Total = dto.Total });
        _db.SaveChanges();
        return Ok();
    }
}""")
        self.assertEqual(f, [])

    def test_admin_invoice_is_low(self):
        f = code("AdminInvoicesController.cs", """
[Authorize(Roles = "Admin")]
public class AdminInvoicesController : ControllerBase {
    [HttpPost("api/admin/invoices")]
    public IActionResult Create([FromBody] InvoiceDto dto) {
        _db.Invoices.Add(new Invoice { CustomerId = dto.CustomerId, Amount = dto.Amount });
        _db.SaveChanges();
        return Ok();
    }
}""")
        # r4: nothing priced (no product / plan / order reference, no catalog): the amount is the operation's own
        # parameter, typed by staff, not a client-controlled price
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE"), set())

    def test_stripe_signature_verified_webhook(self):
        f = code("webhooks.ts", """
router.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], secret);
  if (event.type === 'checkout.session.completed') {
    await prisma.order.update({ where: { id: event.data.object.metadata.orderId }, data: { status: 'paid' } });
  }
  res.sendStatus(200);
});""")
        self.assertEqual(f, [])

    def test_outbound_alert_webhook_is_ignored(self):
        f = code("AlertsController.cs", """
public class AlertsController : ControllerBase {
    [HttpPost("api/alerts/webhook")]
    public async Task<IActionResult> Webhook([FromBody] AlertDto dto) {
        var alert = await _db.Alerts.FindAsync(dto.Id);
        alert.Status = "completed";
        await _db.SaveChangesAsync();
        return Ok();
    }
}""")
        self.assertEqual(f, [])

    def test_status_comparison_is_not_a_write(self):
        f = code("PayController.php", """<?php
class PaymentNotificationController extends Controller {
    public function webhook(Request $request) {
        $order = Order::find($request->input('order_id'));
        if ($order->status === 'paid') { return response('', 200); }
        return response('', 202);
    }
}""")
        self.assertEqual(f, [])

    def test_coupon_in_transaction(self):
        f = code("coupons.ts", """
export async function redeem(code: string, userId: string) {
  return prisma.$transaction(async (tx) => {
    const coupon = await tx.coupon.findUnique({ where: { code } });
    if (!coupon || coupon.used) throw new Error('used');
    await tx.coupon.update({ where: { id: coupon.id }, data: { used: true } });
  });
}""")
        # 6.8 refinement 2: a plain transaction (default READ COMMITTED) does not stop the check-then-update race;
        # reported for review at low only, never blocking (medium+).
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("COUPON_REUSE_RACE", "low")])

    def test_multi_use_coupon_without_user_check_is_low(self):
        f = code("CouponService.cs", """
public class CouponService {
    public async Task Apply(string code) {
        using var tx = await _db.Database.BeginTransactionAsync();
        var coupon = await _db.Coupons.FirstAsync(c => c.Code == code);
        if (coupon.UsedCount >= coupon.MaxUses) throw new Exception();
        coupon.UsedCount++;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
    }
}""")
        self.assertEqual(sev(f, "COUPON_REUSE_RACE"), {"low"})


class GateTests(unittest.TestCase):
    CHECKOUT = b"""
router.post('/checkout', async (req, res) => {
  const intent = await stripe.paymentIntents.create({ amount: req.body.amount, currency: 'usd' });
  res.json(intent);
});"""

    def test_route_gates_without_a_payment_file_name(self):
        f = scan(Path("src/routes.ts"), self.CHECKOUT)
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE"), {"high"})
        f = scan(Path("src/routes.ts"), self.CHECKOUT.replace(b"/checkout", b"/profile"))
        self.assertEqual(f, [])

    def test_absolute_path_does_not_change_the_result(self):
        a = scan(Path("C:/Users/Administrator/shop/src/routes.ts"), self.CHECKOUT)
        b = scan(Path("/home/orders-team/shop/src/routes.ts"), self.CHECKOUT)
        self.assertEqual([(x["line"], x["severity"]) for x in a], [(x["line"], x["severity"]) for x in b])
        self.assertEqual(sev(a, "CLIENT_TRUSTED_PRICE"), {"high"})

    def test_generic_payment_words_are_not_a_provider(self):
        f = code("orders.ts", """
export async function createOrder(req, res) {
  const order = await Order.create({ productId: req.body.productId, amount: req.body.amount,
    paymentMethod: req.body.paymentMethod, items: req.body.items });
  res.json(order);
}""")
        self.assertEqual(sev(f, "CLIENT_TRUSTED_PRICE"), {"medium"})  # persisted, not a provider field

    def test_webhook_ack_and_status_local_are_not_writes(self):
        f = code("PaymentWebhookController.cs", """
public class PaymentWebhookController : ControllerBase {
    [HttpPost("webhooks/mercadopago")]
    public async Task<IActionResult> Notification([FromBody] MpNotification body) {
        var status = body.Data.Status;
        await _queue.EnqueueAsync(body.Data.Id);
        return Ok(new { status = "success" });
    }
}""")
        self.assertEqual(f, [])
        f = code("webhooks.ts", """
router.post('/webhooks/stripe', async (req, res) => {
  await queue.add('stripe-event', req.body);
  res.json({ status: 'success' });
});""")
        self.assertEqual(f, [])


class DbTests(unittest.TestCase):
    def test_redemption_id_is_not_a_coupon_unique(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "001.sql"
            p.write_text("CREATE TABLE coupon_redemptions (coupon_redemption_id uuid PRIMARY KEY, coupon_id uuid NOT "
                         "NULL, user_id uuid NOT NULL);\n", encoding="utf-8")
            self.assertEqual(sev(scan(p), "DB_COUPON_NO_UNIQUE"), {"low"})

    def test_unique_index_in_another_migration(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "001_init.sql").write_text("CREATE TABLE coupon_redemptions (id uuid PRIMARY KEY, coupon_id uuid NOT "
                                            "NULL, user_id uuid NOT NULL);\n", encoding="utf-8")
            (d / "002_unique.sql").write_text("CREATE UNIQUE INDEX ux_cr ON coupon_redemptions (coupon_id, user_id);\n",
                                              encoding="utf-8")
            self.assertEqual(scan(d / "001_init.sql"), [])
            # index file first in name order (index seen before the CREATE TABLE)
            (d / "000_unique.sql").write_text((d / "002_unique.sql").read_text(), encoding="utf-8")
            (d / "002_unique.sql").unlink()
            self.assertEqual(scan(d / "001_init.sql"), [])

    def test_mssql_redemption_table(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "001.sql"
            p.write_text("CREATE TABLE dbo.CouponRedemptions (Id INT IDENTITY(1,1) PRIMARY KEY, CouponId INT NOT NULL, "
                         "UserId UNIQUEIDENTIFIER NOT NULL)\nGO\n"
                         "CREATE TABLE dbo.VoucherUses (Id INT IDENTITY(1,1) PRIMARY KEY, VoucherId INT NOT NULL, "
                         "UserId UNIQUEIDENTIFIER NOT NULL, CONSTRAINT UQ_VoucherUses UNIQUE (VoucherId, UserId))\nGO\n",
                         encoding="utf-8")
            f = scan(p)
            self.assertEqual([(x["line"], x["severity"]) for x in f], [(1, "low")])


if __name__ == "__main__":
    unittest.main()
