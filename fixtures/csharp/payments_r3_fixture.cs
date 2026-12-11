// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, REFUND_UNBOUNDED, CHARGE_NO_IDEMPOTENCY
// r3 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;
// ---- k2 bad: cs_service
public sealed class OrderPricingService
{
    private readonly AppDbContext _db;

    public OrderPricingService(AppDbContext db) => _db = db;

    public async Task<Order> CreateOrderAsync(Guid customerId, PlaceOrderCommand command, CancellationToken ct)
    {
        var order = new Order { CustomerId = customerId, CreatedAt = DateTime.UtcNow };
        foreach (var line in command.Lines)
        {
            var exists = await _db.Products.AnyAsync(p => p.Id == line.ProductId && p.IsActive, ct);
            if (!exists) throw new InvalidOperationException("Unknown product");
            order.Lines.Add(new OrderLine
            {
                ProductId = line.ProductId,
                Quantity = line.Quantity,
                UnitPrice = line.UnitPrice,  // EXPECT: CLIENT_TRUSTED_PRICE
                LineTotal = line.UnitPrice * line.Quantity,  // EXPECT: CLIENT_TRUSTED_PRICE
            });
        }
        order.Total = order.Lines.Sum(l => l.LineTotal);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return order;
    }
}

[ApiController]
[Route("api/orders")]
public sealed class PlaceOrderController : ControllerBase
{
    private readonly OrderPricingService _pricing;

    [HttpPost]
    public async Task<IActionResult> Place([FromBody] PlaceOrderCommand command, CancellationToken ct)
        => Ok(await _pricing.CreateOrderAsync(User.GetUserId(), command, ct));
}

public sealed record PlaceOrderLine(Guid ProductId, int Quantity, decimal UnitPrice);
public sealed record PlaceOrderCommand(List<PlaceOrderLine> Lines);
// ---- k2 ok: cs_stock

public sealed record CartLine(Guid ProductId, int Quantity, decimal Price);

[ApiController]
[Route("api/cart")]
public sealed class CartController : ControllerBase
{
    private readonly AppDbContext _db;

    [HttpPost("checkout")]
    public async Task<IActionResult> Checkout([FromBody] List<CartLine> lines, CancellationToken ct)
    {
        if (lines.Count == 0 || lines.Any(l => l.Quantity < 1 || l.Quantity > 100)) return BadRequest();
        await using var tx = await _db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);
        var order = new Order { CustomerId = User.GetUserId() };
        foreach (var line in lines)
        {
            var product = await _db.Products.SingleOrDefaultAsync(p => p.Id == line.ProductId && p.IsActive, ct);
            if (product is null) return BadRequest();
            if (product.Stock < line.Quantity) return Conflict("Out of stock");
            product.Stock -= line.Quantity;
            order.Items.Add(new OrderItem { ProductId = product.Id, Quantity = line.Quantity, UnitPrice = product.Price });
        }
        order.Total = order.Items.Sum(i => i.UnitPrice * i.Quantity);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Ok(order.Id);
    }
}
// ---- k3 bad: cs_intent_currency

public sealed record SubscribeRequest(Guid PlanId, string Currency);

[ApiController]
[Route("api/subscriptions")]
public sealed class SubscriptionController : ControllerBase
{
    private readonly BillingDbContext _db;
    private readonly PaymentIntentService _intents;

    [HttpPost]
    public async Task<IActionResult> Subscribe([FromBody] SubscribeRequest request, CancellationToken ct)
    {
        var plan = await _db.Plans.SingleOrDefaultAsync(p => p.Id == request.PlanId, ct);
        if (plan is null) return NotFound();
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = plan.PriceMinor,
            Currency = request.Currency.ToLowerInvariant(),  // EXPECT: CLIENT_TRUSTED_PRICE
            Metadata = new Dictionary<string, string> { ["plan"] = plan.Id.ToString() },
        }, cancellationToken: ct);
        return Ok(new { intent.ClientSecret });
    }
}
// ---- k3 ok: cs_price_service

public sealed record CheckoutDto(Guid ProductId, string Currency, string CardToken);

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly IPriceCatalog _catalog;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Pay(CheckoutDto dto, CancellationToken ct)
    {
        var price = await _catalog.GetPriceAsync(dto.ProductId, dto.Currency, ct);
        if (price is null) return BadRequest("Not sold in that currency");
        var result = await _gateway.ChargeAsync(dto.CardToken, price.AmountMinor, price.Currency, ct);
        return Ok(result);
    }
}
// ---- k7 bad: cs_captured_only

public sealed record PartialRefund(decimal Amount);

[ApiController]
[Route("api/admin/charges")]
public sealed class RefundController : ControllerBase
{
    private readonly BillingDb _db;
    private readonly IRefundGateway _gateway;

    [HttpPost("{chargeId}/partial-refund")]
    public async Task<IActionResult> PartialRefund(string chargeId, [FromBody] PartialRefund body, CancellationToken ct)
    {
        var charge = await _db.Charges.SingleAsync(c => c.Id == chargeId, ct);
        if (body.Amount <= 0 || body.Amount > charge.Amount) return BadRequest();
        await _gateway.RefundAsync(charge.ProviderChargeId, body.Amount, ct);  // EXPECT: REFUND_UNBOUNDED
        _db.Refunds.Add(new RefundRecord { ChargeId = chargeId, Amount = body.Amount });
        await _db.SaveChangesAsync(ct);
        return NoContent();
    }
}
// ---- k7 ok: cs_local_bound

public sealed record RefundDto(decimal Amount);

[ApiController]
[Route("api/payments")]
public sealed class PaymentsController : ControllerBase
{
    private readonly PaymentsDb _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost("{id}/refund")]
    public async Task<IActionResult> Refund(int id, RefundDto dto, CancellationToken ct)
    {
        await using var tx = await _db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);
        var p = await _db.Payments.SingleAsync(x => x.Id == id, ct);
        var maxRefund = p.Amount - p.RefundedAmount;
        if (dto.Amount <= 0 || dto.Amount > maxRefund) return BadRequest();
        await _gateway.RefundAsync(p.TransactionId, dto.Amount, ct);
        p.RefundedAmount += dto.Amount;
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Ok();
    }
}
// ---- k8 bad: cs_sibling

[ApiController]
[Route("api/payments")]
public sealed class PaymentsController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly PaymentIntentService _intents;

    [HttpPost("charge")]
    public async Task<IActionResult> Charge([FromBody] ChargeBody body, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == body.OrderId, ct);
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions  // EXPECT: CHARGE_NO_IDEMPOTENCY
        {
            Amount = order.TotalCents, Currency = order.Currency, PaymentMethod = body.PaymentMethodId, Confirm = true,
        }, cancellationToken: ct);
        return Ok(intent.Status);
    }

    [HttpPost("charge-saved")]
    public async Task<IActionResult> ChargeSaved([FromHeader(Name = "Idempotency-Key")] string key, [FromBody] ChargeBody body, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == body.OrderId, ct);
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = order.TotalCents, Currency = order.Currency, Customer = order.CustomerId, Confirm = true, OffSession = true,
        }, new RequestOptions { IdempotencyKey = key }, ct);
        return Ok(intent.Status);
    }
}

public sealed record ChargeBody(Guid OrderId, string PaymentMethodId);
