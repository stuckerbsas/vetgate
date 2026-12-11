using Microsoft.AspNetCore.Mvc;
using Stripe;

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
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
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
