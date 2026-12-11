using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;

public sealed record ChargeRequest(Guid OrderId, string PaymentMethodId);

[ApiController]
[Route("api/charges")]
public sealed class ChargeController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly PaymentIntentService _intents;

    [HttpPost]
    public async Task<IActionResult> Charge([FromBody] ChargeRequest req, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == req.OrderId && o.UserId == User.GetUserId(), ct);
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = order.TotalCents,
            Currency = order.Currency,
            Customer = order.StripeCustomerId,
            PaymentMethod = req.PaymentMethodId,
            Confirm = true,
            OffSession = true,
        }, cancellationToken: ct);
        order.PaymentIntentId = intent.Id;
        order.Status = intent.Status == "succeeded" ? OrderStatus.Paid : OrderStatus.Pending;
        await _db.SaveChangesAsync(ct);
        return Ok(new { intent.Status });
    }
}
