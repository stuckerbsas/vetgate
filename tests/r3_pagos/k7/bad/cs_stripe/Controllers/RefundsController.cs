using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;

public sealed record RefundRequest(long AmountCents, string? Reason);

[ApiController]
[Route("api/orders/{orderId:guid}/refunds")]
public sealed class RefundsController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly RefundService _refunds;

    [HttpPost]
    public async Task<IActionResult> Create(Guid orderId, [FromBody] RefundRequest request, CancellationToken ct)
    {
        var order = await _db.Orders.SingleOrDefaultAsync(o => o.Id == orderId, ct);
        if (order is null) return NotFound();
        var refund = await _refunds.CreateAsync(new RefundCreateOptions
        {
            PaymentIntent = order.PaymentIntentId,
            Amount = request.AmountCents,
            Reason = request.Reason,
        }, cancellationToken: ct);
        order.RefundedCents += request.AmountCents;
        await _db.SaveChangesAsync(ct);
        return Ok(new { refund.Id, refund.Status });
    }
}
