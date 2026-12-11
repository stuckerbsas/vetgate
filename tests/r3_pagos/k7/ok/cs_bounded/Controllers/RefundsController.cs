using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;

public sealed record RefundRequest(long AmountCents);

[ApiController]
[Route("api/orders/{orderId:guid}/refunds")]
public sealed class RefundsController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly RefundService _refunds;

    [HttpPost]
    public async Task<IActionResult> Create(Guid orderId, [FromBody] RefundRequest request, CancellationToken ct)
    {
        if (request.AmountCents <= 0) return BadRequest("Amount must be positive");
        await using var tx = await _db.Database.BeginTransactionAsync(ct);
        var order = await _db.Orders.FromSqlInterpolated($"SELECT * FROM orders WHERE id = {orderId} FOR UPDATE").SingleOrDefaultAsync(ct);
        if (order is null) return NotFound();
        var refundable = order.CapturedCents - order.RefundedCents;
        if (request.AmountCents > refundable) return BadRequest("Amount exceeds refundable balance");
        var refund = await _refunds.CreateAsync(new RefundCreateOptions
        {
            PaymentIntent = order.PaymentIntentId,
            Amount = request.AmountCents,
        }, cancellationToken: ct);
        order.RefundedCents += request.AmountCents;
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Ok(new { refund.Id });
    }
}
