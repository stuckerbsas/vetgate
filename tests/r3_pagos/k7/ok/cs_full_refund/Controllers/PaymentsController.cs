using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/payments")]
public sealed class PaymentsController : ControllerBase
{
    private readonly PaymentsDb _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost("{id}/refund")]
    public async Task<IActionResult> Refund(int id, CancellationToken ct)
    {
        var payment = await _db.Payments.FindAsync(new object[] { id }, ct);
        if (payment is null || payment.Status != PaymentStatus.Captured) return NotFound();
        var remaining = payment.Amount - payment.RefundedAmount;
        if (remaining <= 0) return Conflict();
        await _gateway.RefundAsync(payment.TransactionId, remaining, ct);
        payment.RefundedAmount = payment.Amount;
        payment.Status = PaymentStatus.Refunded;
        await _db.SaveChangesAsync(ct);
        return Ok();
    }
}
