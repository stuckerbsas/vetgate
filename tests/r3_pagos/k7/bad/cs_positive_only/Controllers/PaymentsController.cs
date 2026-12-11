using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class RefundDto
{
    public decimal Amount { get; set; }
}

[ApiController]
[Route("api/payments")]
public sealed class PaymentsController : ControllerBase
{
    private readonly PaymentsDb _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost("{id}/refund")]
    public async Task<IActionResult> Refund(int id, RefundDto dto, CancellationToken ct)
    {
        if (dto.Amount <= 0) return BadRequest("Amount must be positive");
        var payment = await _db.Payments.FindAsync(new object[] { id }, ct);
        if (payment is null) return NotFound();
        var result = await _gateway.RefundAsync(payment.TransactionId, dto.Amount, ct);
        payment.RefundedAmount += dto.Amount;
        _db.Refunds.Add(new Refund { PaymentId = id, Amount = dto.Amount, ProviderRef = result.Id });
        await _db.SaveChangesAsync(ct);
        return Ok(result);
    }
}
