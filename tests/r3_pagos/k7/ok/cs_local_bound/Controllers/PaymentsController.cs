using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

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
