using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record RefundRequest(Guid PaymentId, long AmountCents);

[ApiController]
[Route("api/refunds")]
public sealed class RefundsController : ControllerBase
{
    private readonly IPaymentLedger _ledger;
    private readonly PaymentsDb _db;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] RefundRequest request, CancellationToken ct)
    {
        var payment = await _db.Payments.SingleOrDefaultAsync(p => p.Id == request.PaymentId, ct);
        if (payment is null) return NotFound();
        await _ledger.IssueRefundAsync(payment.Id, request.AmountCents, ct);
        return Accepted();
    }
}
