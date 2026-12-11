using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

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
        await _gateway.RefundAsync(charge.ProviderChargeId, body.Amount, ct);
        _db.Refunds.Add(new RefundRecord { ChargeId = chargeId, Amount = body.Amount });
        await _db.SaveChangesAsync(ct);
        return NoContent();
    }
}
