using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/billing/webhook")]
[VerifyProviderSignature]
public sealed class BillingWebhookController : ControllerBase
{
    private readonly BillingDb _db;

    [HttpPost]
    public async Task<IActionResult> Post([FromBody] InvoiceEvent evt, CancellationToken ct)
    {
        var invoice = await _db.Invoices.SingleAsync(i => i.ExternalId == evt.InvoiceId, ct);
        invoice.Status = InvoiceStatus.Paid;
        invoice.PaidAt = DateTime.UtcNow;
        await _db.SaveChangesAsync(ct);
        return Ok();
    }
}
