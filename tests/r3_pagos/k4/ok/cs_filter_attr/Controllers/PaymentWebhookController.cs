using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/webhooks/payments")]
public sealed class PaymentWebhookController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost]
    [ServiceFilter(typeof(ProviderSignatureFilter))]
    public async Task<IActionResult> Receive([FromBody] ProviderEvent evt, CancellationToken ct)
    {
        if (evt.Type == "payment.succeeded")
        {
            var order = await _db.Orders.FirstAsync(o => o.PaymentReference == evt.PaymentId, ct);
            order.Status = OrderStatus.Paid;
            await _db.SaveChangesAsync(ct);
        }
        return Ok();
    }
}
