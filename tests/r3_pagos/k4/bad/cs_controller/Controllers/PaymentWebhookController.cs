using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/webhooks/payments")]
public sealed class PaymentWebhookController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly ILogger<PaymentWebhookController> _log;

    [HttpPost]
    public async Task<IActionResult> Receive(CancellationToken ct)
    {
        using var reader = new StreamReader(Request.Body);
        var json = await reader.ReadToEndAsync(ct);
        var evt = JsonSerializer.Deserialize<ProviderEvent>(json)!;
        if (evt.Type == "payment_intent.succeeded")
        {
            var order = await _db.Orders.FirstOrDefaultAsync(o => o.PaymentIntentId == evt.Data.Id, ct);
            if (order is not null)
            {
                order.Status = OrderStatus.Paid;
                order.PaidAt = DateTime.UtcNow;
                await _db.SaveChangesAsync(ct);
            }
        }
        _log.LogInformation("Processed {Type}", evt.Type);
        return Ok();
    }
}
