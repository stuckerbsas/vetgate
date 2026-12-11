using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("webhooks/payments")]
public sealed class WebhooksController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost]
    public async Task<IActionResult> Post([FromBody] PaymentNotification n, CancellationToken ct)
    {
        if (n.Status != "approved") return Ok();
        var order = await _db.Orders.SingleAsync(o => o.Id == n.OrderId, ct);
        order.Status = OrderStatus.Paid;
        await _db.SaveChangesAsync(ct);
        return Ok();
    }
}
