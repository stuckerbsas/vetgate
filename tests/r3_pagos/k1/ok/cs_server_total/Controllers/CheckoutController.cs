using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;

public sealed record CheckoutLine(int ProductId, int Quantity);
public sealed record CheckoutRequest(List<CheckoutLine> Lines, decimal Total);

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly PaymentIntentService _intents;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CheckoutRequest req, CancellationToken ct)
    {
        if (req.Lines.Count == 0 || req.Lines.Any(l => l.Quantity <= 0)) return BadRequest();
        var ids = req.Lines.Select(l => l.ProductId).ToList();
        var products = await _db.Products.Where(p => ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);
        long totalCents = 0;
        foreach (var line in req.Lines)
        {
            if (!products.TryGetValue(line.ProductId, out var product)) return BadRequest();
            totalCents += product.PriceCents * line.Quantity;
        }
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = totalCents,
            Currency = "usd",
        }, new RequestOptions { IdempotencyKey = Request.Headers["Idempotency-Key"] }, ct);
        return Ok(new { intent.ClientSecret });
    }
}
