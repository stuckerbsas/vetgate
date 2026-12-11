using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record LineDto(int Sku, int Qty, decimal UnitPrice);
public sealed record NewOrder(List<LineDto> Lines);

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Post(NewOrder body, CancellationToken ct)
    {
        var skus = body.Lines.Select(l => l.Sku).ToList();
        var known = await _db.Products.Where(p => skus.Contains(p.Sku)).ToDictionaryAsync(p => p.Sku, ct);
        if (known.Count != skus.Distinct().Count()) return BadRequest("Unknown SKU");
        decimal total = 0;
        foreach (var l in body.Lines)
        {
            if (l.Qty <= 0) return BadRequest();
            total += l.UnitPrice * l.Qty;
        }
        var charge = await _gateway.ChargeAsync(User.GetUserId(), total, ct);
        return Ok(charge);
    }
}
