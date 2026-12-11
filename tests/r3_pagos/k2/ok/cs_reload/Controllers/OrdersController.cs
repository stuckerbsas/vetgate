using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record OrderLineDto(int ProductId, int Quantity, decimal UnitPrice);
public sealed record CreateOrderRequest(List<OrderLineDto> Items);

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateOrderRequest request, CancellationToken ct)
    {
        if (request.Items.Count == 0 || request.Items.Any(i => i.Quantity <= 0)) return BadRequest();
        var ids = request.Items.Select(i => i.ProductId).Distinct().ToList();
        var prices = await _db.Products.Where(p => ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Price, ct);
        if (prices.Count != ids.Count) return BadRequest("Unknown product");
        var order = new Order { UserId = User.GetUserId() };
        foreach (var item in request.Items)
        {
            var unitPrice = prices[item.ProductId];
            order.Lines.Add(new OrderLine { ProductId = item.ProductId, Quantity = item.Quantity, UnitPrice = unitPrice });
        }
        order.Total = order.Lines.Sum(l => l.UnitPrice * l.Quantity);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(new { order.Id, order.Total });
    }
}
