using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record OrderLineDto(int ProductId, int Quantity, decimal UnitPrice);
public sealed record CreateOrderRequest(List<OrderLineDto> Items, string ShippingAddress);

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;
    public OrdersController(ShopDbContext db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateOrderRequest request, CancellationToken ct)
    {
        if (request.Items.Count == 0) return BadRequest("Empty cart");
        var total = request.Items.Sum(i => i.UnitPrice * i.Quantity);
        var order = new Order
        {
            UserId = User.GetUserId(),
            ShippingAddress = request.ShippingAddress,
            Total = total,
            Lines = request.Items.Select(i => new OrderLine { ProductId = i.ProductId, Quantity = i.Quantity, UnitPrice = i.UnitPrice }).ToList(),
        };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(new { order.Id, order.Total });
    }
}
