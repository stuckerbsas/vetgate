public sealed class OrderPricingService
{
    private readonly AppDbContext _db;

    public OrderPricingService(AppDbContext db) => _db = db;

    public async Task<Order> CreateOrderAsync(Guid customerId, PlaceOrderCommand command, CancellationToken ct)
    {
        var order = new Order { CustomerId = customerId, CreatedAt = DateTime.UtcNow };
        foreach (var line in command.Lines)
        {
            var exists = await _db.Products.AnyAsync(p => p.Id == line.ProductId && p.IsActive, ct);
            if (!exists) throw new InvalidOperationException("Unknown product");
            order.Lines.Add(new OrderLine
            {
                ProductId = line.ProductId,
                Quantity = line.Quantity,
                UnitPrice = line.UnitPrice,
                LineTotal = line.UnitPrice * line.Quantity,
            });
        }
        order.Total = order.Lines.Sum(l => l.LineTotal);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return order;
    }
}

[ApiController]
[Route("api/orders")]
public sealed class PlaceOrderController : ControllerBase
{
    private readonly OrderPricingService _pricing;

    [HttpPost]
    public async Task<IActionResult> Place([FromBody] PlaceOrderCommand command, CancellationToken ct)
        => Ok(await _pricing.CreateOrderAsync(User.GetUserId(), command, ct));
}

public sealed record PlaceOrderLine(Guid ProductId, int Quantity, decimal UnitPrice);
public sealed record PlaceOrderCommand(List<PlaceOrderLine> Lines);
