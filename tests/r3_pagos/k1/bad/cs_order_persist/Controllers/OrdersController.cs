using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class PlaceOrderDto
{
    public int ProductId { get; set; }
    public int Quantity { get; set; }
    public decimal Total { get; set; }
}

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly IPaymentGateway _gateway;

    public OrdersController(ShopDbContext db, IPaymentGateway gateway) { _db = db; _gateway = gateway; }

    [HttpPost]
    public async Task<IActionResult> Place(PlaceOrderDto dto, CancellationToken ct)
    {
        var order = new Order
        {
            ProductId = dto.ProductId,
            Quantity = dto.Quantity,
            Total = dto.Total,
            Status = OrderStatus.Pending,
            UserId = User.GetUserId(),
        };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        await _gateway.ChargeAsync(order.Id, order.Total, ct);
        return CreatedAtAction(nameof(Place), new { id = order.Id }, order);
    }
}
