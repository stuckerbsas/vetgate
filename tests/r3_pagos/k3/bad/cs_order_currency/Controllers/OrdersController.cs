using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class CreateOrderDto
{
    public int ProductId { get; set; }
    public int Quantity { get; set; }
    public string CurrencyCode { get; set; } = "USD";
}

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Create(CreateOrderDto dto, CancellationToken ct)
    {
        if (dto.Quantity < 1) return BadRequest();
        var product = await _db.Products.FindAsync(new object[] { dto.ProductId }, ct);
        if (product is null) return NotFound();
        var order = new Order
        {
            ProductId = product.Id,
            Quantity = dto.Quantity,
            Amount = product.Price * dto.Quantity,
            Currency = dto.CurrencyCode,
        };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        await _gateway.ChargeAsync(order.Id, order.Amount, order.Currency, ct);
        return Ok(order.Id);
    }
}
