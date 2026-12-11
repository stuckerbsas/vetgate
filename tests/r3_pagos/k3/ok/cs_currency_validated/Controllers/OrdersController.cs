using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class CreateOrderDto
{
    public int ProductId { get; set; }
    public int Quantity { get; set; }
    public string Currency { get; set; } = "USD";
}

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost]
    public async Task<IActionResult> Create(CreateOrderDto dto, CancellationToken ct)
    {
        if (dto.Quantity < 1) return BadRequest();
        var price = await _db.ProductPrices.FirstOrDefaultAsync(p => p.ProductId == dto.ProductId && p.Currency == dto.Currency, ct);
        if (price is null) return BadRequest("Product is not sold in that currency.");
        var order = new Order
        {
            ProductId = dto.ProductId,
            Quantity = dto.Quantity,
            Amount = price.Amount * dto.Quantity,
            Currency = price.Currency,
        };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order.Id);
    }
}
