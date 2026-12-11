using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record PlaceOrderDto(int ProductId, int Quantity, decimal ExpectedTotal);

[ApiController]
[Route("api/orders")]
public sealed class OrdersController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost]
    public async Task<IActionResult> Place(PlaceOrderDto dto, CancellationToken ct)
    {
        if (dto.Quantity < 1) return BadRequest();
        var product = await _db.Products.FindAsync(new object[] { dto.ProductId }, ct);
        if (product is null) return NotFound();
        var serverTotal = product.Price * dto.Quantity;
        if (dto.ExpectedTotal != serverTotal) return Conflict("Price changed, refresh the cart.");
        var order = new Order { ProductId = product.Id, Quantity = dto.Quantity, Total = serverTotal };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order);
    }
}
