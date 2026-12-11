using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record CheckoutDto(Guid ProductId, string Currency);

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Pay(CheckoutDto dto, CancellationToken ct)
    {
        var product = await _db.Products.FindAsync(new object[] { dto.ProductId }, ct);
        if (product is null) return NotFound();
        if (!string.Equals(dto.Currency, product.Currency, StringComparison.OrdinalIgnoreCase))
            return BadRequest("Currency mismatch");
        var order = new Order { ProductId = product.Id, Amount = product.Price, Currency = dto.Currency };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order.Id);
    }
}
