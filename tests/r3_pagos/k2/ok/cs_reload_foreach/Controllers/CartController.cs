using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class CartItemDto
{
    public Guid ProductId { get; set; }
    public int Quantity { get; set; }
    public decimal Price { get; set; }
}

[ApiController]
[Route("api/cart")]
public sealed class CartController : ControllerBase
{
    private readonly AppDbContext _db;

    [HttpPost("checkout")]
    public async Task<IActionResult> Checkout(List<CartItemDto> items, CancellationToken ct)
    {
        decimal total = 0m;
        var order = new Order { CustomerId = User.GetUserId() };
        foreach (var item in items)
        {
            if (item.Quantity <= 0) return BadRequest();
            var product = await _db.Products.FirstOrDefaultAsync(p => p.Id == item.ProductId, ct);
            if (product is null) return BadRequest();
            total += product.Price * item.Quantity;
            order.Items.Add(new OrderItem { ProductId = product.Id, Quantity = item.Quantity, UnitPrice = product.Price });
        }
        order.Total = total;
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order.Id);
    }
}
