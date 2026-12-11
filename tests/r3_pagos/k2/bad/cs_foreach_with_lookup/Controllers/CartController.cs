using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class CartItemDto
{
    public Guid ProductId { get; set; }
    public int Quantity { get; set; }
    public decimal Price { get; set; }
}

public sealed class CheckoutDto
{
    public List<CartItemDto> Items { get; set; } = new();
}

[ApiController]
[Route("api/cart")]
public sealed class CartController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IPaymentService _payments;

    [HttpPost("checkout")]
    public async Task<IActionResult> Checkout(CheckoutDto dto, CancellationToken ct)
    {
        decimal total = 0m;
        var order = new Order { CustomerId = User.GetUserId() };
        foreach (var item in dto.Items)
        {
            var product = await _db.Products.FirstOrDefaultAsync(p => p.Id == item.ProductId, ct);
            if (product is null || product.Stock < item.Quantity) return BadRequest($"Unavailable: {item.ProductId}");
            product.Stock -= item.Quantity;
            total += item.Price * item.Quantity;
            order.Items.Add(new OrderItem { ProductId = product.Id, Quantity = item.Quantity, UnitPrice = item.Price });
        }
        order.Total = total;
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        var payment = await _payments.CreatePaymentAsync(order.Id, total, ct);
        return Ok(new { order.Id, payment.RedirectUrl });
    }
}
