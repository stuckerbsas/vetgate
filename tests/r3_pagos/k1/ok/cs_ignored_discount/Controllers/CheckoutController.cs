using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed class CheckoutDto
{
    public Guid ProductId { get; set; }
    public int Quantity { get; set; }
    public decimal DiscountPercent { get; set; }
    public decimal Discount { get; set; }
}

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Checkout(CheckoutDto dto, CancellationToken ct)
    {
        if (dto.Quantity < 1) return BadRequest();
        var product = await _db.Products.FindAsync(new object[] { dto.ProductId }, ct);
        var customer = await _db.Customers.SingleAsync(c => c.Id == User.GetUserId(), ct);
        if (product is null) return NotFound();
        var subtotal = product.Price * dto.Quantity;
        var percent = customer.Tier switch { "gold" => 10m, "silver" => 5m, _ => 0m };
        var discount = Math.Round(subtotal * percent / 100m, 2, MidpointRounding.AwayFromZero);
        var order = new Order { ProductId = product.Id, Quantity = dto.Quantity, Discount = discount, Total = subtotal - discount };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        await _gateway.ChargeAsync(order.Id, order.Total, ct);
        return Ok(order.Id);
    }
}
