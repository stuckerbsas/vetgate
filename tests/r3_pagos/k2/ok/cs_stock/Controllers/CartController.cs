using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record CartLine(Guid ProductId, int Quantity, decimal Price);

[ApiController]
[Route("api/cart")]
public sealed class CartController : ControllerBase
{
    private readonly AppDbContext _db;

    [HttpPost("checkout")]
    public async Task<IActionResult> Checkout([FromBody] List<CartLine> lines, CancellationToken ct)
    {
        if (lines.Count == 0 || lines.Any(l => l.Quantity < 1 || l.Quantity > 100)) return BadRequest();
        await using var tx = await _db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);
        var order = new Order { CustomerId = User.GetUserId() };
        foreach (var line in lines)
        {
            var product = await _db.Products.SingleOrDefaultAsync(p => p.Id == line.ProductId && p.IsActive, ct);
            if (product is null) return BadRequest();
            if (product.Stock < line.Quantity) return Conflict("Out of stock");
            product.Stock -= line.Quantity;
            order.Items.Add(new OrderItem { ProductId = product.Id, Quantity = line.Quantity, UnitPrice = product.Price });
        }
        order.Total = order.Items.Sum(i => i.UnitPrice * i.Quantity);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Ok(order.Id);
    }
}
