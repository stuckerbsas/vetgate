using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/orders")]
public sealed class DispatchController : ControllerBase
{
    private readonly IPaymentVerifier _verifier;
    private readonly ShopDb _db;

    [HttpPost("{id:guid}/dispatch")]
    public async Task<IActionResult> Dispatch(Guid id, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == id, ct);
        if (!await _verifier.VerifyPaymentAsync(order.Id, order.Total, ct)) return Conflict("Not paid");
        order.Status = OrderStatus.Dispatched;
        await _db.SaveChangesAsync(ct);
        return Ok();
    }
}
