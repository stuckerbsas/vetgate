public sealed class OrderRefundService
{
    private readonly ShopDbContext _db;
    private readonly IPaymentProvider _provider;

    public async Task<RefundResult> RefundAsync(Guid orderId, decimal amount, CancellationToken ct)
    {
        var order = await _db.Orders.Include(o => o.Payment).SingleAsync(o => o.Id == orderId, ct);
        var result = await _provider.IssueRefundAsync(order.Payment.ProviderId, amount, ct);
        order.Payment.Refunded += amount;
        await _db.SaveChangesAsync(ct);
        return result;
    }
}

[ApiController]
[Route("api/refunds")]
public sealed class RefundEndpoint : ControllerBase
{
    private readonly OrderRefundService _service;

    [HttpPost]
    public async Task<IActionResult> Post([FromBody] RefundCommand cmd, CancellationToken ct)
        => Ok(await _service.RefundAsync(cmd.OrderId, cmd.Amount, ct));
}

public sealed record RefundCommand(Guid OrderId, decimal Amount);
