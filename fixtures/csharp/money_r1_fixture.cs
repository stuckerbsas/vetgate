// FIXTURE-RULES: CHARGE_NO_IDEMPOTENCY, CLIENT_TRUSTED_PRICE
// r1 pagos: false-alarm shapes (quiet) next to their vulnerable twins (EXPECT).
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public interface ISeatBillingClient
{
    // the app's own gateway abstraction takes no key: the key, if any, is the implementation's job
    Task<string> ChargeSeatFeeAsync(Guid customerId, decimal amount, string currency, CancellationToken ct);
}

public interface IDepositGateway
{
    // this one offers a key: a caller that leaves it out is the bug
    Task<string> ChargeDepositAsync(Guid customerId, decimal amount, string? idempotencyKey, CancellationToken ct);
}

public sealed record SeatLine(int ProductId, int Quantity);
public sealed record SeatRequest(List<SeatLine> Lines, Guid CustomerId, decimal TipAmount, decimal UnitPrice);

[ApiController]
[Route("api/seats")]
public sealed class SeatCheckoutController : ControllerBase
{
    private readonly ShopDb _db;
    private readonly ISeatBillingClient _billingClient;
    private readonly IDepositGateway _depositGateway;

    [HttpPost("reserve")]
    public async Task<IActionResult> Reserve([FromBody] SeatRequest request, CancellationToken ct)
    {
        if (request.TipAmount < 0m) return BadRequest();
        var fee = await _db.Fees.FirstAsync(f => f.Kind == "seat", ct);
        // server fee plus a bounded tip chosen by the payer: not a client price
        var total = fee.Amount + request.TipAmount;
        var reference = await _billingClient.ChargeSeatFeeAsync(request.CustomerId, total, "EUR", ct);
        return Ok(reference);
    }

    [HttpPost("reserve-logged")]
    public async Task<IActionResult> ReserveLogged([FromBody] SeatRequest request, CancellationToken ct)
    {
        var fee = await _db.Fees.FirstAsync(f => f.Kind == "seat", ct);
        // the words in a log message are not a retry
        _logger.LogInformation("Seat charge attempt for {Customer}; the client may retry later", request.CustomerId);
        var reference = await _billingClient.ChargeSeatFeeAsync(request.CustomerId, fee.Amount, "EUR", ct);
        return Ok(reference);
    }

    [HttpPost("deposit")]
    public async Task<IActionResult> Deposit([FromBody] SeatRequest request, CancellationToken ct)
    {
        var fee = await _db.Fees.FirstAsync(f => f.Kind == "deposit", ct);
        var keyed = await _depositGateway.ChargeDepositAsync(request.CustomerId, fee.Amount, $"dep-{request.CustomerId}", ct);
        var reference = await _depositGateway.ChargeDepositAsync(request.CustomerId, fee.Amount, null, ct); // EXPECT: CHARGE_NO_IDEMPOTENCY
        return Ok(reference + keyed);
    }

    [HttpPost("order")]
    public async Task<IActionResult> Order([FromBody] SeatRequest request, CancellationToken ct)
    {
        if (request.Lines.Any(l => l.Quantity < 1)) return BadRequest();
        var ids = request.Lines.Select(l => l.ProductId).ToList();
        var products = await _db.Products.Where(p => ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);
        var order = new Order();
        foreach (var line in request.Lines)
            order.Lines.Add(new OrderLine { ProductId = line.ProductId, Quantity = line.Quantity, UnitPrice = products[line.ProductId].Price });
        // `l` here is the server order line, not the request line of the first lambda
        order.Total = order.Lines.Sum(l => l.UnitPrice * l.Quantity);
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order.Id);
    }

    [HttpPost("order-tampered")]
    public async Task<IActionResult> OrderTampered([FromBody] SeatRequest request, CancellationToken ct)
    {
        var order = new Order { Total = request.UnitPrice * request.Lines.Count }; // EXPECT: CLIENT_TRUSTED_PRICE
        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);
        return Ok(order.Id);
    }
}

public sealed class SeatRenewalJob
{
    private readonly ISeatBillingClient _billingClient;

    // a retried job: each attempt re-runs the charge, and nothing tells the gateway it is the same one
    public async Task RunAsync(Guid customerId, decimal amount, CancellationToken ct)
    {
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                await _billingClient.ChargeSeatFeeAsync(customerId, amount, "EUR", ct); // EXPECT: CHARGE_NO_IDEMPOTENCY
                return;
            }
            catch (HttpRequestException) when (attempt < 3) { }
        }
    }
}
