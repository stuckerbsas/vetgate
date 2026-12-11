using System.Net.Http.Json;

public sealed class CardGatewayClient
{
    private readonly HttpClient _http;
    public CardGatewayClient(HttpClient http) => _http = http;

    public async Task<GatewayCharge> CaptureAsync(string cardToken, long amountCents, string currency, CancellationToken ct)
    {
        var response = await _http.PostAsJsonAsync("v1/charges", new { source = cardToken, amount = amountCents, currency, capture = true }, ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<GatewayCharge>(cancellationToken: ct))!;
    }
}

[ApiController]
[Route("api/orders")]
public sealed class PayOrderController : ControllerBase
{
    private readonly CardGatewayClient _gateway;
    private readonly ShopDbContext _db;

    [HttpPost("{id:guid}/pay")]
    public async Task<IActionResult> Pay(Guid id, [FromBody] PayOrderRequest req, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == id, ct);
        var charge = await _gateway.CaptureAsync(req.CardToken, order.TotalCents, order.Currency, ct);
        order.Status = OrderStatus.Paid;
        order.ChargeId = charge.Id;
        await _db.SaveChangesAsync(ct);
        return Ok(charge.Id);
    }
}

public sealed record PayOrderRequest(string CardToken);
