using Microsoft.AspNetCore.Mvc;
using Stripe;

public sealed record CheckoutRequest(Guid CartId, long AmountCents, string Email);

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly PaymentIntentService _intents;
    public CheckoutController(PaymentIntentService intents) => _intents = intents;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CheckoutRequest req, CancellationToken ct)
    {
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = req.AmountCents,
            Currency = "usd",
            ReceiptEmail = req.Email,
            Metadata = new Dictionary<string, string> { ["cart"] = req.CartId.ToString() },
        }, cancellationToken: ct);
        return Ok(new { intent.ClientSecret });
    }
}
