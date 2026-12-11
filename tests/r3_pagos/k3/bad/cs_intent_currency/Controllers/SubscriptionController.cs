using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe;

public sealed record SubscribeRequest(Guid PlanId, string Currency);

[ApiController]
[Route("api/subscriptions")]
public sealed class SubscriptionController : ControllerBase
{
    private readonly BillingDbContext _db;
    private readonly PaymentIntentService _intents;

    [HttpPost]
    public async Task<IActionResult> Subscribe([FromBody] SubscribeRequest request, CancellationToken ct)
    {
        var plan = await _db.Plans.SingleOrDefaultAsync(p => p.Id == request.PlanId, ct);
        if (plan is null) return NotFound();
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = plan.PriceMinor,
            Currency = request.Currency.ToLowerInvariant(),
            Metadata = new Dictionary<string, string> { ["plan"] = plan.Id.ToString() },
        }, cancellationToken: ct);
        return Ok(new { intent.ClientSecret });
    }
}
