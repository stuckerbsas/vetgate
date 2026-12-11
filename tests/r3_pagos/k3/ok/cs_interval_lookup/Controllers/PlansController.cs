using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record ChangePlanRequest(int PlanId, string Interval);

[ApiController]
[Route("api/billing")]
public sealed class PlansController : ControllerBase
{
    private readonly BillingDbContext _db;
    private readonly IBillingGateway _billing;

    [HttpPost("change-plan")]
    public async Task<IActionResult> ChangePlan([FromBody] ChangePlanRequest req, CancellationToken ct)
    {
        var price = await _db.PlanPrices.SingleOrDefaultAsync(p => p.PlanId == req.PlanId && p.Interval == req.Interval, ct);
        if (price is null) return BadRequest("Unknown plan or interval");
        var subscription = await _db.Subscriptions.FirstAsync(s => s.AccountId == User.GetAccountId(), ct);
        subscription.PlanId = price.PlanId;
        subscription.Price = price.Amount;
        subscription.Currency = price.Currency;
        subscription.BillingInterval = price.Interval;
        await _db.SaveChangesAsync(ct);
        await _billing.UpdateSubscriptionAsync(subscription.ExternalId, price.Amount, price.Currency, price.Interval, ct);
        return Ok();
    }
}
