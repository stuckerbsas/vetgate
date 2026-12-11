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
        var plan = await _db.Plans.FirstAsync(p => p.Id == req.PlanId, ct);
        var subscription = await _db.Subscriptions.FirstAsync(s => s.AccountId == User.GetAccountId(), ct);
        subscription.PlanId = plan.Id;
        subscription.Price = plan.MonthlyPrice;
        subscription.Currency = plan.Currency;
        subscription.BillingInterval = req.Interval;
        await _db.SaveChangesAsync(ct);
        await _billing.UpdateSubscriptionAsync(subscription.ExternalId, plan.MonthlyPrice, plan.Currency, req.Interval, ct);
        return Ok();
    }
}
