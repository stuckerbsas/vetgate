public static class BillingWebhooks
{
    public static void MapBillingWebhooks(this WebApplication app)
    {
        app.MapPost("/billing/webhook", async (WebhookPayload payload, BillingDb db, CancellationToken ct) =>
        {
            if (payload.Event != "subscription.renewed") return Results.Ok();
            var sub = await db.Subscriptions.SingleAsync(s => s.ProviderSubscriptionId == payload.SubscriptionId, ct);
            sub.IsActive = true;
            sub.CurrentPeriodEnd = payload.PeriodEnd;
            await db.SaveChangesAsync(ct);
            return Results.Ok();
        });
    }
}

public sealed record WebhookPayload(string Event, string SubscriptionId, DateTime PeriodEnd);
