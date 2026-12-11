using Stripe;

public sealed class PaymentProcessor
{
    private readonly ShopDbContext _db;
    private readonly PaymentIntentService _intents;

    public async Task<ChargeResult> ChargeOrderAsync(Guid orderId, string paymentMethodId, CancellationToken ct)
    {
        var order = await _db.Orders.SingleAsync(o => o.Id == orderId, ct);
        var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = order.TotalCents,
            Currency = order.Currency,
            PaymentMethod = paymentMethodId,
            Confirm = true,
        }, cancellationToken: ct);
        order.PaymentIntentId = intent.Id;
        await _db.SaveChangesAsync(ct);
        return new ChargeResult(intent.Id, intent.Status);
    }
}
