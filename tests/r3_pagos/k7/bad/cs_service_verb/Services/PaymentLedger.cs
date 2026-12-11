public sealed class PaymentLedger : IPaymentLedger
{
    private readonly PaymentsDb _db;
    private readonly IPaymentGateway _gateway;

    public async Task IssueRefundAsync(Guid paymentId, long amountCents, CancellationToken ct)
    {
        var payment = await _db.Payments.SingleAsync(p => p.Id == paymentId, ct);
        await _gateway.RefundAsync(payment.ProviderChargeId, amountCents, ct);
        payment.RefundedCents += amountCents;
        await _db.SaveChangesAsync(ct);
    }
}
