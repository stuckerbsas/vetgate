public interface IPaymentLedger
{
    Task IssueRefundAsync(Guid paymentId, long amountCents, CancellationToken ct);
}
