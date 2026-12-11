public interface IRefundService
{
    Task<RefundResult> RefundAsync(Guid paymentId, long amountCents, CancellationToken ct);
}
