using Microsoft.EntityFrameworkCore;

public sealed class RefundService : IRefundService
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private readonly LedgerDb _db;
    private readonly IPaymentGateway _gateway;

    public async Task<RefundResult> RefundAsync(Guid paymentId, long amountCents, CancellationToken ct)
    {
        if (amountCents <= 0) return RefundResult.Fail("Amount must be positive");
        await Gate.WaitAsync(ct);
        try
        {
            var ledger = await _db.Ledgers.SingleAsync(l => l.PaymentId == paymentId, ct);
            if (amountCents > ledger.RefundableCents) return RefundResult.Fail("Exceeds refundable balance");
            await _gateway.RefundAsync(ledger.ProviderChargeId, amountCents, ct);
            ledger.RefundedCents += amountCents;
            await _db.SaveChangesAsync(ct);
            return RefundResult.Success(ledger.RefundableCents);
        }
        finally { Gate.Release(); }
    }
}
