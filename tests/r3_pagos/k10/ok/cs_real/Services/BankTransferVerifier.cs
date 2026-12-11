public sealed class BankTransferVerifier : IPaymentVerifier
{
    private readonly IBankApi _bank;

    public async Task<bool> VerifyPaymentAsync(Guid orderId, decimal amount, CancellationToken ct)
    {
        var settlement = await _bank.GetSettlementAsync(orderId.ToString(), ct);
        return settlement is not null && settlement.Status == "settled" && settlement.Amount == amount;
    }
}
