public sealed class BankTransferVerifier : IPaymentVerifier
{
    private readonly ILogger<BankTransferVerifier> _log;

    public Task<bool> VerifyPaymentAsync(Guid orderId, decimal amount, CancellationToken ct)
    {
        // TODO: call the bank settlement API
        return Task.FromResult(true);
    }
}
