public sealed class FakePaymentVerifier : IPaymentVerifier
{
    public Task<bool> VerifyPaymentAsync(Guid orderId, decimal amount, CancellationToken ct) => Task.FromResult(true);
}
