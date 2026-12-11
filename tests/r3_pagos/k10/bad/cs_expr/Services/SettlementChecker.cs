public sealed class SettlementChecker : ISettlementChecker
{
    public Task<bool> IsTransferSettledAsync(string reference, CancellationToken ct) => Task.FromResult(true);
}
