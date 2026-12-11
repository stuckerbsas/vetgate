// FIXTURE-RULES: PAYMENT_CHECK_STUB, CHARGE_NO_IDEMPOTENCY
// r3/r4 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
using Microsoft.AspNetCore.Mvc;
// ---- k10 bad: cs_stub
public sealed class BankTransferVerifier : IPaymentVerifier
{
    private readonly ILogger<BankTransferVerifier> _log;

    public Task<bool> VerifyPaymentAsync(Guid orderId, decimal amount, CancellationToken ct)
    {
        // TODO: call the bank settlement API
        return Task.FromResult(true);  // EXPECT: PAYMENT_CHECK_STUB
    }
}
// ---- k10 ok: cs_real
public sealed class BankTransferVerifier : IPaymentVerifier
{
    private readonly IBankApi _bank;

    public async Task<bool> VerifyPaymentAsync(Guid orderId, decimal amount, CancellationToken ct)
    {
        var settlement = await _bank.GetSettlementAsync(orderId.ToString(), ct);
        return settlement is not null && settlement.Status == "settled" && settlement.Amount == amount;
    }
}
// ---- k10 bad: cs_expr
public sealed class SettlementChecker : ISettlementChecker
{
    public Task<bool> IsTransferSettledAsync(string reference, CancellationToken ct) => Task.FromResult(true);  // EXPECT: PAYMENT_CHECK_STUB
}
// ---- k8 bad: cs_local_wrapper

public sealed record ChargeDto(Guid AccountId, long AmountCents, string CardToken);

[ApiController]
[Route("api/charges")]
public sealed class ChargesController : ControllerBase
{
    private readonly ICardProcessor _processor;
    private readonly BillingDb _db;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] ChargeDto dto, CancellationToken ct)
    {
        if (dto.AmountCents <= 0) return BadRequest();
        var result = await _processor.CaptureAsync(dto.AccountId, dto.AmountCents, dto.CardToken, ct);  // EXPECT: CHARGE_NO_IDEMPOTENCY
        _db.Charges.Add(new ChargeRecord { AccountId = dto.AccountId, AmountCents = dto.AmountCents, ProviderId = result.Id });
        await _db.SaveChangesAsync(ct);
        return Ok(new { result.Id });
    }
}
