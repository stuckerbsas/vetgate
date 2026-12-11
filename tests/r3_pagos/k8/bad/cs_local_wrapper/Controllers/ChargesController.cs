using Microsoft.AspNetCore.Mvc;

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
        var result = await _processor.CaptureAsync(dto.AccountId, dto.AmountCents, dto.CardToken, ct);
        _db.Charges.Add(new ChargeRecord { AccountId = dto.AccountId, AmountCents = dto.AmountCents, ProviderId = result.Id });
        await _db.SaveChangesAsync(ct);
        return Ok(new { result.Id });
    }
}
