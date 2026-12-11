using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public sealed record ChargeRequest(Guid OrderId, string PaymentMethodId);

[ApiController]
[Route("api/charges")]
public sealed class ChargeController : ControllerBase
{
    private readonly ShopDbContext _db;
    private readonly PaymentProcessor _processor;

    [HttpPost]
    public async Task<IActionResult> Charge([FromHeader(Name = "Idempotency-Key")] string? key, [FromBody] ChargeRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(key)) return BadRequest("Idempotency-Key header is required");
        var existing = await _db.ChargeAttempts.SingleOrDefaultAsync(a => a.Key == key, ct);
        if (existing is not null) return StatusCode(existing.StatusCode, existing.ResponseBody);
        _db.ChargeAttempts.Add(new ChargeAttempt { Key = key, OrderId = req.OrderId });
        try { await _db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { return Conflict("Request already in progress"); }
        var result = await _processor.ChargeOrderAsync(req.OrderId, req.PaymentMethodId, ct);
        var attempt = await _db.ChargeAttempts.SingleAsync(a => a.Key == key, ct);
        attempt.StatusCode = 200;
        attempt.ResponseBody = result.ToJson();
        await _db.SaveChangesAsync(ct);
        return Ok(result);
    }
}
