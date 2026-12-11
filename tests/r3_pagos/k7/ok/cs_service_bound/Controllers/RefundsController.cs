using Microsoft.AspNetCore.Mvc;

public sealed record RefundRequest(Guid PaymentId, long AmountCents);

[ApiController]
[Route("api/refunds")]
public sealed class RefundsController : ControllerBase
{
    private readonly IRefundService _refunds;
    public RefundsController(IRefundService refunds) => _refunds = refunds;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] RefundRequest request, CancellationToken ct)
    {
        var result = await _refunds.RefundAsync(request.PaymentId, request.AmountCents, ct);
        return result.Ok ? Ok(result) : BadRequest(result.Error);
    }
}
