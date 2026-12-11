using Microsoft.AspNetCore.Mvc;

public sealed record ChargeRequest(Guid OrderId, string PaymentMethodId);

[ApiController]
[Route("api/charges")]
public sealed class ChargeController : ControllerBase
{
    private readonly PaymentProcessor _processor;

    [HttpPost]
    public async Task<IActionResult> Charge([FromBody] ChargeRequest req, CancellationToken ct)
        => Ok(await _processor.ChargeOrderAsync(req.OrderId, req.PaymentMethodId, ct));
}
