using Microsoft.AspNetCore.Mvc;

public sealed record CheckoutDto(Guid ProductId, string Currency, string CardToken);

[ApiController]
[Route("api/checkout")]
public sealed class CheckoutController : ControllerBase
{
    private readonly IPriceCatalog _catalog;
    private readonly IPaymentGateway _gateway;

    [HttpPost]
    public async Task<IActionResult> Pay(CheckoutDto dto, CancellationToken ct)
    {
        var price = await _catalog.GetPriceAsync(dto.ProductId, dto.Currency, ct);
        if (price is null) return BadRequest("Not sold in that currency");
        var result = await _gateway.ChargeAsync(dto.CardToken, price.AmountMinor, price.Currency, ct);
        return Ok(result);
    }
}
