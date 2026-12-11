var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapPost("/api/checkout", async (CheckoutBody body, ShopDb db, IPaymentGateway gateway, CancellationToken ct) =>
{
    var product = await db.Products.SingleAsync(p => p.Id == body.ProductId, ct);
    var result = await gateway.ChargeAsync(body.CardToken, product.PriceMinor, body.Currency, ct);
    return Results.Ok(result);
});

app.Run();

public sealed record CheckoutBody(Guid ProductId, string CardToken, string Currency);
