var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IPaymentProcessor, BraintreeProcessor>();
var app = builder.Build();

app.MapPost("/api/pay", async (PayRequest body, IPaymentProcessor processor, CancellationToken ct) =>
{
    var result = await processor.ChargeAsync(body.CustomerId, body.Amount, body.PaymentMethodNonce, ct);
    return result.Success ? Results.Ok(result) : Results.BadRequest(result.Message);
});

app.Run();

public sealed record PayRequest(string CustomerId, decimal Amount, string PaymentMethodNonce);
