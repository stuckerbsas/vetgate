var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapPost("/payments/webhook", async (PaymentNotice notice, ShopDb db, CancellationToken ct) =>
{
    var order = await db.Orders.SingleAsync(o => o.Id == notice.OrderId, ct);
    order.Status = "paid";
    await db.SaveChangesAsync(ct);
    return Results.Ok();
}).AddEndpointFilter<ProviderHmacFilter>();

app.Run();

public sealed record PaymentNotice(Guid OrderId);
