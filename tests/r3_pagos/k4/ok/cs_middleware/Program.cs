var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();

app.UseWhen(ctx => ctx.Request.Path.StartsWithSegments("/webhooks"), branch =>
{
    branch.UseMiddleware<WebhookSignatureMiddleware>();
});

app.MapControllers();
app.Run();
