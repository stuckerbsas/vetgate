using System.Security.Cryptography;
using System.Text;

public sealed class WebhookSignatureMiddleware
{
    private readonly RequestDelegate _next;
    private readonly byte[] _key;

    public WebhookSignatureMiddleware(RequestDelegate next, IConfiguration cfg)
    {
        _next = next;
        _key = Encoding.UTF8.GetBytes(cfg["Webhooks:SigningSecret"]!);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        context.Request.EnableBuffering();
        var body = await new StreamReader(context.Request.Body, leaveOpen: true).ReadToEndAsync();
        context.Request.Body.Position = 0;
        using var hmac = new HMACSHA256(_key);
        var expected = hmac.ComputeHash(Encoding.UTF8.GetBytes(body));
        var provided = Convert.FromBase64String(context.Request.Headers["X-Webhook-Signature"].ToString());
        if (!CryptographicOperations.FixedTimeEquals(expected, provided))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }
        await _next(context);
    }
}
