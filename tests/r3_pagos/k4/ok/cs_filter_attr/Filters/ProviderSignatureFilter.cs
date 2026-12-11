using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

public sealed class ProviderSignatureFilter : IAsyncResourceFilter
{
    private readonly byte[] _secret;
    public ProviderSignatureFilter(IConfiguration config) => _secret = Encoding.UTF8.GetBytes(config["Payments:WebhookSecret"]!);

    public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
    {
        var request = context.HttpContext.Request;
        request.EnableBuffering();
        using var ms = new MemoryStream();
        await request.Body.CopyToAsync(ms);
        request.Body.Position = 0;
        var expected = HMACSHA256.HashData(_secret, ms.ToArray());
        var given = Convert.FromHexString(request.Headers["X-Signature"].ToString());
        if (!CryptographicOperations.FixedTimeEquals(expected, given))
        {
            context.Result = new UnauthorizedResult();
            return;
        }
        await next();
    }
}
