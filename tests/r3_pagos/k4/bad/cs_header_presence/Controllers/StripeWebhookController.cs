using Microsoft.AspNetCore.Mvc;
using Stripe;

[ApiController]
[Route("webhooks/stripe")]
public sealed class StripeWebhookController : ControllerBase
{
    private readonly ISubscriptionService _subscriptions;

    [HttpPost]
    public async Task<IActionResult> Handle()
    {
        if (!Request.Headers.ContainsKey("Stripe-Signature")) return BadRequest();
        var json = await new StreamReader(HttpContext.Request.Body).ReadToEndAsync();
        var stripeEvent = EventUtility.ParseEvent(json);
        if (stripeEvent.Type == "invoice.paid")
        {
            var invoice = (Invoice)stripeEvent.Data.Object;
            await _subscriptions.ActivateAsync(invoice.CustomerId, invoice.SubscriptionId);
        }
        return Ok();
    }
}
