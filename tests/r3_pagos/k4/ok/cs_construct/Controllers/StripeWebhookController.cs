using Microsoft.AspNetCore.Mvc;
using Stripe;

[ApiController]
[Route("webhooks/stripe")]
public sealed class StripeWebhookController : ControllerBase
{
    private readonly ISubscriptionService _subscriptions;
    private readonly string _secret;

    [HttpPost]
    public async Task<IActionResult> Handle()
    {
        var json = await new StreamReader(HttpContext.Request.Body).ReadToEndAsync();
        Event stripeEvent;
        try { stripeEvent = EventUtility.ConstructEvent(json, Request.Headers["Stripe-Signature"], _secret); }
        catch (StripeException) { return BadRequest(); }
        if (stripeEvent.Type == "invoice.paid")
        {
            var invoice = (Invoice)stripeEvent.Data.Object;
            await _subscriptions.ActivateAsync(invoice.CustomerId, invoice.SubscriptionId);
        }
        return Ok();
    }
}
