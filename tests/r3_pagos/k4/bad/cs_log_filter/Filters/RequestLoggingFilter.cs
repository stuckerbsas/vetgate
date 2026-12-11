using Microsoft.AspNetCore.Mvc.Filters;

public sealed class RequestLoggingFilter : IAsyncActionFilter
{
    private readonly ILogger<RequestLoggingFilter> _log;
    public RequestLoggingFilter(ILogger<RequestLoggingFilter> log) => _log = log;

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        _log.LogInformation("Webhook {Path}", context.HttpContext.Request.Path);
        await next();
    }
}
