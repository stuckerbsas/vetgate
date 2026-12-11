// FIXTURE-RULES: ENDPOINT_NO_AUTH, AUTH_BYPASS_PATTERN
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Authorize(Roles = "Admin")]
[Route("api/admin/tenants")]
public sealed class AdminTenantsController : ControllerBase
{
    [HttpGet]
    public IActionResult List() => Ok();

    // VULNERABLE: [AllowAnonymous] switches the role check off on a write action
    [AllowAnonymous] // EXPECT: ENDPOINT_NO_AUTH
    [HttpDelete("{id}")]
    public IActionResult Delete(string id) => NoContent();

    // SAFE: a public read on purpose
    [AllowAnonymous]
    [HttpGet("count")]
    public IActionResult Count() => Ok(3);
}

[ApiController]
[Authorize]
[Route("api/account")]
public sealed class AccountController : ControllerBase
{
    // SAFE: no role / policy on the class, and sign-in is anonymous by necessity
    [AllowAnonymous]
    [HttpPost("login")]
    public IActionResult Login([FromBody] string body) => Ok(body);
}

public sealed class ApiKeyHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (Request.Headers.ContainsKey("X-Skip-Auth")) // EXPECT: AUTH_BYPASS_PATTERN
        {
            return Task.FromResult(AuthenticateResult.Success(Ticket("ops")));
        }
        if (Request.Headers["X-Api-Key"] == _configuration["Auth:ApiKey"])
        {
            return Task.FromResult(AuthenticateResult.Success(Ticket("client")));
        }
        return Task.FromResult(AuthenticateResult.Fail("Invalid API key."));
    }
}
