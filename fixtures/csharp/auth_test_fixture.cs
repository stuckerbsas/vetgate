// FIXTURE-RULES: ENDPOINT_NO_AUTH
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace VetGate.Fixtures;

[ApiController]
[Route("api/auth-test")]
public sealed class NoClassAuthController : ControllerBase
{
    // 1. VULNERABLE: no [Authorize]/[AllowAnonymous] on method or class
    [HttpGet("vuln-get")] // EXPECT: ENDPOINT_NO_AUTH
    public IActionResult VulnGet() => Ok();

    // 2. VULNERABLE: POST without policy
    [HttpPost("vuln-post")] // EXPECT: ENDPOINT_NO_AUTH
    public IActionResult VulnPost([FromBody] string body) => Ok(body);

    // 3. SAFE: method-level [Authorize]
    [Authorize]
    [HttpDelete("safe-authorize")]
    public IActionResult SafeAuthorize() => Ok();

    // 4. SAFE: explicit [AllowAnonymous] (public by design)
    [AllowAnonymous]
    [HttpGet("safe-anon")]
    public IActionResult SafeAnon() => Ok();

    // 5. SAFE: not an endpoint (no Http* attribute)
    public void Helper() { }
}

[ApiController]
[Route("api/account")]
public sealed class AccountController : ControllerBase
{
    // 9. SAFE: sign-in / sign-up / password reset are anonymous by necessity
    [HttpPost("login")]
    public IActionResult Login([FromBody] string body) => Ok(body);

    [HttpPost]
    public IActionResult Register([FromBody] string body) => Ok(body);

    [HttpPost("forgot-password")]
    public IActionResult Forgot([FromBody] string body) => Ok(body);

    // 10. VULNERABLE: the rest of the controller still needs a policy
    [HttpDelete("{id}")] // EXPECT: ENDPOINT_NO_AUTH
    public IActionResult Close(int id) => Ok();
}

[Authorize(Roles = "admin")]
[ApiController]
[Route("api/auth-test-admin")]
public sealed class ClassAuthController : ControllerBase
{
    // 6. SAFE: inherits class-level [Authorize]
    [HttpGet("safe-class")]
    public IActionResult SafeClass() => Ok();
}

public sealed class FunctionEndpoints
{
    // 7. VULNERABLE: Azure Function HTTP trigger without policy attribute
    [Function("VulnFunc")] // EXPECT: ENDPOINT_NO_AUTH
    public IActionResult VulnFunc([HttpTrigger(AuthorizationLevel.Anonymous, "get")] HttpRequest req) => new OkResult();

    // 8. SAFE: non-HTTP Function (timer trigger)
    [Function("Timer")]
    public void Timer([TimerTrigger("0 */5 * * * *")] object timer) { }
}
