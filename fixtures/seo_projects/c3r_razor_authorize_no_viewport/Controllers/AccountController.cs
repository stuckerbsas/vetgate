using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Contoso.Web.Controllers;

[Authorize]
public class AccountController : Controller
{
    public IActionResult Orders() => View();
}
