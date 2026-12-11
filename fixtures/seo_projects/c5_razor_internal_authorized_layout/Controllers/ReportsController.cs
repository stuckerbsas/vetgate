using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Contoso.Web.Controllers;

[Authorize(Roles = "Staff")]
public class ReportsController : Controller
{
    public IActionResult Index() => View();
}
