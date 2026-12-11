using Microsoft.AspNetCore.Mvc;

namespace Contoso.Web.Controllers;

public class HomeController : Controller
{
    public IActionResult Index() => View();
}
