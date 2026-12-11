using Microsoft.AspNetCore.Mvc;
using Shop.Services;

namespace Shop.Controllers;

[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private static ReportStore MakeStore() => new ReportStore();

    [HttpGet("find")]
    public IActionResult Find([FromQuery] string owner)
    {
        var store = MakeStore();
        var rows = store.ByOwner("admin");
        return Ok(rows);
    }
}
