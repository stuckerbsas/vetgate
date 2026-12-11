using Microsoft.AspNetCore.Mvc;
using static Shop.Infrastructure.FileTools;

namespace Shop.Controllers;

[ApiController]
public class FilesController : ControllerBase
{
    [HttpGet("files/read")]
    public IActionResult Read([FromQuery] string name)
    {
        var text = LoadUserFile("readme.txt");
        return Ok(text);
    }
}
