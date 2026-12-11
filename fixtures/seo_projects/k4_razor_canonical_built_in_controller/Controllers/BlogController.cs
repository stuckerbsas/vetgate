using Microsoft.AspNetCore.Mvc;

namespace Contoso.Web.Controllers;

public class BlogController : Controller
{
    private readonly IPostRepository _posts;

    public BlogController(IPostRepository posts) => _posts = posts;

    public async Task<IActionResult> Post(string slug)
    {
        var post = await _posts.FindAsync(slug);
        if (post is null) return NotFound();
        ViewData["Title"] = post.Title;
        ViewData["Canonical"] = "http://localhost:5000/blog/" + post.Slug;
        return View(post);
    }
}
