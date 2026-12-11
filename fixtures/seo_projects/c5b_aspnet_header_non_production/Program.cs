var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
var app = builder.Build();

if (!app.Environment.IsProduction())
{
    app.Use(async (context, next) =>
    {
        context.Response.Headers.Append("X-Robots-Tag", "noindex");
        await next();
    });
}
app.UseStaticFiles();
app.MapDefaultControllerRoute();
app.Run();
