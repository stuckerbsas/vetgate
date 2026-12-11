// FIXTURE-RULES: EXCEPTION_HANDLER_AFTER_ENDPOINTS, EMPTY_CATCH_BLOCK
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();

app.UseHttpsRedirection();
app.UseRouting();
app.MapControllers();
app.UseMiddleware<ApiErrorMiddleware>(); // EXPECT: EXCEPTION_HANDLER_AFTER_ENDPOINTS
app.UseMiddleware<RequestTimingMiddleware>(); // SAFE: not an error handler
app.UseExceptionHandler("/error"); // EXPECT: EXCEPTION_HANDLER_AFTER_ENDPOINTS
app.Run();

public class Startup
{
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        app.UseExceptionHandler("/error"); // SAFE: first in the pipeline
        app.UseRouting();
        app.UseEndpoints(e => e.MapControllers());
    }

    public void ConfigureLate(IApplicationBuilder app)
    {
        app.UseRouting();
        app.UseEndpoints(e => e.MapControllers());
        app.UseGlobalExceptionHandler(); // EXPECT: EXCEPTION_HANDLER_AFTER_ENDPOINTS
    }
}

public class Saver
{
    public void Save(Repo repo, Row row)
    {
        try { repo.Insert(row); }
        catch (Exception) { return; } // EXPECT: EMPTY_CATCH_BLOCK
    }

    public async Task Loop(CancellationToken ct)
    {
        try { await Task.Delay(1000, ct); }
        catch (OperationCanceledException) { return; } // SAFE: shutdown
    }
}

public class Parser
{
    public void OnText(string raw)
    {
        int n;
        try { n = int.Parse(raw); }
        catch (FormatException) { return; } // SAFE: malformed input dropped
        Use(n);
    }
}
