// FIXTURE-RULES: ASYNC_NO_TRY_CATCH, EMPTY_CATCH_BLOCK
using System;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace VetGate.Fixtures;

// The host is visible (WebApplication.CreateBuilder below) and registers no global exception handler, so the HTTP
// handlers are reported. A tree without a host (a class library, a slice of an app) leaves them quiet (r1-err).
public static class Program
{
    public static void Main(string[] args) => WebApplication.CreateBuilder(args).Build().Run();
}

public sealed class QualityVariants
{
    private readonly HttpClient _http = new();

    // 1. SAFE: ordinary async method (not an entry point): its caller can handle the exception
    public async Task<string> FetchAsync(string url)
    {
        return await _http.GetStringAsync(url);
    }

    // 1b. LOW: event handler (nothing above it catches)
    private async void OnTick(object? sender, EventArgs e) // EXPECT: ASYNC_NO_TRY_CATCH
    {
        await _http.GetStringAsync("https://example.org/tick");
    }

    // 2. LOW: swallowed exception
    public void SwallowAll()
    {
        try
        {
            File.Delete("tmp.txt");
        }
        catch (Exception) // EXPECT: EMPTY_CATCH_BLOCK
        {
        }
    }

    // 3. LOW: bare catch, swallowed
    public void SwallowBare()
    {
        try { File.Delete("tmp2.txt"); }
        catch { } // EXPECT: EMPTY_CATCH_BLOCK
    }

    // 4. SAFE: async with try/catch
    public async Task<string?> SafeFetchAsync(string url)
    {
        try
        {
            return await _http.GetStringAsync(url);
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return null;
        }
    }

    // 5. SAFE: catch with an explaining comment (intentional ignore)
    public void IntentionalIgnore()
    {
        try { File.Delete("lock"); }
        catch (IOException)
        {
            // Best-effort cleanup: the lock file may already be gone.
        }
    }

    // 6. SAFE: async that throws explicitly (explicit boundary)
    public async Task GuardedAsync(string? id)
    {
        if (id is null) throw new ArgumentNullException(nameof(id));
        await Task.Delay(1);
    }
}

// ASYNC_NO_TRY_CATCH reports entry points only: controller actions, minimal-API handlers,
// hosted-service ExecuteAsync and event handlers.
public class OrdersController : AppControllerBase
{
    private readonly HttpClient _http = new();

    // 7. LOW: convention action on a project base controller (no [Http*] attribute)
    public async Task<string> List() // EXPECT: ASYNC_NO_TRY_CATCH
    {
        return await _http.GetStringAsync("https://example.org/orders");
    }

    // 7b. LOW: [Http*] action whose route template has a "{" before the method (no global handler in this project)
    [HttpPost("{id:guid}/cancel")] // EXPECT: ASYNC_NO_TRY_CATCH
    public async Task<string> Cancel(Guid id)
    {
        return await _http.GetStringAsync($"https://example.org/orders/{id}");
    }

    // 8. SAFE: [NonAction], private helper and an override (filter hook) are not actions
    [NonAction]
    public async Task<string> LoadAsync() => await Helper();

    [NonAction]
    public async Task<string> LoadBlockAsync()
    {
        return await Helper();
    }

    private async Task<string> Helper()
    {
        return await _http.GetStringAsync("https://example.org/h");
    }
}

public class Worker : BackgroundService
{
    // 9. LOW: hosted service entry point
    protected override async Task ExecuteAsync(CancellationToken ct) // EXPECT: ASYNC_NO_TRY_CATCH
    {
        await Task.Delay(1000, ct);
    }
}

public static class Endpoints
{
    public static void Register(WebApplication app, Button button)
    {
        // 10. LOW: minimal-API lambda handler and a method group handler
        app.MapGet("/a", async (HttpClient http) => // EXPECT: ASYNC_NO_TRY_CATCH
        {
            return await http.GetStringAsync("https://example.org/a");
        });
        app.MapPost("/b", HandleB);
        // 11. LOW: event subscription lambda
        button.Click += async (s, e) => // EXPECT: ASYNC_NO_TRY_CATCH
        {
            await Task.Delay(1);
        };
        // 12. SAFE: async lambda passed to an ordinary call
        Task.Run(async () =>
        {
            await Task.Delay(1);
        });
    }

    private static async Task<string> HandleB(HttpClient http) // EXPECT: ASYNC_NO_TRY_CATCH
    {
        return await http.GetStringAsync("https://example.org/b");
    }
}
