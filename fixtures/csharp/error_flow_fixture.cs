// FIXTURE-RULES: FINALLY_OVERRIDES_EXCEPTION, CATCH_REPORTS_SUCCESS, TASK_EXCEPTION_UNOBSERVED, WORKER_LOOP_UNCAUGHT_EXCEPTION, CANCELLATION_CATCH_UNGUARDED, CATCH_ALL_AS_CLIENT_ERROR, EXCEPTION_WRAPPED_WITHOUT_INNER, RESOURCE_LEAK_ON_ERROR, UNHANDLED_MISSING_RECORD, ASYNC_VOID
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly HttpClient _http;
    private readonly IMailer _mail;
    private readonly ILogger<OrdersController> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public OrdersController(AppDbContext db, HttpClient http, IMailer mail, ILogger<OrdersController> logger)
    {
        _db = db; _http = http; _mail = mail; _logger = logger;
    }

    public async Task RunAsync(Batch b)
    {
        try
        {
            await _db.ProcessAsync(b);
        }
        finally
        {
            if (!b.Done) throw new InvalidOperationException("incomplete"); // EXPECT: FINALLY_OVERRIDES_EXCEPTION
        }
    }

    [HttpPost("subscribe")]
    public async Task<IActionResult> Subscribe(string email)
    {
        try
        {
            await _mail.AddAsync(email);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Subscribe failed");
            return Ok(); // EXPECT: CATCH_REPORTS_SUCCESS
        }
        return Ok();
    }

    [HttpPost("ping")]
    public async Task<bool> Ping(string email)
    {
        try
        {
            await _mail.PingAsync(email);
            return true;
        }
        catch (Exception ex) // SAFE: failure answered as false
        {
            _logger.LogWarning(ex, "Ping failed");
            return false;
        }
    }

    [HttpPost("welcome")]
    public IActionResult Welcome(string email)
    {
        _ = _mail.SendWelcomeAsync(email); // EXPECT: TASK_EXCEPTION_UNOBSERVED
        _ = SendSafeAsync(email); // SAFE: callee catches and logs
        return Accepted();
    }

    private async Task SendSafeAsync(string email)
    {
        try
        {
            await _mail.SendWelcomeAsync(email);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Welcome failed");
        }
    }

    [HttpGet("quotes")]
    public async Task<IActionResult> Quotes(CancellationToken ct)
    {
        try
        {
            return Ok(await _http.GetStringAsync("https://rates.example.com", ct));
        }
        catch (OperationCanceledException) // EXPECT: CANCELLATION_CATCH_UNGUARDED
        {
            return StatusCode(499);
        }
    }

    [HttpGet("quotes2")]
    public async Task<IActionResult> Quotes2(CancellationToken ct)
    {
        try
        {
            return Ok(await _http.GetStringAsync("https://rates.example.com", ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) // SAFE: guarded
        {
            return StatusCode(499);
        }
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id)
    {
        try
        {
            return Ok(await _db.Orders.SingleAsync(o => o.Id == id));
        }
        catch (Exception) // EXPECT: CATCH_ALL_AS_CLIENT_ERROR
        {
            return NotFound();
        }
    }

    [HttpGet("first/{id}")]
    public IActionResult First(int id)
    {
        var o = _db.Orders.First(x => x.Id == id); // EXPECT: UNHANDLED_MISSING_RECORD
        return Ok(o);
    }

    public async Task<int> CountAsync(string cs)
    {
        try
        {
            await using var conn = new SqlConnection(cs);
            return await conn.ExecuteScalarAsync<int>("SELECT 1");
        }
        catch (SqlException ex)
        {
            throw new DataAccessException("count failed: " + ex.Message); // EXPECT: EXCEPTION_WRAPPED_WITHOUT_INNER
        }
    }

    public async Task<int> CountSafeAsync(string cs)
    {
        try
        {
            await using var conn = new SqlConnection(cs);
            return await conn.ExecuteScalarAsync<int>("SELECT 1");
        }
        catch (SqlException ex)
        {
            throw new DataAccessException("count failed", ex); // SAFE: inner kept
        }
    }

    public async Task<string> TokenAsync()
    {
        await _gate.WaitAsync(); // EXPECT: RESOURCE_LEAK_ON_ERROR
        var t = await _http.GetStringAsync("https://auth.example.com");
        _gate.Release();
        return t;
    }

    public async Task<string> TokenSafeAsync()
    {
        await _gate.WaitAsync(); // SAFE: released in finally
        try
        {
            return await _http.GetStringAsync("https://auth.example.com");
        }
        finally
        {
            _gate.Release();
        }
    }

    private async void OnTick(object? sender, System.Timers.ElapsedEventArgs e) // EXPECT: ASYNC_VOID
    {
        await _mail.FlushAsync();
    }

    private async void OnTickSafe(object? sender, System.Timers.ElapsedEventArgs e) // SAFE: own try/catch
    {
        try
        {
            await _mail.FlushAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Tick failed");
        }
    }
}

public class OutboxWorker : BackgroundService
{
    private readonly IOutbox _outbox;
    public OutboxWorker(IOutbox outbox) { _outbox = outbox; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested) // EXPECT: WORKER_LOOP_UNCAUGHT_EXCEPTION
        {
            await _outbox.ProcessAsync(stoppingToken);
            await Task.Delay(5000, stoppingToken);
        }
    }
}
