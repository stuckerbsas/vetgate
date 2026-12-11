// FIXTURE-RULES: SHARED_MUTABLE_STATE, CANCELLATION_NOT_FORWARDED, REQUEST_BODY_UNVALIDATED, ENV_READ_OUTSIDE_CONFIG, PLACEHOLDER_CHECK, CLIENT_PER_REQUEST, UNBOUNDED_QUERY, UNBOUNDED_CACHE, SEQUENTIAL_AWAITS, SYNC_HASH_IN_HANDLER
using System.Collections.Concurrent;

[ApiController]
[Route("api/cart")]
public class CartController : ControllerBase
{
    private static readonly Dictionary<string, List<int>> Carts = new(); // EXPECT: SHARED_MUTABLE_STATE
    private static readonly ConcurrentDictionary<string, int> Safe = new();
    private static readonly IReadOnlyDictionary<string, string> Names = new Dictionary<string, string> { ["AR"] = "Argentina" };
    private readonly AppDbContext _db;
    private readonly HttpClient _http;

    [HttpPost("{userId}")]
    public IActionResult Add(string userId, int itemId)
    {
        Carts[userId] = new List<int> { itemId }; // EXPECT: SHARED_MUTABLE_STATE
        Safe[userId] = itemId;
        return Ok();
    }

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        var page = await _db.Products.Take(20).ToListAsync(); // EXPECT: CANCELLATION_NOT_FORWARDED
        var ok = await _db.Products.Take(20).ToListAsync(ct);
        // the audit row must be written even if the client disconnects
        await _db.SaveChangesAsync();
        return Ok(page);
    }

    [HttpGet("all")]
    public async Task<ActionResult<List<Product>>> All() => await _db.Products.ToListAsync(); // EXPECT: UNBOUNDED_QUERY

    [HttpGet("paged")]
    public async Task<IActionResult> Paged(int page) => Ok(await _db.Products.OrderBy(p => p.Id).Skip(page * 20).Take(20).ToListAsync());

    [HttpGet("env")]
    public IActionResult Env() => Ok(Environment.GetEnvironmentVariable("STORAGE")); // EXPECT: ENV_READ_OUTSIDE_CONFIG

    [HttpGet("summary")]
    public async Task<IActionResult> Summary(CancellationToken ct)
    {
        var users = await _http.GetFromJsonAsync<int>("stats/users", ct); // EXPECT: SEQUENTIAL_AWAITS
        var orders = await _http.GetFromJsonAsync<int>("stats/orders", ct);
        var detail = await _http.GetFromJsonAsync<int>($"stats/{orders}", ct);
        return Ok(new { users, orders, detail });
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterDto dto)
    {
        var hash = BCrypt.Net.BCrypt.HashPassword(dto.Password, 12); // EXPECT: SYNC_HASH_IN_HANDLER
        await _users.CreateAsync(dto.Email, hash, CancellationToken.None);
        return Ok();
    }
}

public class CustomersController : Controller
{
    private readonly AppDbContext _db;

    [HttpPost]
    public async Task<IActionResult> Create(Customer customer)
    {
        _db.Customers.Add(customer); // EXPECT: REQUEST_BODY_UNVALIDATED
        await _db.SaveChangesAsync();
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> Edit(Customer customer)
    {
        if (!ModelState.IsValid) return View(customer);
        _db.Customers.Update(customer);
        await _db.SaveChangesAsync();
        return RedirectToAction("Index");
    }
}

public class PriceService
{
    private static readonly ConcurrentDictionary<string, decimal> PriceCache = new(); // EXPECT: UNBOUNDED_CACHE
    private static readonly ConcurrentDictionary<string, decimal> Bounded = new();

    public async Task<decimal> GetAsync(string sku)
    {
        if (PriceCache.TryGetValue(sku, out var p)) return p;
        p = await _api.FetchAsync(sku);
        PriceCache[sku] = p; // EXPECT: UNBOUNDED_CACHE
        if (Bounded.Count > 1000) Bounded.Clear();
        if (!Bounded.TryGetValue(sku, out _)) Bounded[sku] = p;
        return p;
    }

    public bool IsValidSku(string sku)
    {
        return true; // EXPECT: PLACEHOLDER_CHECK
    }

    public async Task MailAsync(string to)
    {
        var smtp = new SmtpClient("smtp.example.com"); // EXPECT: CLIENT_PER_REQUEST
        await smtp.SendMailAsync(new MailMessage("a@example.com", to));
    }
}

public sealed class AllowAllValidator
{
    public bool IsValid(string key) { return true; }
}
