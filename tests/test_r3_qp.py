"""r3-qp: request-path quality (calidad) and performance rules, problem + clean twin per kind (C#, Express, Laravel).

Each case: (pack, relative path, source, expected rule or None, focus). A problem case must report the rule on the line
marked `@BAD` (+-1); a clean twin must report none of the new rule ids.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.languages.html import analyze as html_analyze  # noqa: E402

NEW_RULES = {"SHARED_MUTABLE_STATE", "CANCELLATION_NOT_FORWARDED", "REQUEST_BODY_UNVALIDATED", "ENV_READ_OUTSIDE_CONFIG",
             "PLACEHOLDER_CHECK", "CLIENT_PER_REQUEST", "STREAM_PIPE_CRASH", "CALLBACK_CRASHES_PROCESS",
             "RESPONSE_WITHOUT_RETURN", "LOOSE_EQUALITY", "UNBOUNDED_QUERY", "UNBOUNDED_CACHE", "SEQUENTIAL_AWAITS",
             "SYNC_HASH_IN_HANDLER", "BLOCKING_CALL_IN_HANDLER", "STATIC_ASSETS_NO_CACHE", "RENDER_BLOCKING_SCRIPT",
             "IMG_NOT_LAZY"}
EXTENDED = {"HTTPCLIENT_PER_CALL", "PROCESS_EXIT_IN_HANDLER", "FIRE_AND_FORGET_TASK", "STRING_CONCAT_IN_LOOP",
            "QUERY_IN_LOOP", "LOOP_INVARIANT_WORK", "LINEAR_LOOKUP_IN_LOOP"}
ALL_FOCUSES = ["quality", "practices", "performance", "debug"]

CASES = [
    # ---- 1 shared mutable state
    ("csharp", "Controllers/CartController.cs", """
[ApiController]
public class CartController : ControllerBase
{
    private static readonly Dictionary<string, List<int>> Carts = new();
    [HttpPost]
    public IActionResult Add(string userId, int itemId)
    {
        Carts[userId] = new List<int> { itemId }; // @BAD
        return Ok();
    }
}""", "SHARED_MUTABLE_STATE"),
    ("csharp", "Services/Registry.cs", """
using System.Collections.Concurrent;
public class Registry
{
    private static readonly ConcurrentDictionary<string, int> Items = new();
    private static readonly object Gate = new();
    private static readonly Dictionary<string, int> Locked = new();
    public void Put(string k, int v) { Items[k] = v; lock (Gate) { Locked[k] = v; } }
}""", None),
    ("nodejs", "routes/profile.js", """
const router = require('express').Router();
let currentUser = null;
router.use((req, res, next) => {
  currentUser = req.user; // @BAD
  next();
});
module.exports = router;""", "SHARED_MUTABLE_STATE"),
    ("nodejs", "lib/db.js", """
let client;
async function getDb(req, res) {
  if (!client) { client = await connect(); }
  return client;
}
module.exports = { getDb };""", None),
    ("php", "app/Http/Middleware/SetTenant.php", """<?php
namespace App\\Http\\Middleware;
class SetTenant
{
    public function handle($request, \\Closure $next)
    {
        config(['app.tenant' => $request->header('X-Tenant')]); // @BAD
        return $next($request);
    }
}""", "SHARED_MUTABLE_STATE"),
    # ---- 2 resource per call
    ("nodejs", "routes/rates.js", """
const axios = require('axios');
const router = require('express').Router();
router.get('/rates', async (req, res) => {
  const api = axios.create({ baseURL: 'https://rates.example.com' }); // @BAD
  res.json((await api.get('/latest')).data);
});
module.exports = router;""", "HTTPCLIENT_PER_CALL"),
    ("nodejs", "routes/users.js", """
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const router = require('express').Router();
router.get('/users/:id', async (req, res) => {
  res.json(await prisma.user.findUnique({ where: { id: Number(req.params.id) } }));
});
module.exports = router;""", None),
    ("php", "app/Http/Controllers/RatesController.php", """<?php
namespace App\\Http\\Controllers;
use GuzzleHttp\\Client;
class RatesController extends Controller
{
    public function index()
    {
        $client = new Client(['base_uri' => 'https://rates.example.com']); // @BAD
        return response()->json(json_decode($client->get('/latest')->getBody(), true));
    }
}""", "HTTPCLIENT_PER_CALL"),
    ("csharp", "Services/Mailer.cs", """
public class Mailer
{
    public async Task SendAsync(string to)
    {
        var smtp = new SmtpClient("smtp.example.com"); // @BAD
        await smtp.SendMailAsync(new MailMessage("a@example.com", to));
    }
}""", "CLIENT_PER_REQUEST"),
    # ---- 3 cancellation
    ("csharp", "Controllers/ProductsController.cs", """
[ApiController]
public class ProductsController : ControllerBase
{
    private readonly AppDbContext _db;
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken cancellationToken)
    {
        var items = await _db.Products.Take(20).ToListAsync(); // @BAD
        return Ok(items);
    }
}""", "CANCELLATION_NOT_FORWARDED"),
    ("csharp", "Controllers/PaymentsController.cs", """
[ApiController]
public class PaymentsController : ControllerBase
{
    private readonly AppDbContext _db;
    [HttpPost]
    public async Task<IActionResult> Void(int id, CancellationToken ct)
    {
        var p = await _db.Payments.FindAsync(new object[] { id }, ct);
        // the void must be persisted even if the client disconnects
        await _db.SaveChangesAsync();
        await _db.SaveChangesAsync(CancellationToken.None);
        return NoContent();
    }
}""", None),
    # ---- 4 request data without validation
    ("nodejs", "routes/users.js", """
const router = require('express').Router();
const User = require('../models/user');
router.post('/users', async (req, res) => {
  const user = await User.create(req.body); // @BAD
  res.status(201).json(user);
});
module.exports = router;""", "REQUEST_BODY_UNVALIDATED"),
    ("nodejs", "routes/users2.js", """
const router = require('express').Router();
const User = require('../models/user');
router.post('/users', validate(createUser), async (req, res) => {
  res.status(201).json(await User.create(req.body));
});
router.post('/admins', async (req, res) => {
  const data = AdminSchema.parse(req.body);
  res.status(201).json(await User.create(data));
});
module.exports = router;""", None),
    ("php", "app/Http/Controllers/ProductController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Product;
use Illuminate\\Http\\Request;
class ProductController extends Controller
{
    public function store(Request $request)
    {
        return response()->json(Product::create($request->all()), 201); // @BAD
    }
}""", "REQUEST_BODY_UNVALIDATED"),
    ("php", "app/Http/Controllers/ProductController2.php", """<?php
namespace App\\Http\\Controllers;
use App\\Http\\Requests\\StoreProductRequest;
use App\\Models\\Product;
class ProductController2 extends Controller
{
    public function store(StoreProductRequest $request)
    {
        return response()->json(Product::create($request->all()), 201);
    }
}""", None),
    ("csharp", "Program.cs", """
var builder = WebApplication.CreateBuilder(args);
builder.Services.Configure<ApiBehaviorOptions>(o =>
{
    o.SuppressModelStateInvalidFilter = true; // @BAD
});
var app = builder.Build();
app.Run();""", "REQUEST_BODY_UNVALIDATED"),
    # ---- 5 process termination
    ("nodejs", "routes/files.js", """
const fs = require('fs');
const router = require('express').Router();
router.get('/report', (req, res) => {
  fs.createReadStream('/srv/report.pdf').pipe(res); // @BAD
});
module.exports = router;""", "STREAM_PIPE_CRASH"),
    ("nodejs", "routes/files2.js", """
const fs = require('fs');
const router = require('express').Router();
router.get('/report', (req, res) => {
  const s = fs.createReadStream('/srv/report.pdf');
  s.on('error', () => res.sendStatus(404));
  s.pipe(res);
});
module.exports = router;""", None),
    ("nodejs", "routes/upload.js", """
const fs = require('fs');
const router = require('express').Router();
router.post('/upload', (req, res) => {
  fs.writeFile('/tmp/x', req.body, (err) => {
    if (err) throw err; // @BAD
    res.sendStatus(201);
  });
});
module.exports = router;""", "CALLBACK_CRASHES_PROCESS"),
    ("csharp", "Controllers/AdminController.cs", """
[ApiController]
public class AdminController : ControllerBase
{
    [HttpPost]
    public IActionResult Reload(string path)
    {
        if (path is null) Environment.Exit(1); // @BAD
        return Ok();
    }
}""", "PROCESS_EXIT_IN_HANDLER"),
    ("php", "app/Http/Controllers/ImportController.php", """<?php
namespace App\\Http\\Controllers;
class ImportController extends Controller
{
    public function store($request)
    {
        if (!$request->hasFile('csv')) {
            exit('missing'); // @BAD
        }
        return response()->json(['ok' => true]);
    }
}""", "PROCESS_EXIT_IN_HANDLER"),
    # ---- 6 configuration read in the wrong place
    ("php", "app/Http/Controllers/PayController.php", """<?php
namespace App\\Http\\Controllers;
class PayController extends Controller
{
    public function checkout()
    {
        return view('checkout', ['key' => env('STRIPE_KEY')]); // @BAD
    }
}""", "ENV_READ_OUTSIDE_CONFIG"),
    ("php", "config/services.php", """<?php
return ['stripe' => ['key' => env('STRIPE_KEY')]];""", None),
    # ---- 7 unawaited work
    ("csharp", "Services/OrderService.cs", """
public class OrderService
{
    public async Task PlaceAsync(Order o)
    {
        await _db.SaveChangesAsync();
        _notifier.NotifyAsync(o.Id); // @BAD
    }
}""", "FIRE_AND_FORGET_TASK"),
    # ---- 9 placeholder
    ("csharp", "Services/LicenseValidator.cs", """
public class LicenseValidator
{
    public bool IsValid(string licenseKey)
    {
        return true; // @BAD
    }
}""", "PLACEHOLDER_CHECK"),
    ("nodejs", "test/fakes/fakeLicense.js", """
function isValid(key) {
  return true;
}
module.exports = { isValid };""", None),
    # ---- 13 early exit / loose comparison
    ("nodejs", "routes/items.js", """
const router = require('express').Router();
router.get('/items/:id', async (req, res) => {
  const item = await Item.findById(req.params.id);
  if (!item) {
    res.status(404).json({ error: 'not found' }); // @BAD
  }
  res.json(item);
});
module.exports = router;""", "RESPONSE_WITHOUT_RETURN"),
    ("nodejs", "routes/admin.js", """
const router = require('express').Router();
router.get('/admin', (req, res) => {
  if (req.query.admin == true) { // @BAD
    return res.json({ ok: 1 });
  }
  return res.status(403).end();
});
module.exports = router;""", "LOOSE_EQUALITY"),
    ("nodejs", "routes/items2.js", """
const router = require('express').Router();
router.get('/items/:id', async (req, res) => {
  const item = await Item.findById(req.params.id);
  if (!item) {
    return res.status(404).json({ error: 'not found' });
  }
  if (item.owner == null || req.query.full === 'true') return res.json(item);
  res.json({ id: item.id });
});
module.exports = router;""", None),
    # ---- performance 1 N+1
    ("php", "app/Http/Controllers/PostController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Post;
class PostController extends Controller
{
    public function index()
    {
        $posts = Post::latest()->take(20)->get();
        $out = [];
        foreach ($posts as $post) {
            $out[] = $post->author->name; // @BAD
        }
        return response()->json($out);
    }
}""", "QUERY_IN_LOOP"),
    ("php", "app/Http/Controllers/PostController2.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Post;
class PostController2 extends Controller
{
    public function index()
    {
        $posts = Post::with('author')->latest()->take(20)->get();
        $out = [];
        foreach ($posts as $post) {
            $out[] = $post->author->name . $post->created_at->format('Y');
        }
        return response()->json($out);
    }
}""", None),
    ("php", "resources/views/posts/index.blade.php", """
@foreach ($posts as $post)
    <li>{{ $post->title }} ({{ $post->comments()->count() }})</li> {{-- @BAD --}}
@endforeach""", "QUERY_IN_LOOP"),
    ("csharp", "Services/InvoiceService.cs", """
public class InvoiceService
{
    private readonly AppDbContext _db;
    public List<InvoiceDto> Build(List<int> ids)
    {
        return ids.Select(id => new InvoiceDto
        {
            Lines = _db.InvoiceLines.Where(l => l.InvoiceId == id).ToList() // @BAD
        }).ToList();
    }
}""", "QUERY_IN_LOOP"),
    ("nodejs", "routes/posts.js", """
const router = require('express').Router();
const User = require('../models/user');
const Post = require('../models/post');
router.get('/users', async (req, res) => {
  const users = await User.find().limit(20);
  res.json(await Promise.all(users.map(async (u) => ({
    posts: await Post.find({ author: u._id }), // @BAD
  }))));
});
module.exports = router;""", "QUERY_IN_LOOP"),
    # ---- performance 2 unbounded
    ("csharp", "Controllers/ProductsController.cs", """
[ApiController]
public class ProductsController : ControllerBase
{
    private readonly AppDbContext _db;
    [HttpGet]
    public async Task<ActionResult<List<Product>>> GetAll()
    {
        return await _db.Products.ToListAsync(); // @BAD
    }
}""", "UNBOUNDED_QUERY"),
    ("csharp", "Controllers/OrdersController.cs", """
[ApiController]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _db;
    [HttpGet]
    public async Task<IActionResult> List(int page)
    {
        var orders = await _db.Orders.Include(o => o.Customer).ToListAsync();
        var result = new List<object>();
        foreach (var o in orders) result.Add(new { o.Id, o.Customer.Name });
        return Ok(await _db.Orders.OrderBy(o => o.Id).Skip(page * 50).Take(50).ToListAsync());
    }
}""", None),
    ("nodejs", "routes/products.js", """
const router = require('express').Router();
const Product = require('../models/product');
router.get('/products', async (req, res) => {
  const products = await Product.find({}); // @BAD
  res.json(products);
});
module.exports = router;""", "UNBOUNDED_QUERY"),
    ("nodejs", "routes/products2.js", """
const router = require('express').Router();
const Product = require('../models/product');
router.get('/products', async (req, res) => {
  const products = await Product.find({}).sort({ _id: 1 }).skip(50).limit(50);
  res.json(products);
});
module.exports = router;""", None),
    ("php", "app/Http/Controllers/UserController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\User;
class UserController extends Controller
{
    public function index()
    {
        return response()->json(User::all()); // @BAD
    }
    public function page()
    {
        return response()->json(User::query()->orderBy('id')->paginate(50));
    }
}""", "UNBOUNDED_QUERY"),
    # ---- performance 3 blocking
    ("nodejs", "routes/auth.js", """
const bcrypt = require('bcrypt');
const router = require('express').Router();
router.post('/register', async (req, res) => {
  const hash = bcrypt.hashSync(req.body.password, 12); // @BAD
  res.json({ hash });
});
module.exports = router;""", "BLOCKING_CALL_IN_HANDLER"),
    ("nodejs", "scripts/seed.js", """
const bcrypt = require('bcrypt');
for (const u of require('./users.json')) { u.hash = bcrypt.hashSync(u.password, 10); }""", None),
    ("csharp", "Controllers/AccountController.cs", """
[ApiController]
public class AccountController : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Register(RegisterDto dto)
    {
        var hash = BCrypt.Net.BCrypt.HashPassword(dto.Password, 12); // @BAD
        await _users.CreateAsync(dto.Email, hash);
        return Ok();
    }
}""", "SYNC_HASH_IN_HANDLER"),
    ("php", "app/Http/Controllers/ExportController.php", """<?php
namespace App\\Http\\Controllers;
class ExportController extends Controller
{
    public function status(int $id)
    {
        while (!cache()->has("export:$id")) {
            sleep(1); // @BAD
        }
        return response()->json(cache()->get("export:$id"));
    }
}""", "BLOCKING_CALL_IN_HANDLER"),
    # ---- performance 4 loop invariant
    ("csharp", "Services/Exporter.cs", """
public class Exporter
{
    public IEnumerable<string> Serialize(IEnumerable<Order> orders)
    {
        foreach (var o in orders)
        {
            var options = new JsonSerializerOptions { WriteIndented = false }; // @BAD
            yield return JsonSerializer.Serialize(o, options);
        }
    }
}""", "LOOP_INVARIANT_WORK"),
    ("nodejs", "lib/format.js", """
function formatPrices(items) {
  return items.map((item) => {
    const fmt = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }); // @BAD
    return fmt.format(item.price);
  });
}
module.exports = { formatPrices };""", "LOOP_INVARIANT_WORK"),
    ("php", "app/Services/Scheduler.php", """<?php
namespace App\\Services;
class Scheduler
{
    public function localize(array $events): array
    {
        $out = [];
        foreach ($events as $e) {
            $tz = new \\DateTimeZone('UTC'); // @BAD
            $out[] = (new \\DateTime($e['at']))->setTimezone($tz)->format('c');
        }
        foreach ($events as $e) {
            $out[] = new \\DateTimeZone($e['tz']);
        }
        return $out;
    }
}""", "LOOP_INVARIANT_WORK"),
    # ---- performance 5 quadratic
    ("csharp", "Services/Matcher.cs", """
public class Matcher
{
    public List<Order> Unmatched(List<Order> orders, List<Payment> payments)
    {
        return orders.Where(o => !payments.Any(p => p.OrderId == o.Id)).ToList(); // @BAD
    }
}""", "LINEAR_LOOKUP_IN_LOOP"),
    ("nodejs", "lib/diff.js", """
function missing(expected, actual) {
  const out = [];
  for (const id of expected) {
    if (!actual.includes(id)) out.push(id); // @BAD
  }
  return out;
}
module.exports = { missing };""", "LINEAR_LOOKUP_IN_LOOP"),
    ("nodejs", "lib/roles.js", """
function admins(users, roles = ['admin', 'owner'], text) {
  const seen = new Set(users.map((u) => u.id));
  return users.filter((u) => roles.includes(u.role) && seen.has(u.id) && text.includes(u.name));
}
module.exports = { admins };""", None),
    # ---- performance 7 string building
    ("csharp", "Services/HtmlReport.cs", """
public class HtmlReport
{
    public string Rows(List<Line> lines)
    {
        string html = string.Empty;
        for (int i = 0; i < lines.Count; i++)
        {
            html = html + "<tr>" + lines[i].Name + "</tr>"; // @BAD
        }
        return html;
    }
}""", "STRING_CONCAT_IN_LOOP"),
    # ---- performance 8 sequential
    ("nodejs", "routes/dashboard.js", """
const router = require('express').Router();
router.get('/dashboard', async (req, res) => {
  const profile = await fetch(`${API}/profile/${req.user.id}`).then((r) => r.json()); // @BAD
  const orders = await fetch(`${API}/orders?user=${req.user.id}`).then((r) => r.json());
  res.json({ profile, orders });
});
module.exports = router;""", "SEQUENTIAL_AWAITS"),
    ("nodejs", "routes/order.js", """
const router = require('express').Router();
router.get('/orders/:id', async (req, res) => {
  const order = await fetch(`${API}/orders/${req.params.id}`).then((r) => r.json());
  const customer = await fetch(`${API}/customers/${order.customerId}`).then((r) => r.json());
  res.json({ order, customer });
});
module.exports = router;""", None),
    ("csharp", "Controllers/SummaryController.cs", """
[ApiController]
public class SummaryController : ControllerBase
{
    private readonly HttpClient _http;
    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        var users = await _http.GetFromJsonAsync<int>("stats/users", ct); // @BAD
        var orders = await _http.GetFromJsonAsync<int>("stats/orders", ct);
        return Ok(new { users, orders });
    }
}""", "SEQUENTIAL_AWAITS"),
    # ---- performance 9 unbounded cache
    ("nodejs", "lib/userCache.js", """
const cache = new Map();
async function getUser(id) {
  if (cache.has(id)) return cache.get(id);
  const user = await db.users.findById(id);
  cache.set(id, user); // @BAD
  return user;
}
module.exports = { getUser };""", "UNBOUNDED_CACHE"),
    ("nodejs", "lib/memo.js", """
const cache = new Map();
function memo(key, compute) {
  if (cache.has(key)) return cache.get(key);
  if (cache.size >= 1000) cache.delete(cache.keys().next().value);
  const v = compute();
  cache.set(key, v);
  return v;
}
module.exports = { memo };""", None),
    ("csharp", "Services/PriceService.cs", """
public class PriceService
{
    private static readonly ConcurrentDictionary<string, decimal> Cache = new();
    public async Task<decimal> GetAsync(string sku)
    {
        if (Cache.TryGetValue(sku, out var p)) return p;
        p = await _api.FetchAsync(sku);
        Cache[sku] = p; // @BAD
        return p;
    }
}""", "UNBOUNDED_CACHE"),
    # ---- performance 10 / 11 assets
    ("nodejs", "app.js", """
const express = require('express');
const app = express();
app.use(express.static('public')); // @BAD
app.listen(3000);""", "STATIC_ASSETS_NO_CACHE"),
    ("html", "views/index.html", """<!DOCTYPE html>
<html><head>
<title>x</title>
<script src="/js/vendor.js"></script> <!-- @BAD -->
<script src="/js/app.js" defer></script>
</head><body></body></html>""", "RENDER_BLOCKING_SCRIPT"),
    ("php", "resources/views/gallery.blade.php", """
@foreach ($photos as $photo)
    <img src="{{ $photo->url }}" alt="{{ $photo->caption }}"> {{-- @BAD --}}
    <img src="{{ $photo->thumb }}" alt="" loading="lazy">
@endforeach""", "IMG_NOT_LAZY"),
    # ---- r4 traps: lazy relation inside a collection callback (PHP)
    ("php", "app/Http/Controllers/FeedController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Post;
class FeedController extends Controller
{
    public function index()
    {
        $posts = Post::latest()->take(20)->get();
        return $posts->map(fn ($p) => $p->author->name); // @BAD
    }
}""", "QUERY_IN_LOOP"),
    ("php", "app/Http/Controllers/FeedController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Post;
class FeedController extends Controller
{
    public function index()
    {
        $posts = Post::latest()->take(20)->get();
        $posts->load('author');
        return $posts->map(fn ($p) => ['title' => $p->title, 'author' => $p->author->name]);
    }
    public function ids()
    {
        $posts = Post::latest()->take(20)->get();
        return $posts->map(function ($p) { return ['title' => $p->title, 'author' => $p->author_id]; });
    }
}""", None),
    # ---- r4 traps: whole table loaded, then filtered / taken in memory
    ("csharp", "Controllers/ProductsController.cs", """
[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private readonly AppDbContext _db;
    public ProductsController(AppDbContext db) { _db = db; }
    [HttpGet("cheap")]
    public async Task<IActionResult> Cheap(decimal max)
    {
        var all = await _db.Products.ToListAsync(); // @BAD
        var result = all.Where(p => p.Price < max).Take(20).ToList();
        return Ok(result);
    }
}""", "UNBOUNDED_QUERY"),
    ("csharp", "Controllers/ProductsController.cs", """
[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private readonly AppDbContext _db;
    public ProductsController(AppDbContext db) { _db = db; }
    [HttpGet("cheap")]
    public async Task<IActionResult> Cheap(decimal max)
    {
        var result = await _db.Products.Where(p => p.Price < max).Take(20).ToListAsync();
        return Ok(result);
    }
    [HttpGet("value")]
    public async Task<IActionResult> Value()
    {
        var all = await _db.Products.ToListAsync();
        decimal total = 0;
        foreach (var p in all) total += p.Price * p.Stock;
        return Ok(total);
    }
    [HttpGet("currency")]
    public async Task<IActionResult> Currency(string code)
    {
        var all = await _db.Currencies.ToListAsync();
        return Ok(all.FirstOrDefault(c => c.Code == code));
    }
}""", None),
    ("nodejs", "routes/products.js", """
const router = require('express').Router();
router.get('/cheap', async (req, res) => {
  const all = await Product.find({}); // @BAD
  res.json(all.filter(p => p.price < Number(req.query.max)).slice(0, 20));
});
module.exports = router;""", "UNBOUNDED_QUERY"),
    ("nodejs", "routes/products.js", """
const router = require('express').Router();
router.get('/cheap', async (req, res) => {
  const items = await Product.find({ price: { $lt: Number(req.query.max) } }).limit(20);
  res.json(items);
});
router.get('/total', async (req, res) => {
  const all = await Product.find({});
  let t = 0;
  for (const p of all) t += p.price;
  res.json({ t });
});
module.exports = router;""", None),
    ("php", "app/Http/Controllers/ProductController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Product;
class ProductController extends Controller
{
    public function cheap()
    {
        $all = Product::all(); // @BAD
        return $all->where('price', '<', 10)->take(20)->values();
    }
}""", "UNBOUNDED_QUERY"),
    ("php", "app/Http/Controllers/ProductController.php", """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Product;
class ProductController extends Controller
{
    public function cheap()
    {
        return response()->json(Product::where('price', '<', 10)->take(20)->get());
    }
    public function total()
    {
        $all = Product::all();
        return ['total' => $all->sum('price')];
    }
}""", None),
    # ---- r4 traps: DTO mapped field by field and stored, controller without automatic validation
    ("csharp", "Controllers/OrdersController.cs", """
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _db;
    public OrdersController(AppDbContext db) { _db = db; }
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateOrderDto dto)
    {
        var order = new Order { Customer = dto.Customer, Email = dto.Email };
        _db.Orders.Add(order); // @BAD
        await _db.SaveChangesAsync();
        return Ok(order.Id);
    }
}""", "REQUEST_BODY_UNVALIDATED"),
    ("csharp", "Controllers/OrdersController.cs", """
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _db;
    public OrdersController(AppDbContext db) { _db = db; }
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateOrderDto dto)
    {
        if (!ModelState.IsValid) return ValidationProblem(ModelState);
        var order = new Order { Customer = dto.Customer, Email = dto.Email };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync();
        return Ok(order.Id);
    }
}""", None),
    # ---- r4 traps: whole body to a verb-prefixed repository method
    ("nodejs", "routes/items.js", """
const router = require('express').Router();
const itemRepository = require('../repositories/itemRepository');
router.put('/:id', async (req, res) => {
  const updated = await itemRepository.updateById(req.params.id, req.body); // @BAD
  res.json(updated);
});
module.exports = router;""", "REQUEST_BODY_UNVALIDATED"),
    ("nodejs", "routes/items.js", """
const router = require('express').Router();
const itemRepository = require('../repositories/itemRepository');
router.put('/:id', async (req, res) => {
  const { name, price } = req.body;
  const updated = await itemRepository.updateById(req.params.id, { name, price });
  res.json(updated);
});
module.exports = router;""", None),
    # ---- r4 latent trap: an in-memory record store is not a cache
    ("nodejs", "repositories/itemRepository.js", """
const items = new Map([[1, { id: 1, name: 'a' }], [2, { id: 2, name: 'b' }]]);
async function findById(id) { return items.get(id); }
async function updateById(id, data) {
  const existing = items.get(id);
  if (!existing) return null;
  const updated = { ...existing, ...data };
  items.set(id, updated);
  return updated;
}
module.exports = { findById, updateById };""", None),
    ("nodejs", "lib/users.js", """
const users = new Map([[1, { id: 1 }]]);
function rename(id, name) {
  const u = users.get(id);
  if (!u) throw new Error('not found');
  users.set(id, { ...u, name });
}
module.exports = { rename };""", None),
    ("nodejs", "services/rates.js", """
const rates = new Map();
async function rateFor(code) {
  if (rates.has(code)) return rates.get(code);
  const r = await fetch('https://rates.example/' + code).then((x) => x.json());
  rates.set(code, r); // @BAD
  return r;
}
module.exports = { rateFor };""", "UNBOUNDED_CACHE"),
    # ---- r4 noise (real code): clean shapes the new rules must leave alone
    ("csharp", "Endpoints/TaskResultEndpoints.cs", """
public static class TaskResultEndpoints
{
    private static readonly ConcurrentDictionary<Guid, MismatchThrottle> _mismatchThrottles = new();
    private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> _locks = new();
    private static readonly ConcurrentDictionary<Guid, DateTime> _warnedAt = new();
    private static readonly ConcurrentDictionary<string, (bool Ok, DateTime CheckedAt)> PrefixCache = new();
    static void Warn(Guid machineId, ILogger log)
    {
        var throttle = _mismatchThrottles.GetOrAdd(machineId, _ => new MismatchThrottle());
        var sem = _locks.GetOrAdd(machineId, _ => new SemaphoreSlim(1, 1));
        if (_warnedAt.TryGetValue(machineId, out var last) && DateTime.UtcNow - last < TimeSpan.FromHours(1)) return;
        _warnedAt[machineId] = DateTime.UtcNow;
    }
    static bool Unique(string p, DateTime now)
    {
        if (PrefixCache.TryGetValue(p, out var e) && now - e.CheckedAt < PrefixCacheTtl) return e.Ok;
        var ok = Count(p) == 1;
        PrefixCache[p] = (ok, now);
        return ok;
    }
}""", None),
    ("csharp", "Services/ReportBuilder.cs", """
public class ReportBuilder
{
    private readonly Dictionary<string, Report> _cache = new();
    public Report Get(string key)
    {
        if (_cache.TryGetValue(key, out var r)) return r;
        r = Build(key);
        _cache[key] = r;
        return r;
    }
}""", None),
    ("csharp", "Endpoints/MachinesEndpoints.cs", """
public static class MachinesEndpoints
{
    private static readonly string[] SeverityRank = { "critical", "high", "medium", "low" };
    static async Task<IResult> List(AppDbContext db, Guid orgId, CancellationToken ct)
    {
        var failing = (await db.Results.Where(r => r.OrgId == orgId).Select(r => r.RunId).ToListAsync(ct)).ToHashSet();
        var acked = new HashSet<string>(Load() ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
        var machines = await db.Machines.Where(m => m.OrgId == orgId).ToListAsync(ct);
        var threats = await db.Threats.Where(t => t.OrgId == orgId).ToListAsync(ct);
        var bad = machines.Where(m => failing.Contains(m.RunId) && !acked.Contains(m.Name)).ToList();
        var worst = SeverityRank.FirstOrDefault(s => threats.Any(t => t.Severity == s));
        var seen = new List<string>();
        foreach (var m in machines)
        {
            if (seen.Any(x => x == m.Name)) continue;
            seen.Add(m.Name);
        }
        return Results.Ok(new { bad, worst, seen });
    }
    static void Other()
    {
        var failing = new List<long>();
    }
}""", None),
    ("csharp", "Services/StageRunner.cs", """
public class StageRunner
{
    public async Task RunAsync(Guid scanId, CancellationToken ct)
    {
        using var stageCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stageCts.CancelAfter(TimeSpan.FromMinutes(5));
        var rows = await _db.Stages.Where(s => s.ScanId == scanId).ToListAsync();
        await _pipeline.RunAsync(rows, stageCts.Token);
        await _db.SaveChangesAsync();
    }
    public async Task<IResult> DeleteAsync(Guid id, CancellationToken ct)
    {
        var row = await _db.Settings.FirstOrDefaultAsync(s => s.Id == id, ct);
        if (row is null) return Results.NotFound();
        row.DeletedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        return Results.NoContent();
    }
}""", None),
    ("csharp", "Services/Notifier.cs", """
public class Notifier
{
    public async Task NotifyAsync(string to, string body)
    {
        try
        {
            using var smtp = new SmtpClient(_host, _port);
            await smtp.SendMailAsync(new MailMessage("noreply@example.com", to, "Alert", body));
        }
        catch (Exception ex)
        {
            _ = _actlog.LogAsync("WARN", "notify", "send.failed", ex.Message);
        }
    }
}""", None),
    ("csharp", "tests/Api.Tests/SourceGuardTests.cs", """
public class SourceGuardTests
{
    private static readonly Dictionary<string, string> _sourceCache = new();
    private static string Source(string file)
    {
        if (_sourceCache.TryGetValue(file, out var s)) return s;
        s = File.ReadAllText(file);
        _sourceCache[file] = s;
        return s;
    }
    [Fact]
    public async Task Roundtrip()
    {
        var a = await _client.GetStringAsync("/v2/a");
        var b = await _client.GetStringAsync("/v2/b");
        Assert.NotEqual(a, b);
    }
}""", None),    ("html", "views/layout.html", """<!DOCTYPE html>
<html><head>
<title>x</title>
<!--[if lt IE 9]><script src="/vendor/html5shiv.js"><![endif]-->
<script src="/js/app.js" defer></script>
</head><body></body></html>""", None),
    ("nodejs", "server.js", """
const express = require('express');
const app = express();
app.use('/.well-known', express.static('.well-known'));
app.use(express.static('public', { maxAge: '1y', immutable: true }));
app.listen(3000);""", None),
]


def _scan(pack, rel, src):
    path = Path(rel)
    data = src.lstrip("\n").encode()
    if pack == "html":
        findings, _ = html_analyze(path, data, ALL_FOCUSES + ["security"], {})
    else:
        findings, _ = languages.get(pack).analyze(path, data, ALL_FOCUSES, {})
    return findings


class R3QpTests(unittest.TestCase):
    def test_cases(self):
        failures = []
        for pack, rel, src, rule, *_ in CASES:
            findings = _scan(pack, rel, src)
            if rule is None:
                bad = [(f["rule"], f["line"]) for f in findings if f["rule"] in NEW_RULES | EXTENDED]
                if bad:
                    failures.append(f"clean {rel}: {bad}")
                continue
            line = next(i + 1 for i, ln in enumerate(src.lstrip("\n").splitlines()) if "@BAD" in ln)
            hits = [f for f in findings if f["rule"] == rule and abs(f["line"] - line) <= 1]
            if not hits:
                failures.append(f"missed {rule} in {rel}:{line}; got {[(f['rule'], f['line']) for f in findings]}")
        self.assertEqual(failures, [])

    def test_new_findings_are_low_and_carry_why_fields(self):
        for pack, rel, src, rule, *_ in CASES:
            for f in _scan(pack, rel, src):
                if f["rule"] in NEW_RULES:
                    self.assertEqual(f["severity"], "low", f)
                    self.assertTrue(f["source"] and f["guard"] and f["sink"] and f["reason"], f)
                    self.assertRegex(f["module"], r"-(?:quality|practices|performance)$", f)

    def test_rule_names_stay_in_their_area(self):
        """New ids must not borrow another area's vocabulary (payments, error handling, SEO, security extras)."""
        other = re.compile(r"PRICE|PAY|WEBHOOK|COUPON|MONEY|IDEMPOT|CHARGE|REFUND|BALANCE|CURRENCY|BILLING|DISCOUNT|"
                           r"QUANTITY|PAID_|CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED|SEO|"
                           r"ROBOTS|SITEMAP|META_|OG_|FAVICON|TITLE|DESCRIPTION|CANONICAL|VIEWPORT|LLMS|H1|HREFLANG|LANG|"
                           r"SECURITY_BYPASS|STUB|SECRET|CREDENTIAL|TLS|CERT|SENSITIVE|EVAL")
        self.assertEqual([r for r in NEW_RULES if other.search(r)], [])

    def test_table_like_switch_is_not_complex(self):
        arms = "\n".join(f'        S.V{i} => "v{i}",' for i in range(20))
        src = f"class M {{ static string L(S s) => s switch\n    {{\n{arms}\n        _ => \"?\",\n    }}; }}"
        findings = _scan("csharp", "M.cs", src)
        self.assertEqual([f for f in findings if f["rule"] == "HIGH_COMPLEXITY"], [])
        cases = "\n".join(f"    case {i}: return 'v{i}';" for i in range(20))
        js = f"function label(c) {{\n  switch (c) {{\n{cases}\n    default: return '?';\n  }}\n}}\nmodule.exports = {{ label }};"
        self.assertEqual([f for f in _scan("nodejs", "l.js", js) if f["rule"] == "HIGH_COMPLEXITY"], [])

    def test_problem_under_a_tests_dir_still_fires(self):
        """Only mock builders / fakes are skipped in test paths; a real handler under tests/ is still checked."""
        for pack, rel, src, rule, *_ in CASES:
            if rule in {"UNBOUNDED_QUERY", "REQUEST_BODY_UNVALIDATED"} and pack in {"csharp", "nodejs"}:
                found = {f["rule"] for f in _scan(pack, "tests/api/" + rel, src)}
                self.assertIn(rule, found, rel)

    def test_constant_predicate_in_loop_is_not_a_lookup(self):
        src = """class C { void M(List<Item> items, List<Row> rows) {
  foreach (var it in items) {
    var bad = rows.Any(r => r.Status == "fail");
    var hit = rows.Any(r => r.Id == it.Id);
  }
} }"""
        lines = [f["line"] for f in _scan("csharp", "C.cs", src) if f["rule"] == "LINEAR_LOOKUP_IN_LOOP"]
        self.assertEqual(lines, [4])

    def test_ejs_gets_only_asset_checks(self):
        src = b'<html><head><script src="/a.js"></script></head><body><img src="x.png"></body></html>'
        findings, _ = html_analyze(Path("v.ejs"), src, ["security", "practices", "performance"], {})
        self.assertEqual({f["rule"] for f in findings}, {"RENDER_BLOCKING_SCRIPT"})


if __name__ == "__main__":
    unittest.main()
