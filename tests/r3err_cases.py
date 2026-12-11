"""r3-err own corpus, written from the abstract errores spec only (15 problem kinds + clean traps).

Each case is a tiny project. A problem case marks its defect line with the token «BUG» (stripped before writing);
it is caught when an errores-area rule (CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED) fires
in that file within +-3 lines. A clean case is a false alarm when any errores-area rule fires anywhere.
"""
import re

AREA = re.compile(r"CATCH|ERROR|EXCEPTION|ASYNC|SWALLOW|THROW|PROMISE|REJECT|UNHANDLED")
MARK = "«BUG»"

EXPRESS4 = '{"name": "api", "dependencies": {"express": "^4.18.2", "pg": "^8.11.0"}}\n'
EXPRESS5 = '{"name": "api", "dependencies": {"express": "^5.0.1", "pg": "^8.11.0"}}\n'

CS_PROGRAM_HANDLED = """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddProblemDetails();
var app = builder.Build();
app.UseExceptionHandler();
app.MapControllers();
app.Run();
"""

CASES = []


def case(cid, kind, files, problem=True):
    CASES.append({"id": cid, "kind": kind, "files": files, "problem": problem})


# ---------------------------------------------------------------- 1. exception details to the client
case("cs01-tostring", 1, {"Controllers/OrdersController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _orders;
    public OrdersController(IOrderService orders) { _orders = orders; }

    [HttpPost]
    public async Task<IActionResult> Create(OrderDto dto)
    {
        try
        {
            var id = await _orders.CreateAsync(dto);
            return Ok(new { id });
        }
        catch (Exception ex)
        {
            return StatusCode(500, ex.ToString());«BUG»
        }
    }
}
"""})
case("cs01-problem-stack", 1, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseExceptionHandler();
app.MapGet("/reports/{id}", async (int id, ReportService svc) =>
{
    try
    {
        return Results.Ok(await svc.BuildAsync(id));
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.StackTrace, statusCode: 500);«BUG»
    }
});
app.Run();
"""})
case("cs01-db-message", 1, {"Controllers/CustomersController.cs": """using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
[ApiController]
[Route("api/customers")]
public class CustomersController : ControllerBase
{
    private readonly AppDbContext _db;
    public CustomersController(AppDbContext db) { _db = db; }

    [HttpPut("{id}")]
    public async Task<IActionResult> Update(int id, Customer c)
    {
        _db.Update(c);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException ex)
        {
            return StatusCode(500, new { error = ex.InnerException?.Message });«BUG»
        }
        return NoContent();
    }
}
"""})
case("node01-stack", 1, {"package.json": EXPRESS5, "app.js": """const express = require('express');
const routes = require('./routes');
const app = express();
app.use(express.json());
app.use('/api', routes);
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ message: err.message, stack: err.stack });«BUG»
});
module.exports = app;
"""})
case("node01-route-tostring", 1, {"package.json": EXPRESS5, "routes/users.js": """const express = require('express');
const db = require('../db');
const router = express.Router();

router.get('/:id', async (req, res) => {
  try {
    const { rows } = await db.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
    res.json(rows[0]);
  } catch (err) {
    res.status(500).send(err.toString());«BUG»
  }
});

module.exports = router;
"""})
case("php01-trace", 1, {"app/Http/Controllers/InvoiceController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Invoice;
use Illuminate\\Http\\Request;

class InvoiceController extends Controller
{
    public function store(Request $request)
    {
        try {
            $invoice = Invoice::create($request->validated());
            return response()->json($invoice, 201);
        } catch (\\Exception $e) {
            return response()->json(['error' => $e->getMessage(), 'trace' => $e->getTraceAsString()], 500);«BUG»
        }
    }
}
"""})
case("php01-query-message", 1, {"app/Http/Controllers/ProductController.php": """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Database\\QueryException;
use Illuminate\\Support\\Facades\\DB;

class ProductController extends Controller
{
    public function destroy(int $id)
    {
        try {
            DB::table('products')->where('id', $id)->delete();
        } catch (QueryException $e) {
            return response()->json(['message' => $e->getMessage()], 500);«BUG»
        }
        return response()->noContent();
    }
}
"""})
case("cs01-clean-problemdetails", 1, {"Controllers/OrdersController.cs": """using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _orders;
    private readonly ILogger<OrdersController> _logger;
    public OrdersController(IOrderService orders, ILogger<OrdersController> logger) { _orders = orders; _logger = logger; }

    [HttpPost]
    public async Task<IActionResult> Create(OrderDto dto)
    {
        try
        {
            var id = await _orders.CreateAsync(dto);
            return Ok(new { id });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Order creation failed");
            return Problem(title: "An unexpected error occurred.", statusCode: 500,
                extensions: new Dictionary<string, object?> { ["traceId"] = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}
"""}, problem=False)
case("node01-clean-devonly", 1, {"package.json": EXPRESS5, "app.js": """const express = require('express');
const routes = require('./routes');
const logger = require('./logger');
const app = express();
app.use('/api', routes);
app.use((err, req, res, next) => {
  logger.error({ err, reqId: req.id }, 'unhandled error');
  const body = { error: 'Internal Server Error', requestId: req.id };
  if (process.env.NODE_ENV === 'development') {
    body.detail = err.message;
    body.stack = err.stack;
  }
  res.status(500).json(body);
});
module.exports = app;
"""}, problem=False)
case("php01-clean-debugflag", 1, {"app/Http/Controllers/InvoiceController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Invoice;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;

class InvoiceController extends Controller
{
    public function store(Request $request)
    {
        try {
            $invoice = Invoice::create($request->validated());
            return response()->json($invoice, 201);
        } catch (\\Throwable $e) {
            Log::error('Invoice store failed', ['exception' => $e]);
            $body = ['message' => 'Server error'];
            if (config('app.debug')) {
                $body['debug'] = $e->getMessage();
            }
            return response()->json($body, 500);
        }
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 2. debug / developer mode in production
case("cs02-devpage-unguarded", 2, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseDeveloperExceptionPage();«BUG»
app.UseHttpsRedirection();
app.MapControllers();
app.Run();
"""})
case("cs02-startup-devpage", 2, {"Startup.cs": """public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers();
    }

    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        app.UseDeveloperExceptionPage();«BUG»
        app.UseRouting();
        app.UseEndpoints(e => e.MapControllers());
    }
}
"""})
case("cs02-detailed-errors", 2, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseSetting(WebHostDefaults.DetailedErrorsKey, "true");«BUG»
builder.Services.AddRazorPages();
var app = builder.Build();
app.UseExceptionHandler("/Error");
app.MapRazorPages();
app.Run();
"""})
case("php02-debug-true", 2, {"config/app.php": """<?php

return [
    'name' => env('APP_NAME', 'Laravel'),
    'env' => env('APP_ENV', 'production'),
    'debug' => true,«BUG»
    'url' => env('APP_URL', 'http://localhost'),
];
"""})
case("php02-debug-default-true", 2, {"config/app.php": """<?php

return [
    'name' => env('APP_NAME', 'Shop'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', true),«BUG»
    'url' => env('APP_URL', 'http://localhost'),
];
"""})
case("php02-display-errors", 2, {"public/index.php": """<?php

ini_set('display_errors', '1');«BUG»
error_reporting(E_ALL);

require __DIR__.'/../vendor/autoload.php';
$app = require_once __DIR__.'/../bootstrap/app.php';
$app->handleRequest(Illuminate\\Http\\Request::capture());
"""})
case("node02-errorhandler-pkg", 2, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const errorhandler = require('errorhandler');
const routes = require('./routes');
const app = express();
app.use('/api', routes);
app.use(errorhandler());«BUG»
app.listen(3000);
"""})
case("cs02-clean-env", 2, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/error");
    app.UseHsts();
}
app.MapControllers();
app.Run();
"""}, problem=False)
case("php02-clean-env", 2, {"config/app.php": """<?php

return [
    'name' => env('APP_NAME', 'Laravel'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
];
"""}, problem=False)
case("node02-clean-errorhandler-dev", 2, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const errorhandler = require('errorhandler');
const routes = require('./routes');
const app = express();
app.use('/api', routes);
if (process.env.NODE_ENV === 'development') {
  app.use(errorhandler());
}
app.listen(3000);
"""}, problem=False)

# ---------------------------------------------------------------- 3. async failure never reaches a handler
case("node03-express4-route", 3, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const users = require('./routes/users');
const app = express();
app.use('/users', users);
app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }));
app.listen(3000);
""", "routes/users.js": """const express = require('express');
const User = require('../models/user');
const router = express.Router();

router.get('/:id', async (req, res) => {«BUG»
  const user = await User.findById(req.params.id);
  res.json(user);
});

module.exports = router;
"""})
case("node03-express4-controller", 3, {"package.json": EXPRESS4, "controllers/orders.js": """const Order = require('../models/order');

exports.create = async (req, res) => {«BUG»
  const order = await Order.create(req.body);
  res.status(201).json(order);
};
""", "routes.js": """const router = require('express').Router();
const orders = require('./controllers/orders');
router.post('/orders', orders.create);
module.exports = router;
"""})
case("cs03-no-handler", 3, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>();
var app = builder.Build();
app.MapGet("/orders/{id}", async (int id, AppDbContext db) =>«BUG»
{
    var order = await db.Orders.SingleAsync(o => o.Id == id);
    return Results.Ok(order);
});
app.Run();
"""})
case("node03-clean-express5", 3, {"package.json": EXPRESS5, "routes/users.js": """const express = require('express');
const User = require('../models/user');
const router = express.Router();

router.get('/:id', async (req, res) => {
  const user = await User.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json(user);
});

module.exports = router;
"""}, problem=False)
case("node03-clean-async-errors", 3, {"package.json": '{"dependencies": {"express": "^4.19.0", "express-async-errors": "^3.1.1"}}\n',
                                      "app.js": """require('express-async-errors');
const express = require('express');
const users = require('./routes/users');
const app = express();
app.use('/users', users);
app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }));
app.listen(3000);
""", "routes/users.js": """const express = require('express');
const User = require('../models/user');
const router = express.Router();

router.get('/:id', async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json(user);
});

module.exports = router;
"""}, problem=False)
case("node03-clean-wrapper", 3, {"package.json": EXPRESS4, "routes/users.js": """const express = require('express');
const asyncHandler = require('express-async-handler');
const User = require('../models/user');
const router = express.Router();

router.get('/:id', asyncHandler(async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json(user);
}));

module.exports = router;
"""}, problem=False)
case("cs03-clean-global", 3, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>();
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();
var app = builder.Build();
app.UseExceptionHandler();
app.MapGet("/orders/{id}", async (int id, AppDbContext db) =>
{
    var order = await db.Orders.FindAsync(id);
    return order is null ? Results.NotFound() : Results.Ok(order);
});
app.Run();
"""}, problem=False)

# ---------------------------------------------------------------- 4. error handler registered wrongly
case("node04-arity", 4, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const api = require('./api');
const app = express();
app.use('/api', api);
app.use((err, req, res) => {«BUG»
  res.status(500).json({ error: 'Something went wrong' });
});
app.listen(3000);
"""})
case("node04-before-routes", 4, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const api = require('./api');
const app = express();
app.use(express.json());
app.use(function (err, req, res, next) {«BUG»
  res.status(500).json({ error: 'Something went wrong' });
});
app.use('/api', api);
app.listen(3000);
"""})
case("cs04-after-endpoints", 4, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseRouting();
app.UseAuthorization();
app.UseEndpoints(endpoints => endpoints.MapControllers());
app.UseExceptionHandler("/error");«BUG»
app.Run();
"""})
case("cs04-middleware-after-map", 4, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.UseMiddleware<ErrorHandlingMiddleware>();«BUG»
app.Run();
"""})
case("node04-clean-helper-last", 4, {"package.json": EXPRESS4, "app.js": """const express = require('express');
const api = require('./api');
const { registerErrorHandlers } = require('./errors');
const app = express();
app.use((req, res, next) => { req.start = Date.now(); next(); });
app.use('/api', api);
registerErrorHandlers(app);
app.listen(3000);
""", "errors.js": """function notFound(req, res, next) {
  res.status(404).json({ error: 'Not found' });
}

function errorHandler(err, req, res, _next) {
  req.log.error(err);
  res.status(err.status || 500).json({ error: 'Internal error' });
}

function registerErrorHandlers(app) {
  app.use(notFound);
  app.use(errorHandler);
}

module.exports = { registerErrorHandlers };
"""}, problem=False)
case("cs04-clean-order", 4, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseMiddleware<ErrorHandlingMiddleware>();
app.UseRouting();
app.UseAuthorization();
app.MapControllers();
app.Run();
"""}, problem=False)

# ---------------------------------------------------------------- 5. caught error swallowed
case("cs05-empty", 5, {"Services/StockService.cs": """public class StockService
{
    private readonly AppDbContext _db;
    public StockService(AppDbContext db) { _db = db; }

    public async Task ReserveAsync(int productId, int qty)
    {
        try
        {
            var p = await _db.Products.FindAsync(productId);
            p!.Reserved += qty;
            await _db.SaveChangesAsync();
        }
        catch (Exception)
        {
        }«BUG»
    }
}
"""})
case("node05-hang", 5, {"package.json": EXPRESS5, "routes/orders.js": """const router = require('express').Router();
const Order = require('../models/order');

router.post('/', async (req, res) => {
  try {
    const order = await Order.create(req.body);
    res.status(201).json(order);
  } catch (err) {
    console.log(err);«BUG»
  }
});

module.exports = router;
"""})
case("node05-promise-noop", 5, {"package.json": EXPRESS5, "routes/audit.js": """const router = require('express').Router();
const audit = require('../services/audit');

router.post('/events', (req, res) => {
  audit.record(req.body).catch(() => {});«BUG»
  res.sendStatus(202);
});

module.exports = router;
"""})
case("php05-empty", 5, {"app/Http/Controllers/ProfileController.php": """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;

class ProfileController extends Controller
{
    public function update(Request $request)
    {
        try {
            $request->user()->update($request->only('name', 'email'));
        } catch (\\Exception $e) {
        }«BUG»
        return back();
    }
}
"""})
case("cs05-clean-rethrow", 5, {"Services/StockService.cs": """public class StockService
{
    private readonly AppDbContext _db;
    private readonly ILogger<StockService> _logger;
    public StockService(AppDbContext db, ILogger<StockService> logger) { _db = db; _logger = logger; }

    public async Task ReserveAsync(int productId, int qty)
    {
        try
        {
            var p = await _db.Products.FindAsync(productId);
            p!.Reserved += qty;
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateConcurrencyException ex)
        {
            _logger.LogWarning(ex, "Concurrency conflict reserving {ProductId}", productId);
            throw;
        }
    }
}
"""}, problem=False)
case("node05-clean-next", 5, {"package.json": EXPRESS4, "routes/orders.js": """const router = require('express').Router();
const Order = require('../models/order');

router.post('/', async (req, res, next) => {
  try {
    const order = await Order.create(req.body);
    res.status(201).json(order);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
"""}, problem=False)
case("node05-clean-reason", 5, {"services/cache.js": """const redis = require('./redis');

async function warmCache(keys) {
  try {
    await redis.mget(keys);
  } catch (err) {
    // best-effort warm-up: the cache is optional and a miss falls back to the database
  }
}

module.exports = { warmCache };
"""}, problem=False)
case("php05-clean-log-respond", 5, {"app/Http/Controllers/ProfileController.php": """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;

class ProfileController extends Controller
{
    public function update(Request $request)
    {
        try {
            $request->user()->update($request->only('name', 'email'));
        } catch (\\Throwable $e) {
            Log::error('Profile update failed', ['exception' => $e]);
            return back()->withErrors(['profile' => 'Could not save your profile.']);
        }
        return back();
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 6. fire-and-forget
case("node06-unawaited", 6, {"routes/signup.js": """const router = require('express').Router();
const User = require('../models/user');
const mailer = require('../mailer');

async function sendWelcomeEmail(user) {
  await mailer.send({ to: user.email, template: 'welcome' });
}

router.post('/signup', async (req, res) => {
  const user = await User.create(req.body);
  sendWelcomeEmail(user);«BUG»
  res.status(201).json({ id: user.id });
});

module.exports = router;
"""})
case("node06-then-no-catch", 6, {"services/sync.js": """const db = require('../db');
const cache = require('../cache');

function refreshPrices() {
  db.query('SELECT id, price FROM products').then((r) => cache.set('prices', r.rows));«BUG»
}

module.exports = { refreshPrices };
"""})
case("cs06-async-void", 6, {"Services/NotificationService.cs": """public class NotificationService
{
    private readonly IEmailSender _email;
    public NotificationService(IEmailSender email) { _email = email; }

    public async void NotifyShipped(Order order)«BUG»
    {
        await _email.SendAsync(order.CustomerEmail, "Your order shipped");
    }
}
"""})
case("cs06-discard", 6, {"Controllers/SignupController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/signup")]
public class SignupController : ControllerBase
{
    private readonly IUserService _users;
    private readonly IEmailSender _email;
    public SignupController(IUserService users, IEmailSender email) { _users = users; _email = email; }

    [HttpPost]
    public async Task<IActionResult> Post(SignupDto dto)
    {
        var user = await _users.CreateAsync(dto);
        _ = _email.SendWelcomeAsync(user.Email);«BUG»
        return Ok(new { user.Id });
    }
}
"""})
case("cs06-task-run", 6, {"Controllers/ReportsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private readonly IReportBuilder _builder;
    public ReportsController(IReportBuilder builder) { _builder = builder; }

    [HttpPost("{id}/rebuild")]
    public IActionResult Rebuild(int id)
    {
        Task.Run(() => _builder.RebuildAsync(id));«BUG»
        return Accepted();
    }
}
"""})
case("node06-clean-catch", 6, {"routes/signup.js": """const router = require('express').Router();
const User = require('../models/user');
const mailer = require('../mailer');
const logger = require('../logger');

async function sendWelcomeEmail(user) {
  await mailer.send({ to: user.email, template: 'welcome' });
}

router.post('/signup', async (req, res) => {
  const user = await User.create(req.body);
  sendWelcomeEmail(user).catch((err) => logger.error({ err }, 'welcome email failed'));
  for (const tag of req.body.tags || []) {
    await User.addTag(user.id, tag);
  }
  res.status(201).json({ id: user.id });
});

module.exports = router;
"""}, problem=False)
case("cs06-clean-event", 6, {"Services/TimerJob.cs": """public class TimerJob
{
    private readonly ILogger<TimerJob> _logger;
    private readonly ICleanup _cleanup;
    public TimerJob(ILogger<TimerJob> logger, ICleanup cleanup) { _logger = logger; _cleanup = cleanup; }

    private async void OnElapsed(object? sender, System.Timers.ElapsedEventArgs e)
    {
        try
        {
            await _cleanup.RunAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Cleanup tick failed");
        }
    }
}
"""}, problem=False)
case("cs06-clean-taskrun-catch", 6, {"Controllers/ReportsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private readonly IBackgroundTaskQueue _queue;
    public ReportsController(IBackgroundTaskQueue queue) { _queue = queue; }

    [HttpPost("{id}/rebuild")]
    public async Task<IActionResult> Rebuild(int id)
    {
        await _queue.QueueBackgroundWorkItemAsync(async ct => await RebuildCore(id, ct));
        return Accepted();
    }

    private static Task RebuildCore(int id, CancellationToken ct) => Task.CompletedTask;
}
"""}, problem=False)

# ---------------------------------------------------------------- 7. rethrow destroys the trace
case("cs07-throw-ex", 7, {"Services/PaymentGateway.cs": """public class PaymentGateway
{
    private readonly HttpClient _http;
    private readonly ILogger<PaymentGateway> _logger;
    public PaymentGateway(HttpClient http, ILogger<PaymentGateway> logger) { _http = http; _logger = logger; }

    public async Task<string> AuthorizeAsync(decimal amount)
    {
        try
        {
            var r = await _http.PostAsJsonAsync("/authorize", new { amount });
            return await r.Content.ReadAsStringAsync();
        }
        catch (HttpRequestException ex)
        {
            _logger.LogError(ex, "Authorize failed");
            throw ex;«BUG»
        }
    }
}
"""})
case("cs07-wrap-no-inner", 7, {"Data/OrderRepository.cs": """using Microsoft.Data.SqlClient;
public class OrderRepository
{
    private readonly string _cs;
    public OrderRepository(string cs) { _cs = cs; }

    public async Task<int> CountAsync()
    {
        try
        {
            await using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand("SELECT COUNT(*) FROM Orders", conn);
            return (int)(await cmd.ExecuteScalarAsync())!;
        }
        catch (SqlException ex)
        {
            throw new DataAccessException("Could not count orders: " + ex.Message);«BUG»
        }
    }
}
"""})
case("php07-no-previous", 7, {"app/Services/OrderService.php": """<?php
namespace App\\Services;

use App\\Exceptions\\OrderException;
use App\\Models\\Order;
use Illuminate\\Database\\QueryException;

class OrderService
{
    public function place(array $data): Order
    {
        try {
            return Order::create($data);
        } catch (QueryException $e) {
            throw new OrderException('Could not place order');«BUG»
        }
    }
}
"""})
case("cs07-clean-inner", 7, {"Data/OrderRepository.cs": """using Microsoft.Data.SqlClient;
public class OrderRepository
{
    private readonly string _cs;
    public OrderRepository(string cs) { _cs = cs; }

    public async Task<int> CountAsync()
    {
        try
        {
            await using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand("SELECT COUNT(*) FROM Orders", conn);
            return (int)(await cmd.ExecuteScalarAsync())!;
        }
        catch (SqlException ex) when (ex.Number == 1205)
        {
            throw;
        }
        catch (SqlException ex)
        {
            throw new DataAccessException("Could not count orders", ex);
        }
    }
}
"""}, problem=False)
case("php07-clean-previous", 7, {"app/Services/OrderService.php": """<?php
namespace App\\Services;

use App\\Exceptions\\OrderException;
use App\\Models\\Order;
use Illuminate\\Database\\QueryException;

class OrderService
{
    public function place(array $data): Order
    {
        try {
            return Order::create($data);
        } catch (QueryException $e) {
            throw new OrderException('Could not place order', 0, $e);
        }
    }

    public function find(int $id): Order
    {
        try {
            return Order::findOrFail($id);
        } catch (\\Illuminate\\Database\\Eloquent\\ModelNotFoundException $e) {
            throw new \\Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException('Order not found');
        }
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 8. callback error ignored
case("node08-readfile", 8, {"routes/templates.js": """const fs = require('fs');
const path = require('path');
const router = require('express').Router();

router.get('/:name', (req, res) => {
  const file = path.join(__dirname, 'templates', path.basename(req.params.name));
  fs.readFile(file, 'utf8', (err, data) => {«BUG»
    res.type('text/plain').send(data.toUpperCase());
  });
});

module.exports = router;
"""})
case("node08-mysql", 8, {"routes/items.js": """const router = require('express').Router();
const pool = require('../db');

router.get('/:id', (req, res) => {
  pool.query('SELECT * FROM items WHERE id = ?', [req.params.id], function (error, results) {«BUG»
    res.json(results[0]);
  });
});

module.exports = router;
"""})
case("node08-clean", 8, {"routes/items.js": """const router = require('express').Router();
const pool = require('../db');

router.get('/:id', (req, res, next) => {
  pool.query('SELECT * FROM items WHERE id = ?', [req.params.id], function (error, results) {
    if (error) return next(error);
    if (!results.length) return res.status(404).json({ error: 'Not found' });
    res.json(results[0]);
  });
});

module.exports = router;
"""}, problem=False)

# ---------------------------------------------------------------- 9. background loop dies on first failure
case("cs09-bgservice", 9, {"Workers/OutboxWorker.cs": """public class OutboxWorker : BackgroundService
{
    private readonly IOutboxProcessor _processor;
    public OutboxWorker(IOutboxProcessor processor) { _processor = processor; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)«BUG»
        {
            await _processor.ProcessBatchAsync(stoppingToken);
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
"""})
case("cs09-retry-forever", 9, {"Services/WebhookSender.cs": """public class WebhookSender
{
    private readonly HttpClient _http;
    public WebhookSender(HttpClient http) { _http = http; }

    public async Task SendAsync(string url, string payload)
    {
        while (true)
        {
            try
            {
                var r = await _http.PostAsync(url, new StringContent(payload));
                r.EnsureSuccessStatusCode();
                return;
            }
            catch (HttpRequestException)«BUG»
            {
            }
        }
    }
}
"""})
case("node09-interval", 9, {"jobs/inventory.js": """const inventory = require('../services/inventory');

function startInventorySync() {
  setInterval(async () => {«BUG»
    const changes = await inventory.fetchChanges();
    await inventory.apply(changes);
  }, 60 * 1000);
}

module.exports = { startInventorySync };
"""})
case("node09-worker-loop", 9, {"worker.js": """const queue = require('./queue');
const handlers = require('./handlers');

async function run() {
  while (true) {«BUG»
    const job = await queue.pop();
    await handlers[job.type](job.payload);
  }
}

module.exports = { run };
"""})
case("node09-retry-hot", 9, {"lib/connect.js": """const { Client } = require('pg');

async function connectWithRetry(config) {
  const client = new Client(config);
  for (;;) {
    try {
      await client.connect();
      return client;
    } catch (err) {«BUG»
      console.error('db connect failed, retrying', err.message);
    }
  }
}

module.exports = { connectWithRetry };
"""})
case("php09-artisan-loop", 9, {"app/Console/Commands/ProcessImports.php": """<?php
namespace App\\Console\\Commands;

use App\\Services\\ImportService;
use Illuminate\\Console\\Command;

class ProcessImports extends Command
{
    protected $signature = 'imports:work';

    public function handle(ImportService $imports): int
    {
        while (true) {«BUG»
            $batch = $imports->nextBatch();
            $imports->process($batch);
            sleep(5);
        }
    }
}
"""})
case("cs09-clean-bgservice", 9, {"Workers/OutboxWorker.cs": """public class OutboxWorker : BackgroundService
{
    private readonly IOutboxProcessor _processor;
    private readonly ILogger<OutboxWorker> _logger;
    public OutboxWorker(IOutboxProcessor processor, ILogger<OutboxWorker> logger) { _processor = processor; _logger = logger; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _processor.ProcessBatchAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Outbox batch failed");
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
"""}, problem=False)
case("node09-clean-loop", 9, {"worker.js": """const queue = require('./queue');
const handlers = require('./handlers');
const logger = require('./logger');

let stopping = false;
process.on('SIGTERM', () => { stopping = true; });

async function run() {
  while (!stopping) {
    const job = await queue.pop();
    try {
      await handlers[job.type](job.payload);
    } catch (err) {
      logger.error({ err, job: job.id }, 'job failed');
      await queue.retryLater(job);
    }
  }
}

function startInventorySync(inventory) {
  setInterval(() => {
    inventory.sync().catch((err) => logger.error({ err }, 'inventory sync failed'));
  }, 60000);
}

async function connectWithRetry(client, attempts = 5) {
  for (let i = 1; i <= attempts; i++) {
    try {
      return await client.connect();
    } catch (err) {
      if (i === attempts) throw err;
      await new Promise((r) => setTimeout(r, 2 ** i * 1000));
    }
  }
}

module.exports = { run, startInventorySync, connectWithRetry };
"""}, problem=False)
case("php09-clean-loop", 9, {"app/Console/Commands/ProcessImports.php": """<?php
namespace App\\Console\\Commands;

use App\\Services\\ImportService;
use Illuminate\\Console\\Command;
use Illuminate\\Support\\Facades\\Log;

class ProcessImports extends Command
{
    protected $signature = 'imports:work';

    public function handle(ImportService $imports): int
    {
        while (! $this->shouldStop()) {
            try {
                $imports->process($imports->nextBatch());
            } catch (\\Throwable $e) {
                Log::error('Import batch failed', ['exception' => $e]);
            }
            sleep(5);
        }
        return self::SUCCESS;
    }

    private function shouldStop(): bool
    {
        return file_exists(storage_path('imports.stop'));
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 10. catch-all hides / fakes cancellation
case("cs10-oce-unguarded", 10, {"Controllers/QuotesController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/quotes")]
public class QuotesController : ControllerBase
{
    private readonly HttpClient _http;
    public QuotesController(HttpClient http) { _http = http; }

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        try
        {
            var quotes = await _http.GetFromJsonAsync<Quote[]>("https://rates.example.com/quotes", ct);
            return Ok(quotes);
        }
        catch (OperationCanceledException)«BUG»
        {
            return StatusCode(499);
        }
    }
}
"""})
case("cs10-catchall-as-cancel", 10, {"Controllers/ExportController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/export")]
public class ExportController : ControllerBase
{
    private readonly IExporter _exporter;
    public ExportController(IExporter exporter) { _exporter = exporter; }

    [HttpGet]
    public async Task<IActionResult> Export(CancellationToken ct)
    {
        try
        {
            var file = await _exporter.BuildAsync(ct);
            return File(file, "text/csv");
        }
        catch (Exception)«BUG»
        {
            return StatusCode(499, "Request was cancelled");
        }
    }
}
"""})
case("node10-catchall-abort", 10, {"routes/search.js": """const router = require('express').Router();
const search = require('../services/search');

router.get('/', async (req, res) => {
  const controller = new AbortController();
  req.on('close', () => controller.abort());
  try {
    const hits = await search.query(req.query.q, { signal: controller.signal });
    res.json(hits);
  } catch (err) {«BUG»
    res.status(499).end();
  }
});

module.exports = router;
"""})
case("cs10-clean-guarded", 10, {"Controllers/QuotesController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/quotes")]
public class QuotesController : ControllerBase
{
    private readonly HttpClient _http;
    public QuotesController(HttpClient http) { _http = http; }

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        try
        {
            var quotes = await _http.GetFromJsonAsync<Quote[]>("https://rates.example.com/quotes", ct);
            return Ok(quotes);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return StatusCode(499);
        }
    }
}
"""}, problem=False)
case("node10-clean-abort", 10, {"routes/search.js": """const router = require('express').Router();
const search = require('../services/search');

router.get('/', async (req, res, next) => {
  const controller = new AbortController();
  req.on('close', () => controller.abort());
  try {
    const hits = await search.query(req.query.q, { signal: controller.signal });
    res.json(hits);
  } catch (err) {
    if (err.name === 'AbortError' && controller.signal.aborted) return res.status(499).end();
    next(err);
  }
});

module.exports = router;
"""}, problem=False)

# ---------------------------------------------------------------- 11. expected vs unexpected failures
case("cs11-catchall-notfound", 11, {"Controllers/ProductsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private readonly AppDbContext _db;
    public ProductsController(AppDbContext db) { _db = db; }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id)
    {
        try
        {
            var p = await _db.Products.SingleAsync(x => x.Id == id);
            return Ok(p);
        }
        catch (Exception)«BUG»
        {
            return NotFound();
        }
    }
}
"""})
case("cs11-first-500", 11, {"Program.cs": CS_PROGRAM_HANDLED, "Controllers/InvoicesController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/invoices")]
public class InvoicesController : ControllerBase
{
    private readonly AppDbContext _db;
    public InvoicesController(AppDbContext db) { _db = db; }

    [HttpGet("{id}")]
    public IActionResult Get(int id)
    {
        var invoice = _db.Invoices.First(i => i.Id == id);«BUG»
        return Ok(invoice);
    }
}
"""})
case("node11-catchall-404", 11, {"package.json": EXPRESS5, "routes/products.js": """const router = require('express').Router();
const Product = require('../models/product');

router.get('/:id', async (req, res) => {
  try {
    const product = await Product.findById(req.params.id).orFail();
    res.json(product);
  } catch (err) {«BUG»
    res.status(404).json({ error: 'Product not found' });
  }
});

module.exports = router;
"""})
case("node11-null-deref", 11, {"package.json": EXPRESS5, "routes/users.js": """const router = require('express').Router();
const User = require('../models/user');

router.get('/:id', async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json({ name: user.name, email: user.email });«BUG»
});

module.exports = router;
"""})
case("php11-catchall-404", 11, {"app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;

class OrderController extends Controller
{
    public function show(int $id)
    {
        try {
            $order = Order::with('items')->findOrFail($id);
            return response()->json($order);
        } catch (\\Exception $e) {«BUG»
            return response()->json(['message' => 'Order not found'], 404);
        }
    }
}
"""})
case("php11-find-deref", 11, {"app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;

class OrderController extends Controller
{
    public function total(int $id)
    {
        $order = Order::find($id);
        return response()->json(['total' => $order->total]);«BUG»
    }
}
"""})
case("cs11-clean-mapping", 11, {"Controllers/ProductsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private readonly IProductService _svc;
    private readonly ILogger<ProductsController> _logger;
    public ProductsController(IProductService svc, ILogger<ProductsController> logger) { _svc = svc; _logger = logger; }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id)
    {
        try
        {
            return Ok(await _svc.GetAsync(id));
        }
        catch (NotFoundException)
        {
            return NotFound();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Loading product {Id} failed", id);
            return Problem(statusCode: 500, title: "Unexpected error");
        }
    }

    [HttpGet("by-sku/{sku}")]
    public async Task<IActionResult> BySku(string sku)
    {
        var p = await _svc.FindBySkuAsync(sku);
        if (p is null) return NotFound();
        return Ok(p);
    }
}
"""}, problem=False)
case("node11-clean-mapping", 11, {"package.json": EXPRESS5, "routes/products.js": """const router = require('express').Router();
const Product = require('../models/product');
const { NotFoundError } = require('../errors');

router.get('/:id', async (req, res, next) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product) throw new NotFoundError('Product not found');
    res.json({ name: product.name, price: product.price });
  } catch (err) {
    if (err instanceof NotFoundError) return res.status(404).json({ error: err.message });
    next(err);
  }
});

module.exports = router;
"""}, problem=False)
case("php11-clean-findorfail", 11, {"app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Database\\Eloquent\\ModelNotFoundException;

class OrderController extends Controller
{
    public function show(int $id)
    {
        try {
            return response()->json(Order::findOrFail($id));
        } catch (ModelNotFoundException $e) {
            return response()->json(['message' => 'Order not found'], 404);
        }
    }

    public function total(int $id)
    {
        $order = Order::find($id);
        if (! $order) {
            abort(404);
        }
        return response()->json(['total' => $order->total]);
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 12. aggregate outcomes ignored
case("node12-allsettled-dropped", 12, {"routes/notify.js": """const router = require('express').Router();
const mailer = require('../mailer');

router.post('/broadcast', async (req, res) => {
  const users = req.body.users;
  await Promise.allSettled(users.map((u) => mailer.send(u.email, req.body.message)));«BUG»
  res.json({ sent: users.length });
});

module.exports = router;
"""})
case("node12-allsettled-values", 12, {"services/prices.js": """const providers = require('./providers');

async function fetchAllPrices(sku) {
  const results = await Promise.allSettled(providers.map((p) => p.price(sku)));«BUG»
  return results.map((r) => r.value);
}

module.exports = { fetchAllPrices };
"""})
case("node12-clean", 12, {"services/prices.js": """const providers = require('./providers');
const logger = require('../logger');

async function fetchAllPrices(sku) {
  const results = await Promise.allSettled(providers.map((p) => p.price(sku)));
  const failed = results.filter((r) => r.status === 'rejected');
  for (const f of failed) logger.warn({ err: f.reason }, 'price provider failed');
  return results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
}

module.exports = { fetchAllPrices };
"""}, problem=False)

# ---------------------------------------------------------------- 13. finally overrides the exception
case("node13-return-finally", 13, {"services/import.js": """const db = require('../db');

async function importRows(rows) {
  let imported = 0;
  try {
    for (const row of rows) {
      await db.insert('items', row);
      imported++;
    }
  } finally {
    return imported;«BUG»
  }
}

module.exports = { importRows };
"""})
case("php13-return-finally", 13, {"app/Services/ReportService.php": """<?php
namespace App\\Services;

class ReportService
{
    public function generate(array $rows): bool
    {
        $ok = false;
        try {
            $this->writer->write($rows);
            $ok = true;
        } finally {
            $this->writer->close();
            return $ok;«BUG»
        }
    }
}
"""})
case("cs13-throw-finally", 13, {"Services/BatchRunner.cs": """public class BatchRunner
{
    private readonly IBatchStore _store;
    public BatchRunner(IBatchStore store) { _store = store; }

    public async Task RunAsync(Batch batch)
    {
        try
        {
            await _store.ProcessAsync(batch);
        }
        finally
        {
            if (!batch.Completed)
                throw new InvalidOperationException("Batch did not complete");«BUG»
        }
    }
}
"""})
case("node13-clean", 13, {"services/import.js": """const pool = require('../db');

async function importRows(rows) {
  const client = await pool.connect();
  try {
    for (const row of rows) {
      await client.query('INSERT INTO items(data) VALUES ($1)', [row]);
    }
    return rows.length;
  } finally {
    client.release();
    [1, 2].forEach((x) => { return x; });
  }
}

module.exports = { importRows };
"""}, problem=False)

# ---------------------------------------------------------------- 14. resources not released on the error path
case("node14-pg-release", 14, {"routes/accounts.js": """const router = require('express').Router();
const pool = require('../db');

router.get('/:id', async (req, res, next) => {
  const client = await pool.connect();«BUG»
  const { rows } = await client.query('SELECT * FROM accounts WHERE id = $1', [req.params.id]);
  client.release();
  res.json(rows[0]);
});

module.exports = router;
"""})
case("node14-tx-no-rollback", 14, {"services/transfer.js": """const pool = require('../db');

async function transfer(from, to, amount) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [amount, from]);
    await client.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [amount, to]);
    await client.query('COMMIT');
  } catch (err) {«BUG»
    console.error('transfer failed', err);
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { transfer };
"""})
case("node14-sequelize-tx", 14, {"services/orders.js": """const { sequelize, Order, Stock } = require('../models');

async function placeOrder(data) {
  const t = await sequelize.transaction();«BUG»
  const order = await Order.create(data, { transaction: t });
  await Stock.decrement('qty', { by: data.qty, where: { sku: data.sku }, transaction: t });
  await t.commit();
  return order;
}

module.exports = { placeOrder };
"""})
case("cs14-semaphore", 14, {"Services/TokenCache.cs": """public class TokenCache
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly ITokenClient _client;
    private string? _token;
    public TokenCache(ITokenClient client) { _client = client; }

    public async Task<string> GetAsync()
    {
        await _lock.WaitAsync();«BUG»
        if (_token == null)
            _token = await _client.FetchAsync();
        _lock.Release();
        return _token;
    }
}
"""})
case("cs14-connection-close", 14, {"Data/LegacyRepository.cs": """using Microsoft.Data.SqlClient;
public class LegacyRepository
{
    private readonly string _cs;
    public LegacyRepository(string cs) { _cs = cs; }

    public int CountUsers()
    {
        var conn = new SqlConnection(_cs);«BUG»
        conn.Open();
        var cmd = new SqlCommand("SELECT COUNT(*) FROM Users", conn);
        var n = (int)cmd.ExecuteScalar();
        conn.Close();
        return n;
    }
}
"""})
case("php14-tx-no-rollback", 14, {"app/Http/Controllers/TransferController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Account;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
use Illuminate\\Support\\Facades\\Log;

class TransferController extends Controller
{
    public function store(Request $request)
    {
        DB::beginTransaction();«BUG»
        try {
            Account::where('id', $request->from)->decrement('balance', $request->amount);
            Account::where('id', $request->to)->increment('balance', $request->amount);
            DB::commit();
        } catch (\\Throwable $e) {
            Log::error('Transfer failed', ['exception' => $e]);
            return response()->json(['message' => 'Transfer failed'], 500);
        }
        return response()->json(['status' => 'done']);
    }
}
"""})
case("php14-fopen", 14, {"app/Services/CsvExporter.php": """<?php
namespace App\\Services;

class CsvExporter
{
    public function export(string $path, iterable $rows): void
    {
        $fh = fopen($path, 'w');«BUG»
        foreach ($rows as $row) {
            $this->validate($row);
            fputcsv($fh, $row);
        }
        fclose($fh);
    }

    private function validate(array $row): void
    {
        if (count($row) < 2) {
            throw new \\InvalidArgumentException('Row too short');
        }
    }
}
"""})
case("cs14-clean", 14, {"Services/TokenCache.cs": """using Microsoft.Data.SqlClient;
public class TokenCache
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly ITokenClient _client;
    private readonly string _cs;
    private string? _token;
    public TokenCache(ITokenClient client, string cs) { _client = client; _cs = cs; }

    public async Task<string> GetAsync()
    {
        await _lock.WaitAsync();
        try
        {
            _token ??= await _client.FetchAsync();
            return _token;
        }
        finally
        {
            _lock.Release();
        }
    }

    public int CountUsers()
    {
        using var conn = new SqlConnection(_cs);
        conn.Open();
        using var cmd = new SqlCommand("SELECT COUNT(*) FROM Users", conn);
        return (int)cmd.ExecuteScalar();
    }
}
"""}, problem=False)
case("node14-clean", 14, {"services/transfer.js": """const pool = require('../db');
const { sequelize, Order } = require('../models');

async function transfer(from, to, amount) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [amount, from]);
    await client.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [amount, to]);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

async function placeOrder(data) {
  return sequelize.transaction(async (t) => {
    return Order.create(data, { transaction: t });
  });
}

module.exports = { transfer, placeOrder };
"""}, problem=False)
case("php14-clean", 14, {"app/Http/Controllers/TransferController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Account;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class TransferController extends Controller
{
    public function store(Request $request)
    {
        DB::transaction(function () use ($request) {
            Account::where('id', $request->from)->decrement('balance', $request->amount);
            Account::where('id', $request->to)->increment('balance', $request->amount);
        });
        return response()->json(['status' => 'done']);
    }

    public function manual(Request $request)
    {
        DB::beginTransaction();
        try {
            Account::where('id', $request->from)->decrement('balance', $request->amount);
            DB::commit();
        } catch (\\Throwable $e) {
            DB::rollBack();
            throw $e;
        }
        return response()->json(['status' => 'done']);
    }

    public function export(string $path, array $rows): void
    {
        $fh = fopen($path, 'w');
        try {
            foreach ($rows as $row) {
                fputcsv($fh, $row);
            }
        } finally {
            fclose($fh);
        }
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- 15. failure reported as success
case("cs15-log-ok", 15, {"Controllers/NewsletterController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/newsletter")]
public class NewsletterController : ControllerBase
{
    private readonly IMailingList _list;
    private readonly ILogger<NewsletterController> _logger;
    public NewsletterController(IMailingList list, ILogger<NewsletterController> logger) { _list = list; _logger = logger; }

    [HttpPost("subscribe")]
    public async Task<IActionResult> Subscribe(SubscribeDto dto)
    {
        try
        {
            await _list.AddAsync(dto.Email);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Subscribe failed");
            return Ok();«BUG»
        }
        return Ok();
    }
}
"""})
case("cs15-return-true", 15, {"Services/InvoiceMailer.cs": """public class InvoiceMailer
{
    private readonly ISmtpClient _smtp;
    private readonly ILogger<InvoiceMailer> _logger;
    public InvoiceMailer(ISmtpClient smtp, ILogger<InvoiceMailer> logger) { _smtp = smtp; _logger = logger; }

    public async Task<bool> SendInvoiceAsync(Invoice invoice)
    {
        try
        {
            await _smtp.SendAsync(invoice.Email, "Invoice", invoice.Html);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Sending invoice {Id} failed", invoice.Id);
            return true;«BUG»
        }
    }
}
"""})
case("node15-ok-true", 15, {"routes/payments.js": """const router = require('express').Router();
const payments = require('../services/payments');
const logger = require('../logger');

router.post('/charge', async (req, res) => {
  try {
    await payments.charge(req.body.orderId, req.body.amount);
    res.json({ ok: true });
  } catch (err) {
    logger.error(err);
    res.json({ ok: true });«BUG»
  }
});

module.exports = router;
"""})
case("node15-status200", 15, {"routes/contact.js": """const router = require('express').Router();
const mailer = require('../mailer');

router.post('/contact', async (req, res) => {
  try {
    await mailer.send({ to: 'support@example.com', text: req.body.message });
  } catch (err) {
    console.error(err);
    return res.status(200).send('Message sent');«BUG»
  }
  res.send('Message sent');
});

module.exports = router;
"""})
case("php15-redirect-success", 15, {"app/Http/Controllers/SettingsController.php": """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;

class SettingsController extends Controller
{
    public function save(Request $request)
    {
        try {
            $request->user()->settings()->update($request->only('theme', 'locale'));
        } catch (\\Exception $e) {
            Log::error($e->getMessage());
            return redirect()->back()->with('success', 'Settings saved');«BUG»
        }
        return redirect()->back()->with('success', 'Settings saved');
    }
}
"""})
case("php15-json-ok", 15, {"app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Services\\Checkout;
use Illuminate\\Http\\Request;

class OrderController extends Controller
{
    public function store(Request $request, Checkout $checkout)
    {
        try {
            $checkout->place($request->user(), $request->input('items'));
        } catch (\\Exception $e) {
            report($e);
            return response()->json(['status' => 'ok']);«BUG»
        }
        return response()->json(['status' => 'ok'], 201);
    }
}
"""})
case("cs15-clean", 15, {"Controllers/NewsletterController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/newsletter")]
public class NewsletterController : ControllerBase
{
    private readonly IMailingList _list;
    private readonly ILogger<NewsletterController> _logger;
    public NewsletterController(IMailingList list, ILogger<NewsletterController> logger) { _list = list; _logger = logger; }

    [HttpPost("subscribe")]
    public async Task<IActionResult> Subscribe(SubscribeDto dto)
    {
        try
        {
            await _list.AddAsync(dto.Email);
        }
        catch (AlreadySubscribedException)
        {
            return Ok();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Subscribe failed");
            return StatusCode(503, new { error = "Subscription service unavailable" });
        }
        return Ok();
    }

    public async Task<bool> TrySendAsync(string email)
    {
        try
        {
            await _list.PingAsync(email);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Ping failed");
            return false;
        }
    }
}
"""}, problem=False)
case("node15-clean", 15, {"routes/payments.js": """const router = require('express').Router();
const payments = require('../services/payments');
const logger = require('../logger');

router.post('/charge', async (req, res) => {
  try {
    await payments.charge(req.body.orderId, req.body.amount);
    res.json({ ok: true });
  } catch (err) {
    logger.error(err);
    res.status(502).json({ ok: false, error: 'Payment failed' });
  }
});

module.exports = router;
"""}, problem=False)
case("php15-clean", 15, {"app/Http/Controllers/SettingsController.php": """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;

class SettingsController extends Controller
{
    public function save(Request $request)
    {
        try {
            $request->user()->settings()->update($request->only('theme', 'locale'));
        } catch (\\Exception $e) {
            Log::error('Settings save failed', ['exception' => $e]);
            return redirect()->back()->with('error', 'Could not save settings');
        }
        return redirect()->back()->with('success', 'Settings saved');
    }
}
"""}, problem=False)

# ---------------------------------------------------------------- extra clean twins (traps a planned rule could hit)
case("node03-clean-wrapped-elsewhere", 3, {"package.json": EXPRESS4, "controllers/orders.js": """const Order = require('../models/order');

exports.create = async (req, res) => {
  const order = await Order.create(req.body);
  res.status(201).json(order);
};
""", "routes.js": """const router = require('express').Router();
const asyncHandler = require('express-async-handler');
const orders = require('./controllers/orders');
router.post('/orders', asyncHandler(orders.create));
module.exports = router;
"""}, problem=False)
case("node03-clean-local-catch-next", 3, {"package.json": EXPRESS4, "controllers/users.js": """const User = require('../models/user');

async function show(req, res) {
  const user = await User.findById(req.params.id);
  res.json(user);
}

module.exports = { show };
""", "routes.js": """const router = require('express').Router();
const users = require('./controllers/users');
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
router.get('/users/:id', wrap(users.show));
module.exports = router;
"""}, problem=False)
case("cs03-clean-filter", 3, {"Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(o => o.Filters.Add<ApiExceptionFilter>());
var app = builder.Build();
app.MapControllers();
app.Run();
""", "Filters/ApiExceptionFilter.cs": """using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
public class ApiExceptionFilter : IExceptionFilter
{
    private readonly ILogger<ApiExceptionFilter> _logger;
    public ApiExceptionFilter(ILogger<ApiExceptionFilter> logger) { _logger = logger; }
    public void OnException(ExceptionContext context)
    {
        _logger.LogError(context.Exception, "Unhandled");
        context.Result = new ObjectResult(new { error = "Internal error" }) { StatusCode = 500 };
        context.ExceptionHandled = true;
    }
}
""", "Controllers/OrdersController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _svc;
    public OrdersController(IOrderService svc) { _svc = svc; }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id)
    {
        var o = await _svc.FindAsync(id);
        return o is null ? NotFound() : Ok(o);
    }
}
"""}, problem=False)
case("node05-clean-respond-after", 5, {"package.json": EXPRESS5, "routes/feed.js": """const router = require('express').Router();
const recommendations = require('../services/recommendations');
const logger = require('../logger');

router.get('/', async (req, res) => {
  let extra = [];
  try {
    extra = await recommendations.forUser(req.user.id);
  } catch (err) {
    logger.warn({ err }, 'recommendations unavailable, serving feed without them');
  }
  res.json({ items: req.feed, extra });
});

module.exports = router;
"""}, problem=False)
case("node05-clean-noop-reason", 5, {"package.json": EXPRESS5, "routes/session.js": """const router = require('express').Router();
const cache = require('../cache');

router.post('/logout', async (req, res) => {
  // best-effort: the session expires on its own, a failed cache delete must not block logout
  cache.del(`session:${req.sessionID}`).catch(() => {});
  res.clearCookie('sid').sendStatus(204);
});

module.exports = router;
"""}, problem=False)
case("cs06-clean-discards", 6, {"Services/SignupFlow.cs": """public class SignupFlow
{
    private readonly IEmailSender _email;
    private readonly ILogger<SignupFlow> _logger;
    public SignupFlow(IEmailSender email, ILogger<SignupFlow> logger) { _email = email; _logger = logger; }

    public async Task CompleteAsync(User user)
    {
        await Task.Yield();
        _ = SendWelcomeSafeAsync(user);
        _ = Task.Run(async () =>
        {
            try
            {
                await _email.SendAuditAsync(user.Email);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Audit mail failed");
            }
        });
        _ = _email.SendNoticeAsync(user.Email).ContinueWith(
            t => _logger.LogError(t.Exception, "Notice failed"), TaskContinuationOptions.OnlyOnFaulted);
    }

    private async Task SendWelcomeSafeAsync(User user)
    {
        try
        {
            await _email.SendWelcomeAsync(user.Email);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Welcome mail failed for {UserId}", user.Id);
        }
    }
}
"""}, problem=False)
case("node09-clean-pagination", 9, {"services/export.js": """const api = require('./api');

async function fetchAll() {
  const items = [];
  let cursor = null;
  while (true) {
    const page = await api.list({ cursor });
    items.push(...page.items);
    if (!page.next) break;
    cursor = page.next;
  }
  return items;
}

module.exports = { fetchAll };
"""}, problem=False)
case("cs09-clean-pagination", 9, {"Services/Exporter.cs": """public class Exporter
{
    private readonly IApiClient _api;
    public Exporter(IApiClient api) { _api = api; }

    public async Task<List<Item>> FetchAllAsync(CancellationToken ct)
    {
        var items = new List<Item>();
        string? cursor = null;
        while (true)
        {
            var page = await _api.ListAsync(cursor, ct);
            items.AddRange(page.Items);
            if (page.Next is null) return items;
            cursor = page.Next;
        }
    }
}
"""}, problem=False)
case("cs10-clean-variants", 10, {"Controllers/StreamController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/stream")]
public class StreamController : ControllerBase
{
    private readonly IFeed _feed;
    private readonly ILogger<StreamController> _logger;
    public StreamController(IFeed feed, ILogger<StreamController> logger) { _feed = feed; _logger = logger; }

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        try
        {
            return Ok(await _feed.ReadAsync(ct));
        }
        catch (OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
                return StatusCode(499);
            throw;
        }
    }

    [HttpGet("live")]
    public async Task<IActionResult> Live()
    {
        try
        {
            return Ok(await _feed.ReadAsync(HttpContext.RequestAborted));
        }
        catch (OperationCanceledException) when (HttpContext.RequestAborted.IsCancellationRequested)
        {
            return new EmptyResult();
        }
    }
}
""", "Workers/FeedWorker.cs": """public class FeedWorker : BackgroundService
{
    private readonly IFeed _feed;
    private readonly ILogger<FeedWorker> _logger;
    public FeedWorker(IFeed feed, ILogger<FeedWorker> logger) { _feed = feed; _logger = logger; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _feed.RefreshAsync(stoppingToken);
                await Task.Delay(1000, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Feed refresh failed");
            }
        }
    }
}
"""}, problem=False)
case("node13-clean-nested-try", 13, {"services/files.js": """const fs = require('fs/promises');
const logger = require('../logger');

async function process(path, handler) {
  const fh = await fs.open(path);
  try {
    return await handler(fh);
  } finally {
    try {
      await fh.close();
    } catch (err) {
      logger.warn({ err }, 'close failed');
    }
  }
}

module.exports = { process };
"""}, problem=False)
case("cs14-clean-ef-tx", 14, {"Services/TransferService.cs": """public class TransferService
{
    private readonly AppDbContext _db;
    public TransferService(AppDbContext db) { _db = db; }

    public async Task TransferAsync(int from, int to, decimal amount)
    {
        using var tx = await _db.Database.BeginTransactionAsync();
        var a = await _db.Accounts.FindAsync(from);
        var b = await _db.Accounts.FindAsync(to);
        a!.Balance -= amount;
        b!.Balance += amount;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
    }
}
"""}, problem=False)
case("cs12-whenall-swallowed", 12, {"Controllers/SyncController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/sync")]
public class SyncController : ControllerBase
{
    private readonly IEnumerable<ISyncTarget> _targets;
    public SyncController(IEnumerable<ISyncTarget> targets) { _targets = targets; }

    [HttpPost]
    public async Task<IActionResult> SyncAll()
    {
        var tasks = _targets.Select(t => t.SyncAsync()).ToList();
        try
        {
            await Task.WhenAll(tasks);
        }
        catch
        {
        }«BUG»
        return Ok(new { synced = tasks.Count });
    }
}
"""})
case("node09-clean-safe-helper", 9, {"jobs/sync.js": """const inventory = require('../services/inventory');
const logger = require('../logger');

async function syncOnce() {
  try {
    await inventory.sync();
  } catch (err) {
    logger.error({ err }, 'inventory sync failed');
  }
}

async function run(queue) {
  while (true) {
    await syncOnce();
    await new Promise((r) => setTimeout(r, 60000));
  }
}

function start() {
  setInterval(async () => {
    await syncOnce();
  }, 60000);
}

module.exports = { run, start };
"""}, problem=False)
case("node05-chain-catch", 5, {"package.json": EXPRESS5, "routes/uploads.js": """const router = require('express').Router();
const storage = require('../storage');

router.post('/', (req, res) => {
  storage
    .put(req.body.key, req.body.data)
    .then(() => storage.index(req.body.key))
    .then(() => storage.notify(req.body.key))
    .catch(() => {});«BUG»
  res.sendStatus(202);
});

module.exports = router;
"""})
