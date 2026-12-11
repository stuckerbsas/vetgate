# -*- coding: utf-8 -*-
"""Held-out corpus for the r3 error-handling analyzer (errores.md, kinds 1-15)."""

MARK = "«BUG»"
CASES = []


def case(cid, kind, files, problem=True):
    CASES.append({"id": cid, "kind": kind, "files": files, "problem": problem})


EXPRESS4 = r"""{
  "name": "svc",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.19.2",
    "pg": "^8.11.3",
    "mongoose": "^7.6.0"
  }
}
"""

EXPRESS5 = r"""{
  "name": "svc",
  "version": "1.0.0",
  "dependencies": {
    "express": "^5.1.0",
    "@prisma/client": "^5.10.0"
  }
}
"""

CS_PROGRAM_PLAIN = r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddDbContext<AppDbContext>();
var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();
app.Run();
"""

CS_PROGRAM_GLOBAL = r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddProblemDetails();
builder.Services.AddDbContext<AppDbContext>();
var app = builder.Build();
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();
app.Run();
"""

# =====================================================================
# Kind 1 - internal exception details sent to the client
# =====================================================================

case("cs-k01-a", 1, {
    "Controllers/ReportsController.cs": r"""using Microsoft.AspNetCore.Mvc;
using Dapper;
using System.Data;

namespace Billing.Api.Controllers;

[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private readonly IDbConnection _db;
    private readonly ILogger<ReportsController> _logger;

    public ReportsController(IDbConnection db, ILogger<ReportsController> logger)
    {
        _db = db;
        _logger = logger;
    }

    [HttpGet("monthly/{year:int}/{month:int}")]
    public async Task<IActionResult> Monthly(int year, int month)
    {
        try
        {
            var rows = await _db.QueryAsync<MonthlyRow>(
                "select * from billing.monthly_summary(@year, @month)", new { year, month });
            return Ok(rows);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Monthly report failed");
            return StatusCode(500, new { error = ex.ToString() }); «BUG»
        }
    }
}
""",
    "Program.cs": CS_PROGRAM_PLAIN,
})

case("node-k01-a", 1, {
    "package.json": EXPRESS4,
    "src/app.js": r"""const express = require('express');
const ordersRouter = require('./routes/orders');
const logger = require('./logger');

const app = express();
app.use(express.json());
app.use('/api/orders', ordersRouter);

app.use((err, req, res, next) => {
  logger.error({ err, path: req.path }, 'request failed');
  res.status(err.status || 500).json({
    message: err.message,
    stack: err.stack, «BUG»
    code: err.code,
  });
});

module.exports = app;
""",
})

case("php-k01-a", 1, {
    "app/Http/Controllers/CustomerController.php": r"""<?php

namespace App\Http\Controllers;

use App\Models\Customer;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;

class CustomerController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate([
            'name' => 'required|string|max:120',
            'email' => 'required|email',
        ]);

        try {
            $customer = Customer::create($data);
        } catch (QueryException $e) {
            return response()->json(['error' => $e->getMessage(), 'sql' => $e->getSql()], 500); «BUG»
        }

        return response()->json($customer, 201);
    }
}
""",
    "config/app.php": r"""<?php
return [
    'name' => env('APP_NAME', 'Laravel'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
];
""",
})

# --- kind 1 clean ---

case("cs-k01-clean-a", 1, {
    "Controllers/InvoicesController.cs": r"""using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Billing.Api.Controllers;

[ApiController]
[Route("api/invoices")]
public class InvoicesController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly ILogger<InvoicesController> _logger;

    public InvoicesController(AppDbContext db, ILogger<InvoicesController> logger)
    {
        _db = db;
        _logger = logger;
    }

    [HttpPost("{id:guid}/finalize")]
    public async Task<IActionResult> Finalize(Guid id, CancellationToken ct)
    {
        try
        {
            await _db.Database.ExecuteSqlInterpolatedAsync($"call billing.finalize_invoice({id})", ct);
            return NoContent();
        }
        catch (DbUpdateException ex)
        {
            var traceId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;
            _logger.LogError(ex, "Finalize failed for invoice {InvoiceId}: {Message}", id, ex.Message);
            return Problem(
                title: "Invoice could not be finalized",
                statusCode: StatusCodes.Status500InternalServerError,
                extensions: new Dictionary<string, object?> { ["traceId"] = traceId });
        }
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
}, problem=False)

case("node-k01-clean-a", 1, {
    "package.json": EXPRESS4,
    "src/middleware/errorHandler.js": r"""const { randomUUID } = require('crypto');
const logger = require('../logger');

module.exports = function errorHandler(err, req, res, next) {
  const requestId = req.id || randomUUID();
  logger.error({ err, stack: err.stack, requestId }, `Unhandled error: ${err.message}`);

  if (res.headersSent) {
    return next(err);
  }

  const body = { error: 'Internal server error', requestId };
  if (process.env.NODE_ENV === 'development') {
    body.detail = err.message;
    body.stack = err.stack;
  }
  res.status(500).json(body);
};
""",
    "src/app.js": r"""const express = require('express');
const errorHandler = require('./middleware/errorHandler');
const app = express();
app.use(express.json());
app.use('/api/users', require('./routes/users'));
app.use(errorHandler);
module.exports = app;
""",
}, problem=False)

case("cs-k01-clean-b", 1, {
    "Program.cs": r"""using Microsoft.AspNetCore.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddProblemDetails();
var app = builder.Build();

app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async context =>
    {
        var feature = context.Features.Get<IExceptionHandlerFeature>();
        var logger = context.RequestServices.GetRequiredService<ILogger<Program>>();
        logger.LogError(feature?.Error, "Unhandled exception");

        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        if (app.Environment.IsDevelopment())
        {
            await context.Response.WriteAsJsonAsync(new { error = feature?.Error.ToString() });
            return;
        }
        await context.Response.WriteAsJsonAsync(new { error = "Unexpected error", traceId = context.TraceIdentifier });
    });
});

app.MapGet("/health", () => Results.Ok("ok"));
app.Run();
""",
}, problem=False)

case("php-k01-clean-a", 1, {
    "app/Http/Controllers/ImportController.php": r"""<?php

namespace App\Http\Controllers;

use App\Services\CsvImporter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class ImportController extends Controller
{
    public function __construct(private CsvImporter $importer) {}

    public function upload(Request $request)
    {
        $request->validate(['file' => 'required|file|mimes:csv,txt']);

        try {
            $count = $this->importer->import($request->file('file'));
        } catch (\Throwable $e) {
            $ref = (string) Str::uuid();
            Log::error('CSV import failed', ['ref' => $ref, 'exception' => $e]);

            $payload = ['message' => 'Import failed', 'reference' => $ref];
            if (config('app.debug')) {
                $payload['exception'] = $e->getMessage();
            }
            return response()->json($payload, 500);
        }

        return response()->json(['imported' => $count]);
    }
}
""",
    "config/app.php": r"""<?php
return [
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
];
""",
}, problem=False)

# =====================================================================
# Kind 2 - debug / developer error mode in production
# =====================================================================

case("cs-k02-a", 2, {
    "Program.cs": r"""using Inventory.Api.Data;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddDbContext<InventoryContext>(o =>
    o.UseNpgsql(builder.Configuration.GetConnectionString("Default")));
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

app.UseDeveloperExceptionPage(); «BUG»
app.UseSwagger();
app.UseSwaggerUI();

app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();

app.Run();
""",
})

case("php-k02-a", 2, {
    "config/app.php": r"""<?php

use Illuminate\Support\Facades\Facade;

return [
    'name' => env('APP_NAME', 'Acme Portal'),
    'env' => env('APP_ENV', 'production'),
    'debug' => true, «BUG»
    'url' => env('APP_URL', 'http://localhost'),
    'timezone' => 'UTC',
    'locale' => 'en',
    'key' => env('APP_KEY'),
    'cipher' => 'AES-256-CBC',
    'aliases' => Facade::defaultAliases()->merge([])->toArray(),
];
""",
})

case("php-k02-b", 2, {
    "config/app.php": r"""<?php

return [
    'name' => env('APP_NAME', 'Clinic Scheduler'),
    'env' => env('APP_ENV', 'production'),

    /*
    | Debug mode. Detailed error messages with stack traces are shown on
    | every error when enabled.
    */
    'debug' => (bool) env('APP_DEBUG', true), «BUG»

    'url' => env('APP_URL', 'http://localhost'),
    'asset_url' => env('ASSET_URL'),
    'timezone' => 'America/Argentina/Buenos_Aires',
    'key' => env('APP_KEY'),
];
""",
})

case("node-k02-a", 2, {
    "package.json": EXPRESS4,
    "app.js": r"""const express = require('express');
const path = require('path');
const createError = require('http-errors');
const indexRouter = require('./routes/index');

const app = express();
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'pug');
app.use('/', indexRouter);

app.use(function (req, res, next) {
  next(createError(404));
});

app.use(function (err, req, res, next) {
  res.locals.message = err.message;
  res.locals.error = err; «BUG»
  res.status(err.status || 500);
  res.render('error');
});

module.exports = app;
""",
})

# --- kind 2 clean ---

case("cs-k02-clean-a", 2, {
    "Program.cs": r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services.AddDbContext<ShopContext>();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
    app.UseMigrationsEndPoint();
}
else
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthorization();
app.MapDefaultControllerRoute();
app.Run();
""",
}, problem=False)

case("php-k02-clean-a", 2, {
    "config/app.php": r"""<?php

return [
    'name' => env('APP_NAME', 'Acme Portal'),
    'env' => env('APP_ENV', 'production'),
    // Leave APP_DEBUG unset (false) on production hosts.
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
    'timezone' => 'UTC',
    'key' => env('APP_KEY'),
    'cipher' => 'AES-256-CBC',
];
""",
    ".env.example": r"""APP_NAME="Acme Portal"
APP_ENV=local
APP_DEBUG=true
APP_URL=http://localhost
""",
}, problem=False)

case("node-k02-clean-a", 2, {
    "package.json": EXPRESS4,
    "app.js": r"""const express = require('express');
const path = require('path');
const createError = require('http-errors');
const indexRouter = require('./routes/index');

const app = express();
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'pug');
app.use('/', indexRouter);

app.use(function (req, res, next) {
  next(createError(404));
});

app.use(function (err, req, res, next) {
  res.locals.message = err.message;
  res.locals.error = req.app.get('env') === 'development' ? err : {};
  res.status(err.status || 500);
  res.render('error');
});

module.exports = app;
""",
}, problem=False)

# =====================================================================
# Kind 3 - async failure never reaches an error handler
# =====================================================================

case("node-k03-a", 3, {
    "package.json": EXPRESS4,
    "src/routes/products.js": r"""const express = require('express');
const { Pool } = require('pg');

const router = express.Router();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

router.get('/:sku', async (req, res) => { «BUG»
  const { rows } = await pool.query(
    'SELECT sku, name, price_cents, stock FROM products WHERE sku = $1',
    [req.params.sku]
  );
  if (rows.length === 0) {
    return res.status(404).json({ error: 'Product not found' });
  }
  res.json(rows[0]);
});

module.exports = router;
""",
    "src/app.js": r"""const express = require('express');
const app = express();
app.use(express.json());
app.use('/api/products', require('./routes/products'));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal error' });
});
module.exports = app;
""",
})

case("node-k03-b", 3, {
    "package.json": EXPRESS4,
    "server.js": r"""const express = require('express');
const mongoose = require('mongoose');
const Order = require('./models/Order');
const { chargeCard } = require('./services/payments');

const app = express();
app.use(express.json());

app.post('/orders', async function createOrder(req, res) { «BUG»
  const order = new Order({ customerId: req.body.customerId, items: req.body.items });
  await order.validate();
  const charge = await chargeCard(req.body.paymentToken, order.total());
  order.chargeId = charge.id;
  await order.save();
  res.status(201).json(order);
});

app.use((err, req, res, next) => {
  res.status(500).send('Something broke');
});

mongoose.connect(process.env.MONGO_URL).then(() => app.listen(3000));
""",
})

case("cs-k03-a", 3, {
    "Program.cs": r"""using System.Text.Json;
using Catalog.Api;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient<SupplierClient>();
builder.Services.AddSingleton<ProductStore>();
var app = builder.Build();

app.MapPost("/import/{supplier}", async (string supplier, SupplierClient client, ProductStore store) => «BUG»
{
    var feed = await client.GetFeedAsync(supplier);
    var products = JsonSerializer.Deserialize<List<ProductDto>>(feed)!;
    foreach (var p in products)
    {
        await store.UpsertAsync(p);
    }
    return Results.Ok(new { imported = products.Count });
});

app.Run();
""",
})

# --- kind 3 clean ---

case("node-k03-clean-express5", 3, {
    "package.json": EXPRESS5,
    "src/routes/projects.js": r"""import { Router } from 'express';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
export const projects = Router();

projects.get('/:id', async (req, res) => {
  const project = await prisma.project.findUnique({
    where: { id: req.params.id },
    include: { members: true },
  });
  if (!project) {
    res.status(404).json({ error: 'not_found' });
    return;
  }
  res.json(project);
});

projects.post('/', async (req, res) => {
  const created = await prisma.project.create({ data: { name: req.body.name } });
  res.status(201).json(created);
});
""",
    "src/app.js": r"""import express from 'express';
import { projects } from './routes/projects.js';
import { errorHandler } from './errors.js';

const app = express();
app.use(express.json());
app.use('/projects', projects);
app.use(errorHandler);
export default app;
""",
    "src/errors.js": r"""export function errorHandler(err, req, res, next) {
  req.log?.error(err);
  res.status(500).json({ error: 'internal_error' });
}
""",
}, problem=False)

case("node-k03-clean-asyncerrors", 3, {
    "package.json": r"""{
  "name": "tickets",
  "dependencies": {
    "express": "^4.18.2",
    "express-async-errors": "^3.1.1",
    "sequelize": "^6.35.0"
  }
}
""",
    "index.js": r"""require('express-async-errors');
const app = require('./app');

const port = process.env.PORT || 8080;
app.listen(port, () => console.log(`listening on ${port}`));
""",
    "app.js": r"""const express = require('express');
const { Ticket } = require('./models');

const app = express();
app.use(express.json());

app.get('/tickets/:id', async (req, res) => {
  const ticket = await Ticket.findByPk(req.params.id);
  if (!ticket) return res.sendStatus(404);
  res.json(ticket);
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal Server Error' });
});

module.exports = app;
""",
}, problem=False)

case("cs-k03-clean-handler", 3, {
    "Infrastructure/GlobalExceptionHandler.cs": r"""using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Catalog.Api.Infrastructure;

public sealed class GlobalExceptionHandler : IExceptionHandler
{
    private readonly ILogger<GlobalExceptionHandler> _logger;

    public GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger) => _logger = logger;

    public async ValueTask<bool> TryHandleAsync(HttpContext ctx, Exception exception, CancellationToken ct)
    {
        _logger.LogError(exception, "Unhandled exception on {Path}", ctx.Request.Path);
        ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await ctx.Response.WriteAsJsonAsync(new ProblemDetails
        {
            Status = 500,
            Title = "An unexpected error occurred",
            Extensions = { ["traceId"] = ctx.TraceIdentifier }
        }, ct);
        return true;
    }
}
""",
    "Program.cs": r"""using Catalog.Api;
using Catalog.Api.Infrastructure;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();
builder.Services.AddHttpClient<SupplierClient>();
builder.Services.AddSingleton<ProductStore>();
var app = builder.Build();
app.UseExceptionHandler();

app.MapPost("/import/{supplier}", async (string supplier, SupplierClient client, ProductStore store) =>
{
    var products = await client.GetProductsAsync(supplier);
    foreach (var p in products)
        await store.UpsertAsync(p);
    return Results.Ok(new { imported = products.Count });
});

app.Run();
""",
}, problem=False)

case("cs-k03-clean-filter", 3, {
    "Filters/ApiExceptionFilter.cs": r"""using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Hr.Api.Filters;

public class ApiExceptionFilter : IExceptionFilter
{
    private readonly ILogger<ApiExceptionFilter> _logger;
    public ApiExceptionFilter(ILogger<ApiExceptionFilter> logger) => _logger = logger;

    public void OnException(ExceptionContext context)
    {
        _logger.LogError(context.Exception, "Unhandled action exception");
        context.Result = new ObjectResult(new { error = "Unexpected error" }) { StatusCode = 500 };
        context.ExceptionHandled = true;
    }
}
""",
    "Controllers/EmployeesController.cs": r"""using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Hr.Api.Controllers;

[ApiController]
[Route("api/employees")]
public class EmployeesController(HrContext db) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> List(int page = 1)
    {
        var items = await db.Employees.OrderBy(e => e.LastName)
            .Skip((page - 1) * 50).Take(50).ToListAsync();
        return Ok(items);
    }
}
""",
    "Program.cs": r"""using Hr.Api.Filters;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(o => o.Filters.Add<ApiExceptionFilter>());
builder.Services.AddDbContext<HrContext>();
var app = builder.Build();
app.MapControllers();
app.Run();
""",
}, problem=False)

# =====================================================================
# Kind 4 - error handler registered wrongly so it never runs
# =====================================================================

case("node-k04-a", 4, {
    "package.json": EXPRESS4,
    "app.js": r"""const express = require('express');
const helmet = require('helmet');
const logger = require('./lib/logger');
const accounts = require('./routes/accounts');

const app = express();
app.use(helmet());
app.use(express.json());
app.use('/accounts', accounts);

app.use((err, req, res) => { «BUG»
  logger.error(err);
  res.status(err.statusCode || 500).json({ error: 'Something went wrong' });
});

module.exports = app;
""",
})

case("node-k04-b", 4, {
    "package.json": EXPRESS4,
    "src/server.js": r"""const express = require('express');
const cors = require('cors');
const { errorHandler } = require('./middleware/errors');
const invoiceRoutes = require('./routes/invoices');
const customerRoutes = require('./routes/customers');

const app = express();
app.use(cors());
app.use(express.json());
app.use(errorHandler); «BUG»

app.use('/api/invoices', invoiceRoutes);
app.use('/api/customers', customerRoutes);

app.listen(process.env.PORT || 4000);
""",
    "src/middleware/errors.js": r"""function errorHandler(err, req, res, next) {
  console.error(err);
  res.status(500).json({ message: 'Internal Server Error' });
}
module.exports = { errorHandler };
""",
})

case("cs-k04-a", 4, {
    "Program.cs": r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddProblemDetails();
builder.Services.AddDbContext<LogisticsContext>();

var app = builder.Build();

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.UseEndpoints(endpoints =>
{
    endpoints.MapControllers();
    endpoints.MapHealthChecks("/health");
});

app.UseExceptionHandler("/error"); «BUG»

app.Run();
""",
})

# --- kind 4 clean ---

case("node-k04-clean-helper", 4, {
    "package.json": EXPRESS4,
    "src/app.js": r"""const express = require('express');
const { registerRoutes } = require('./routes');
const { registerErrorHandlers } = require('./errors');

function buildApp() {
  const app = express();
  app.use(express.json());
  registerRoutes(app);
  registerErrorHandlers(app);
  return app;
}

module.exports = { buildApp };
""",
    "src/routes/index.js": r"""function registerRoutes(app) {
  app.use('/api/shipments', require('./shipments'));
  app.use('/api/carriers', require('./carriers'));
}
module.exports = { registerRoutes };
""",
    "src/errors.js": r"""const logger = require('./logger');

function notFound(req, res) {
  res.status(404).json({ error: 'not_found' });
}

function onError(err, req, res, next) {
  logger.error({ err }, 'unhandled');
  res.status(err.status || 500).json({ error: 'internal_error' });
}

function registerErrorHandlers(app) {
  app.use(notFound);
  app.use(onError);
}

module.exports = { registerErrorHandlers };
""",
}, problem=False)

case("node-k04-clean-unused-next", 4, {
    "package.json": EXPRESS4,
    "app.js": r"""const express = require('express');
const app = express();

app.use(express.json());
app.use('/v1/payments', require('./routes/payments'));

// eslint-disable-next-line no-unused-vars
app.use(function handleErrors(err, req, res, _next) {
  req.log.error({ err }, 'payment api error');
  const status = err.expose ? err.status : 500;
  res.status(status).json({ error: status === 500 ? 'Internal error' : err.message });
});

module.exports = app;
""",
}, problem=False)

case("node-k04-clean-3param-mw", 4, {
    "package.json": EXPRESS4,
    "app.js": r"""const express = require('express');
const { randomUUID } = require('crypto');
const logger = require('./logger');

const app = express();

app.use((req, res, next) => {
  req.id = req.get('x-request-id') || randomUUID();
  res.set('x-request-id', req.id);
  next();
});

app.use(function timing(req, res, next) {
  const start = process.hrtime.bigint();
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    logger.info({ id: req.id, path: req.path, ms }, 'request');
  });
  next();
});

app.use('/api', require('./routes'));

app.use((err, req, res, next) => {
  logger.error({ err, id: req.id });
  res.status(500).json({ error: 'internal', requestId: req.id });
});

module.exports = app;
""",
}, problem=False)

case("cs-k04-clean-order", 4, {
    "Program.cs": r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddProblemDetails();
builder.Services.AddDbContext<LogisticsContext>();

var app = builder.Build();

app.UseExceptionHandler("/error");
app.UseHsts();
app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.Map("/error", (HttpContext ctx) => Results.Problem(
    title: "Unexpected error",
    extensions: new Dictionary<string, object?> { ["traceId"] = ctx.TraceIdentifier }));

app.MapControllers();
app.MapHealthChecks("/health");

app.Run();
""",
}, problem=False)

# =====================================================================
# Kind 5 - caught error swallowed
# =====================================================================

case("cs-k05-a", 5, {
    "Services/CrmSyncService.cs": r"""using System.Net.Http.Json;

namespace Sales.Api.Services;

public class CrmSyncService : ICrmSyncService
{
    private readonly HttpClient _http;
    private readonly SalesContext _db;

    public CrmSyncService(HttpClient http, SalesContext db)
    {
        _http = http;
        _db = db;
    }

    public async Task PushLeadAsync(Guid leadId, CancellationToken ct)
    {
        var lead = await _db.Leads.FindAsync(new object[] { leadId }, ct);
        if (lead is null) return;

        try
        {
            var resp = await _http.PostAsJsonAsync("/v2/leads", LeadPayload.From(lead), ct);
            resp.EnsureSuccessStatusCode();
            lead.CrmSyncedAt = DateTime.UtcNow;
        }
        catch (HttpRequestException) «BUG»
        {
            return;
        }

        await _db.SaveChangesAsync(ct);
    }
}
""",
})

case("node-k05-a", 5, {
    "package.json": EXPRESS4,
    "routes/profile.js": r"""const express = require('express');
const User = require('../models/User');
const router = express.Router();

router.put('/me', async (req, res) => {
  try {
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { displayName: req.body.displayName, bio: req.body.bio },
      { new: true, runValidators: true }
    );
    res.json(user);
  } catch (err) { «BUG»
    if (process.env.DEBUG_PROFILE) {
      // TODO: handle validation errors properly
    }
  }
});

module.exports = router;
""",
})

case("node-k05-b", 5, {
    "package.json": EXPRESS4,
    "routes/uploads.js": r"""const express = require('express');
const multer = require('multer');
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage() });
const s3 = new S3Client({ region: process.env.AWS_REGION });

router.post('/avatar', upload.single('file'), (req, res) => {
  const key = `avatars/${req.user.id}.png`;
  s3.send(new PutObjectCommand({
    Bucket: process.env.BUCKET,
    Key: key,
    Body: req.file.buffer,
    ContentType: req.file.mimetype,
  }))
    .then(() => res.json({ key }))
    .catch(() => {}); «BUG»
});

module.exports = router;
""",
})

case("php-k05-a", 5, {
    "app/Http/Controllers/NewsletterController.php": r"""<?php

namespace App\Http\Controllers;

use App\Services\MailchimpClient;
use Illuminate\Http\Request;

class NewsletterController extends Controller
{
    public function __construct(private MailchimpClient $mailchimp) {}

    public function subscribe(Request $request)
    {
        $validated = $request->validate(['email' => 'required|email']);

        try {
            $this->mailchimp->addMember(config('services.mailchimp.list'), $validated['email']);
        } catch (\Exception $e) { «BUG»
            $failed = true;
        }

        return back()->with('status', 'Thanks for subscribing!');
    }
}
""",
})

# --- kind 5 clean ---

case("cs-k05-clean-rethrow", 5, {
    "Services/LedgerService.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Finance.Api.Services;

public class LedgerService
{
    private readonly FinanceContext _db;
    private readonly ILogger<LedgerService> _logger;

    public LedgerService(FinanceContext db, ILogger<LedgerService> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task PostEntryAsync(LedgerEntry entry, CancellationToken ct)
    {
        try
        {
            _db.Entries.Add(entry);
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException ex)
        {
            _logger.LogWarning(ex, "Concurrency conflict posting entry {EntryId}", entry.Id);
            throw;
        }
    }
}
""",
}, problem=False)

case("node-k05-clean-forward", 5, {
    "package.json": EXPRESS4,
    "routes/profile.js": r"""const express = require('express');
const User = require('../models/User');
const router = express.Router();

router.put('/me', async (req, res, next) => {
  try {
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { displayName: req.body.displayName },
      { new: true, runValidators: true }
    );
    res.json(user);
  } catch (err) {
    if (err.name === 'ValidationError') {
      return res.status(400).json({ error: err.message });
    }
    next(err);
  }
});

module.exports = router;
""",
}, problem=False)

case("node-k05-clean-intentional", 5, {
    "package.json": EXPRESS4,
    "services/catalog.js": r"""const redis = require('../lib/redis');
const db = require('../lib/db');
const logger = require('../lib/logger');

async function getCategory(slug) {
  let cached = null;
  try {
    cached = await redis.get(`cat:${slug}`);
  } catch (err) {
    // Cache is optional: a Redis outage must not break reads. Fall through to DB.
    logger.debug({ err }, 'category cache unavailable');
  }
  if (cached) return JSON.parse(cached);

  const category = await db('categories').where({ slug }).first();
  if (category) {
    redis.set(`cat:${slug}`, JSON.stringify(category), 'EX', 300).catch(() => {
      // best-effort cache fill; ignore failures
    });
  }
  return category;
}

module.exports = { getCategory };
""",
}, problem=False)

case("php-k05-clean-cleanup", 5, {
    "app/Services/ReportExporter.php": r"""<?php

namespace App\Services;

use Illuminate\Support\Facades\Storage;

class ReportExporter
{
    public function export(array $rows): string
    {
        $tmp = tempnam(sys_get_temp_dir(), 'rpt');
        $fh = fopen($tmp, 'w');
        try {
            foreach ($rows as $row) {
                fputcsv($fh, $row);
            }
        } finally {
            fclose($fh);
        }

        $path = Storage::disk('s3')->putFile('reports', $tmp);

        try {
            unlink($tmp);
        } catch (\Throwable $e) {
            // Best-effort temp cleanup: the OS purges the temp dir anyway.
        }

        return $path;
    }
}
""",
}, problem=False)

# =====================================================================
# Kind 6 - fire-and-forget work with no failure observation
# =====================================================================

case("node-k06-a", 6, {
    "package.json": EXPRESS5,
    "src/routes/auth.js": r"""import { Router } from 'express';
import bcrypt from 'bcrypt';
import { prisma } from '../db.js';
import { sendWelcomeEmail } from '../mail/welcome.js';
import { trackSignup } from '../analytics.js';

export const auth = Router();

auth.post('/register', async (req, res) => {
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 12);
  const user = await prisma.user.create({ data: { email, passwordHash: hash } });

  sendWelcomeEmail(user.email, user.id); «BUG»
  await trackSignup(user.id);

  res.status(201).json({ id: user.id, email: user.email });
});
""",
})

case("cs-k06-a", 6, {
    "Controllers/ExportsController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Analytics.Api.Controllers;

[ApiController]
[Route("api/exports")]
public class ExportsController : ControllerBase
{
    private readonly IReportGenerator _generator;
    private readonly IBlobStore _blobs;

    public ExportsController(IReportGenerator generator, IBlobStore blobs)
    {
        _generator = generator;
        _blobs = blobs;
    }

    [HttpPost("{datasetId:int}")]
    public IActionResult Start(int datasetId)
    {
        var exportId = Guid.NewGuid();
        _ = Task.Run(async () => «BUG»
        {
            var file = await _generator.BuildCsvAsync(datasetId);
            await _blobs.UploadAsync($"exports/{exportId}.csv", file);
        });
        return Accepted(new { exportId });
    }
}
""",
})

case("cs-k06-b", 6, {
    "Services/InventorySync.cs": r"""namespace Warehouse.Api.Services;

public class InventorySync
{
    private readonly IErpClient _erp;
    private readonly WarehouseContext _db;

    public InventorySync(IErpClient erp, WarehouseContext db)
    {
        _erp = erp;
        _db = db;
    }

    public async void SyncSku(string sku) «BUG»
    {
        var level = await _erp.GetStockLevelAsync(sku);
        var item = _db.Items.Single(i => i.Sku == sku);
        item.OnHand = level.Quantity;
        await _db.SaveChangesAsync();
    }
}
""",
    "Controllers/ItemsController.cs": r"""using Microsoft.AspNetCore.Mvc;
using Warehouse.Api.Services;

[ApiController]
[Route("api/items")]
public class ItemsController(InventorySync sync) : ControllerBase
{
    [HttpPost("{sku}/refresh")]
    public IActionResult Refresh(string sku)
    {
        sync.SyncSku(sku);
        return Accepted();
    }
}
""",
})

# --- kind 6 clean ---

case("node-k06-clean-catch", 6, {
    "package.json": EXPRESS5,
    "src/routes/auth.js": r"""import { Router } from 'express';
import bcrypt from 'bcrypt';
import { prisma } from '../db.js';
import { sendWelcomeEmail } from '../mail/welcome.js';
import { logger } from '../logger.js';

export const auth = Router();

auth.post('/register', async (req, res) => {
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 12);
  const user = await prisma.user.create({ data: { email, passwordHash: hash } });

  sendWelcomeEmail(user.email, user.id).catch((err) =>
    logger.warn({ err, userId: user.id }, 'welcome email failed')
  );

  res.status(201).json({ id: user.id, email: user.email });
});
""",
}, problem=False)

case("node-k06-clean-helper", 6, {
    "package.json": EXPRESS4,
    "lib/background.js": r"""const logger = require('./logger');

function runInBackground(label, fn) {
  setImmediate(async () => {
    try {
      await fn();
    } catch (err) {
      logger.error({ err, label }, 'background task failed');
    }
  });
}

module.exports = { runInBackground };
""",
    "routes/orders.js": r"""const express = require('express');
const { runInBackground } = require('../lib/background');
const { Order } = require('../models');
const { notifyWarehouse } = require('../services/warehouse');

const router = express.Router();

router.post('/:id/ship', async (req, res, next) => {
  try {
    const order = await Order.findByPk(req.params.id);
    if (!order) return res.sendStatus(404);
    await order.update({ status: 'shipped' });
    runInBackground('notify-warehouse', () => notifyWarehouse(order.id));
    res.json(order);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
}, problem=False)

case("node-k06-clean-loop-await", 6, {
    "package.json": EXPRESS5,
    "src/jobs/reminders.js": r"""import { prisma } from '../db.js';
import { sendReminder } from '../mail/reminder.js';

export async function sendDueReminders(now = new Date()) {
  const due = await prisma.appointment.findMany({
    where: { startsAt: { lte: new Date(now.getTime() + 86400000) }, reminded: false },
  });

  for (const appt of due) {
    await sendReminder(appt.patientEmail, appt);
    await prisma.appointment.update({ where: { id: appt.id }, data: { reminded: true } });
  }

  return due.length;
}
""",
}, problem=False)

case("cs-k06-clean-eventhandler", 6, {
    "Services/PrinterMonitor.cs": r"""namespace Pos.Agent.Services;

public sealed class PrinterMonitor : IDisposable
{
    private readonly FileSystemWatcher _watcher;
    private readonly IReceiptUploader _uploader;
    private readonly ILogger<PrinterMonitor> _logger;

    public PrinterMonitor(IReceiptUploader uploader, ILogger<PrinterMonitor> logger, string spoolDir)
    {
        _uploader = uploader;
        _logger = logger;
        _watcher = new FileSystemWatcher(spoolDir, "*.json");
        _watcher.Created += OnReceiptCreated;
        _watcher.EnableRaisingEvents = true;
    }

    private async void OnReceiptCreated(object? sender, FileSystemEventArgs e)
    {
        try
        {
            await _uploader.UploadAsync(e.FullPath);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to upload receipt {File}", e.Name);
        }
    }

    public void Dispose() => _watcher.Dispose();
}
""",
}, problem=False)

case("cs-k06-clean-queue", 6, {
    "Controllers/ExportsController.cs": r"""using System.Threading.Channels;
using Microsoft.AspNetCore.Mvc;

namespace Analytics.Api.Controllers;

[ApiController]
[Route("api/exports")]
public class ExportsController(Channel<ExportRequest> queue) : ControllerBase
{
    [HttpPost("{datasetId:int}")]
    public async Task<IActionResult> Start(int datasetId, CancellationToken ct)
    {
        var exportId = Guid.NewGuid();
        await queue.Writer.WriteAsync(new ExportRequest(exportId, datasetId), ct);
        return Accepted(new { exportId });
    }
}
""",
    "Workers/ExportWorker.cs": r"""using System.Threading.Channels;

public class ExportWorker(Channel<ExportRequest> queue, IServiceScopeFactory scopes, ILogger<ExportWorker> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var req in queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var scope = scopes.CreateScope();
                var gen = scope.ServiceProvider.GetRequiredService<IReportGenerator>();
                await gen.RunExportAsync(req, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Export {ExportId} failed", req.ExportId);
            }
        }
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
}, problem=False)

# =====================================================================
# Kind 7 - rethrow that destroys the original trace
# =====================================================================

case("cs-k07-a", 7, {
    "Services/ShippingQuoteService.cs": r"""namespace Shop.Api.Services;

public class ShippingQuoteService
{
    private readonly ICarrierApi _carrier;
    private readonly ILogger<ShippingQuoteService> _logger;

    public ShippingQuoteService(ICarrierApi carrier, ILogger<ShippingQuoteService> logger)
    {
        _carrier = carrier;
        _logger = logger;
    }

    public async Task<decimal> QuoteAsync(Address to, decimal weightKg)
    {
        try
        {
            var quote = await _carrier.GetRateAsync(to.PostalCode, weightKg);
            return quote.Amount;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Carrier quote failed for {Zip}", to.PostalCode);
            throw ex; «BUG»
        }
    }
}
""",
})

case("cs-k07-b", 7, {
    "Payments/StripePaymentGateway.cs": r"""using Stripe;

namespace Checkout.Payments;

public class StripePaymentGateway : IPaymentGateway
{
    private readonly PaymentIntentService _intents;

    public StripePaymentGateway(PaymentIntentService intents) => _intents = intents;

    public async Task<string> ChargeAsync(long amountCents, string currency, string paymentMethodId)
    {
        try
        {
            var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
            {
                Amount = amountCents,
                Currency = currency,
                PaymentMethod = paymentMethodId,
                Confirm = true,
            });
            return intent.Id;
        }
        catch (StripeException se)
        {
            throw new PaymentFailedException($"Charge failed: {se.StripeError?.Code}"); «BUG»
        }
    }
}
""",
})

case("php-k07-a", 7, {
    "app/Services/ErpOrderSync.php": r"""<?php

namespace App\Services;

use App\Exceptions\OrderSyncException;
use App\Models\Order;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;

class ErpOrderSync
{
    public function __construct(private Client $http) {}

    public function push(Order $order): void
    {
        try {
            $this->http->post('/api/orders', [
                'json' => $order->toErpPayload(),
                'timeout' => 10,
            ]);
            $order->update(['erp_synced_at' => now()]);
        } catch (GuzzleException $e) {
            throw new OrderSyncException("Order {$order->id} sync failed: " . $e->getMessage()); «BUG»
        }
    }
}
""",
})

# --- kind 7 clean ---

case("cs-k07-clean-inner", 7, {
    "Payments/StripePaymentGateway.cs": r"""using Stripe;

namespace Checkout.Payments;

public class StripePaymentGateway : IPaymentGateway
{
    private readonly PaymentIntentService _intents;

    public StripePaymentGateway(PaymentIntentService intents) => _intents = intents;

    public async Task<string> ChargeAsync(long amountCents, string currency, string paymentMethodId)
    {
        try
        {
            var intent = await _intents.CreateAsync(new PaymentIntentCreateOptions
            {
                Amount = amountCents,
                Currency = currency,
                PaymentMethod = paymentMethodId,
                Confirm = true,
            });
            return intent.Id;
        }
        catch (StripeException ex)
        {
            throw new PaymentFailedException($"Charge failed: {ex.StripeError?.Code}", ex);
        }
    }
}
""",
}, problem=False)

case("php-k07-clean-previous", 7, {
    "app/Services/ErpOrderSync.php": r"""<?php

namespace App\Services;

use App\Exceptions\OrderSyncException;
use App\Models\Order;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;

class ErpOrderSync
{
    public function __construct(private Client $http) {}

    public function push(Order $order): void
    {
        try {
            $this->http->post('/api/orders', ['json' => $order->toErpPayload()]);
            $order->update(['erp_synced_at' => now()]);
        } catch (GuzzleException $e) {
            throw new OrderSyncException("Order {$order->id} sync failed", previous: $e);
        }
    }
}
""",
}, problem=False)

# =====================================================================
# Kind 8 - callback error argument ignored (Node)
# =====================================================================

case("node-k08-a", 8, {
    "package.json": EXPRESS4,
    "routes/templates.js": r"""const express = require('express');
const fs = require('fs');
const path = require('path');

const router = express.Router();
const TEMPLATE_DIR = path.join(__dirname, '..', 'templates');

router.get('/:name', (req, res) => {
  const safeName = path.basename(req.params.name);
  const file = path.join(TEMPLATE_DIR, `${safeName}.json`);

  fs.readFile(file, 'utf8', (err, contents) => { «BUG»
    const template = JSON.parse(contents);
    res.json({ name: safeName, fields: template.fields, version: template.version });
  });
});

module.exports = router;
""",
})

case("node-k08-b", 8, {
    "package.json": EXPRESS4,
    "routes/stats.js": r"""const express = require('express');
const { Pool } = require('pg');

const pool = new Pool();
const router = express.Router();

router.get('/daily', (req, res) => {
  const day = req.query.day || new Date().toISOString().slice(0, 10);
  pool.query(
    'SELECT channel, count(*)::int AS visits FROM visits WHERE day = $1 GROUP BY channel',
    [day],
    (error, result) => { «BUG»
      res.json({ day, channels: result.rows });
    }
  );
});

module.exports = router;
""",
})

case("node-k08-c", 8, {
    "package.json": r"""{
  "name": "legacy-api",
  "dependencies": {
    "express": "^4.17.1",
    "mongoose": "^5.13.20"
  }
}
""",
    "controllers/userController.js": r"""const User = require('../models/user');

exports.show = function (req, res, next) {
  User.findById(req.params.id, function (err, user) { «BUG»
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }
    res.json({
      id: user._id,
      name: user.name,
      email: user.email,
      roles: user.roles,
    });
  });
};
""",
})

# --- kind 8 clean ---

case("node-k08-clean-a", 8, {
    "package.json": EXPRESS4,
    "routes/stats.js": r"""const express = require('express');
const fs = require('fs');
const { Pool } = require('pg');

const pool = new Pool();
const router = express.Router();

router.get('/daily', (req, res, next) => {
  const day = req.query.day || new Date().toISOString().slice(0, 10);
  pool.query(
    'SELECT channel, count(*)::int AS visits FROM visits WHERE day = $1 GROUP BY channel',
    [day],
    (err, result) => {
      if (err) return next(err);
      res.json({ day, channels: result.rows });
    }
  );
});

router.get('/legend', (req, res, next) => {
  fs.readFile(`${__dirname}/legend.json`, 'utf8', function (error, data) {
    if (error) {
      next(error);
      return;
    }
    res.type('json').send(data);
  });
});

module.exports = router;
""",
}, problem=False)

# =====================================================================
# Kind 9 - background loop dies on first failure / retries forever
# =====================================================================

case("cs-k09-a", 9, {
    "Workers/OutboxPublisher.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Orders.Worker;

public class OutboxPublisher : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IMessageBus _bus;

    public OutboxPublisher(IServiceScopeFactory scopes, IMessageBus bus)
    {
        _scopes = scopes;
        _bus = bus;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested) «BUG»
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<OrdersContext>();
            var pending = await db.Outbox.Where(m => m.SentAt == null)
                .OrderBy(m => m.CreatedAt).Take(100).ToListAsync(stoppingToken);

            foreach (var msg in pending)
            {
                await _bus.PublishAsync(msg.Topic, msg.Payload, stoppingToken);
                msg.SentAt = DateTime.UtcNow;
            }
            await db.SaveChangesAsync(stoppingToken);
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
""",
})

case("node-k09-a", 9, {
    "package.json": EXPRESS4,
    "worker/consumer.js": r"""const { SQSClient, ReceiveMessageCommand, DeleteMessageCommand } = require('@aws-sdk/client-sqs');
const { processInvoice } = require('../services/invoices');
const logger = require('../lib/logger');

const sqs = new SQSClient({});
const QueueUrl = process.env.INVOICE_QUEUE_URL;

async function run() {
  logger.info('invoice consumer started');
  for (;;) { «BUG»
    const { Messages = [] } = await sqs.send(
      new ReceiveMessageCommand({ QueueUrl, MaxNumberOfMessages: 10, WaitTimeSeconds: 20 })
    );
    for (const m of Messages) {
      await processInvoice(JSON.parse(m.Body));
      await sqs.send(new DeleteMessageCommand({ QueueUrl, ReceiptHandle: m.ReceiptHandle }));
    }
  }
}

run().catch((err) => {
  logger.error({ err }, 'consumer stopped');
});
""",
})

case("php-k09-a", 9, {
    "app/Console/Commands/PushTelemetry.php": r"""<?php

namespace App\Console\Commands;

use App\Services\TelemetryClient;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

class PushTelemetry extends Command
{
    protected $signature = 'telemetry:push';
    protected $description = 'Push buffered telemetry rows to the collector';

    public function handle(TelemetryClient $client): int
    {
        $batch = DB::table('telemetry_buffer')->orderBy('id')->limit(500)->get();
        if ($batch->isEmpty()) {
            return self::SUCCESS;
        }

        while (! $client->send($batch->toArray())) { «BUG»
            $this->warn('collector rejected batch, retrying');
        }

        DB::table('telemetry_buffer')->whereIn('id', $batch->pluck('id'))->delete();
        return self::SUCCESS;
    }
}
""",
})

# --- kind 9 clean ---

case("cs-k09-clean-worker", 9, {
    "Workers/OutboxPublisher.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Orders.Worker;

public class OutboxPublisher(IServiceScopeFactory scopes, IMessageBus bus, ILogger<OutboxPublisher> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<OrdersContext>();
                var pending = await db.Outbox.Where(m => m.SentAt == null)
                    .Take(100).ToListAsync(stoppingToken);
                foreach (var msg in pending)
                {
                    await bus.PublishAsync(msg.Topic, msg.Payload, stoppingToken);
                    msg.SentAt = DateTime.UtcNow;
                }
                await db.SaveChangesAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Outbox publish iteration failed");
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
""",
}, problem=False)

case("node-k09-clean-worker", 9, {
    "package.json": EXPRESS4,
    "worker/consumer.js": r"""const { setTimeout: sleep } = require('timers/promises');
const queue = require('../lib/queue');
const { processInvoice } = require('../services/invoices');
const logger = require('../lib/logger');

let stopping = false;
process.on('SIGTERM', () => { stopping = true; });

async function run() {
  let failures = 0;
  while (!stopping) {
    try {
      const batch = await queue.receive(10);
      for (const msg of batch) {
        await processInvoice(msg.body);
        await queue.ack(msg);
      }
      failures = 0;
    } catch (err) {
      failures += 1;
      logger.error({ err, failures }, 'consumer iteration failed');
      await sleep(Math.min(30000, 500 * 2 ** failures));
    }
  }
  logger.info('consumer stopped cleanly');
}

module.exports = { run };
""",
}, problem=False)

case("php-k09-clean-retry", 9, {
    "app/Console/Commands/PushTelemetry.php": r"""<?php

namespace App\Console\Commands;

use App\Services\TelemetryClient;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

class PushTelemetry extends Command
{
    protected $signature = 'telemetry:push';

    public function handle(TelemetryClient $client): int
    {
        $batch = DB::table('telemetry_buffer')->orderBy('id')->limit(500)->get();
        if ($batch->isEmpty()) {
            return self::SUCCESS;
        }

        try {
            retry(5, fn () => $client->sendOrFail($batch->toArray()), fn ($attempt) => $attempt * 1000);
        } catch (\Throwable $e) {
            Log::error('Telemetry push failed after retries', ['exception' => $e]);
            return self::FAILURE;
        }

        DB::table('telemetry_buffer')->whereIn('id', $batch->pluck('id'))->delete();
        return self::SUCCESS;
    }
}
""",
}, problem=False)

# =====================================================================
# Kind 10 - catch-all hides cancellation / masks real failures
# =====================================================================

case("cs-k10-a", 10, {
    "Controllers/SearchController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Docs.Api.Controllers;

[ApiController]
[Route("api/search")]
public class SearchController : ControllerBase
{
    private readonly ISearchIndex _index;
    private readonly ILogger<SearchController> _logger;

    public SearchController(ISearchIndex index, ILogger<SearchController> logger)
    {
        _index = index;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> Query([FromQuery] string q, CancellationToken ct)
    {
        try
        {
            var hits = await _index.SearchAsync(q, top: 25, ct);
            return Ok(hits);
        }
        catch (Exception) «BUG»
        {
            _logger.LogInformation("Search for {Query} was cancelled by the client", q);
            return StatusCode(499);
        }
    }
}
""",
})

case("cs-k10-b", 10, {
    "Endpoints/GeoEndpoints.cs": r"""namespace Delivery.Api.Endpoints;

public static class GeoEndpoints
{
    public static void MapGeo(this IEndpointRouteBuilder app)
    {
        app.MapGet("/geo/route", async (double fromLat, double fromLng, double toLat, double toLng,
            IRoutingClient routing, ILogger<RoutingClientLog> log, CancellationToken ct) =>
        {
            try
            {
                var route = await routing.GetRouteAsync(fromLat, fromLng, toLat, toLng, ct);
                return Results.Ok(route);
            }
            catch (OperationCanceledException) «BUG»
            {
                log.LogDebug("Route request aborted by caller");
                return Results.StatusCode(499);
            }
        });
    }
}
""",
    "Program.cs": r"""using Delivery.Api.Endpoints;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient<IRoutingClient, OsrmRoutingClient>(c => c.Timeout = TimeSpan.FromSeconds(3));
var app = builder.Build();
app.UseExceptionHandler();
app.MapGeo();
app.Run();
""",
})

case("node-k10-a", 10, {
    "package.json": EXPRESS5,
    "src/routes/preview.js": r"""import { Router } from 'express';
import { renderPreview } from '../services/renderer.js';

export const preview = Router();

preview.get('/:docId', async (req, res) => {
  const controller = new AbortController();
  req.on('close', () => controller.abort());

  try {
    const pdf = await renderPreview(req.params.docId, { signal: controller.signal });
    res.type('application/pdf').send(pdf);
  } catch (err) { «BUG»
    res.status(499).end();
  }
});
""",
})

# --- kind 10 clean ---

case("cs-k10-clean-when", 10, {
    "Controllers/SearchController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Docs.Api.Controllers;

[ApiController]
[Route("api/search")]
public class SearchController(ISearchIndex index, ILogger<SearchController> logger) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> Query([FromQuery] string q, CancellationToken ct)
    {
        try
        {
            var hits = await index.SearchAsync(q, top: 25, ct);
            return Ok(hits);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            logger.LogDebug("Search for {Query} cancelled by client", q);
            return StatusCode(499);
        }
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
}, problem=False)

case("node-k10-clean-abort", 10, {
    "package.json": EXPRESS5,
    "src/routes/preview.js": r"""import { Router } from 'express';
import { renderPreview } from '../services/renderer.js';

export const preview = Router();

preview.get('/:docId', async (req, res, next) => {
  const controller = new AbortController();
  req.on('close', () => controller.abort());

  try {
    const pdf = await renderPreview(req.params.docId, { signal: controller.signal });
    res.type('application/pdf').send(pdf);
  } catch (err) {
    if (err.name === 'AbortError' && controller.signal.aborted) {
      return res.status(499).end();
    }
    next(err);
  }
});
""",
}, problem=False)

# =====================================================================
# Kind 11 - expected failures mapped to 500 / unexpected as expected
# =====================================================================

case("cs-k11-a", 11, {
    "Controllers/OrdersController.cs": r"""using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Api.Controllers;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopContext _db;

    public OrdersController(ShopContext db) => _db = db;

    [HttpGet("{id:int}")]
    public async Task<ActionResult<OrderDto>> Get(int id)
    {
        var order = await _db.Orders
            .Include(o => o.Lines)
            .AsNoTracking()
            .FirstAsync(o => o.Id == id); «BUG»

        return new OrderDto(order.Id, order.Status, order.Lines.Sum(l => l.Total));
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
})

case("php-k11-a", 11, {
    "app/Http/Controllers/InvoiceController.php": r"""<?php

namespace App\Http\Controllers;

use App\Http\Resources\InvoiceResource;
use App\Models\Invoice;

class InvoiceController extends Controller
{
    public function showByNumber(string $number)
    {
        $invoice = Invoice::where('number', $number)
            ->where('tenant_id', auth()->user()->tenant_id)
            ->first(); «BUG»

        return new InvoiceResource($invoice->load(['lines', 'customer']));
    }
}
""",
})

case("node-k11-a", 11, {
    "package.json": EXPRESS4,
    "routes/users.js": r"""const express = require('express');
const { User } = require('../models');

const router = express.Router();

router.get('/:id', async (req, res) => {
  try {
    const user = await User.findByPk(req.params.id, {
      attributes: ['id', 'name', 'email', 'createdAt'],
      include: ['team'],
      rejectOnEmpty: true,
    });
    res.json(user);
  } catch (err) { «BUG»
    res.status(404).json({ message: 'User not found' });
  }
});

module.exports = router;
""",
})

# --- kind 11 clean ---

case("cs-k11-clean-mapping", 11, {
    "Infrastructure/DomainExceptionHandler.cs": r"""using Microsoft.AspNetCore.Diagnostics;

namespace Shop.Api.Infrastructure;

public class DomainExceptionHandler(ILogger<DomainExceptionHandler> logger) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext ctx, Exception ex, CancellationToken ct)
    {
        var (status, title) = ex switch
        {
            NotFoundException => (404, "Resource not found"),
            ValidationException => (400, "Validation failed"),
            ConcurrencyConflictException => (409, "Conflict"),
            _ => (500, "Unexpected error"),
        };

        if (status == 500)
            logger.LogError(ex, "Unhandled exception");

        ctx.Response.StatusCode = status;
        await ctx.Response.WriteAsJsonAsync(new { title, status, traceId = ctx.TraceIdentifier }, ct);
        return true;
    }
}
""",
    "Program.cs": r"""using Shop.Api.Infrastructure;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddExceptionHandler<DomainExceptionHandler>();
builder.Services.AddProblemDetails();
var app = builder.Build();
app.UseExceptionHandler();
app.MapControllers();
app.Run();
""",
}, problem=False)

case("php-k11-clean-findorfail", 11, {
    "app/Http/Controllers/InvoiceController.php": r"""<?php

namespace App\Http\Controllers;

use App\Http\Resources\InvoiceResource;
use App\Models\Invoice;

class InvoiceController extends Controller
{
    public function showByNumber(string $number)
    {
        $invoice = Invoice::where('number', $number)
            ->where('tenant_id', auth()->user()->tenant_id)
            ->firstOrFail();

        $this->authorize('view', $invoice);

        return new InvoiceResource($invoice->load(['lines', 'customer']));
    }

    public function show(Invoice $invoice)
    {
        $this->authorize('view', $invoice);
        return new InvoiceResource($invoice);
    }
}
""",
}, problem=False)

case("node-k11-clean-mapping", 11, {
    "package.json": EXPRESS4,
    "routes/users.js": r"""const express = require('express');
const { User } = require('../models');
const { EmptyResultError, ValidationError } = require('sequelize');

const router = express.Router();

router.get('/:id', async (req, res, next) => {
  try {
    const user = await User.findByPk(req.params.id, { rejectOnEmpty: true });
    res.json(user);
  } catch (err) {
    if (err instanceof EmptyResultError) {
      return res.status(404).json({ message: 'User not found' });
    }
    if (err instanceof ValidationError) {
      return res.status(400).json({ message: 'Invalid id' });
    }
    req.log.error({ err }, 'user lookup failed');
    res.status(500).json({ message: 'Internal error' });
  }
});

module.exports = router;
""",
}, problem=False)

# =====================================================================
# Kind 12 - aggregate outcomes ignored
# =====================================================================

case("node-k12-a", 12, {
    "package.json": EXPRESS5,
    "src/routes/broadcast.js": r"""import { Router } from 'express';
import { prisma } from '../db.js';
import { pushToDevice } from '../push/fcm.js';

export const broadcast = Router();

broadcast.post('/campaigns/:id/send', async (req, res) => {
  const campaign = await prisma.campaign.findUniqueOrThrow({ where: { id: req.params.id } });
  const devices = await prisma.device.findMany({ where: { optedIn: true } });

  await Promise.allSettled( «BUG»
    devices.map((d) => pushToDevice(d.token, campaign.title, campaign.body))
  );

  await prisma.campaign.update({ where: { id: campaign.id }, data: { sentAt: new Date() } });
  res.json({ status: 'sent', recipients: devices.length });
});
""",
})

case("cs-k12-a", 12, {
    "Controllers/CatalogSyncController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Catalog.Api.Controllers;

[ApiController]
[Route("api/catalog/sync")]
public class CatalogSyncController : ControllerBase
{
    private readonly IMarketplaceSync _sync;

    public CatalogSyncController(IMarketplaceSync sync) => _sync = sync;

    [HttpPost]
    public async Task<IActionResult> SyncAll([FromBody] int[] productIds, CancellationToken ct)
    {
        // TrySyncAsync returns false when the marketplace rejects the listing
        var results = await Task.WhenAll(productIds.Select(id => _sync.TrySyncAsync(id, ct))); «BUG»

        return Ok(new
        {
            synced = productIds.Length,
            finishedAt = DateTime.UtcNow,
        });
    }
}
""",
})

case("node-k12-b", 12, {
    "package.json": EXPRESS4,
    "jobs/nightlyInvoices.js": r"""const cron = require('node-cron');
const { Customer } = require('../models');
const { generateAndEmailInvoice } = require('../services/billing');
const logger = require('../lib/logger');

cron.schedule('0 2 * * *', async () => {
  try {
    const customers = await Customer.findAll({ where: { billingDay: new Date().getDate() } });
    const outcomes = await Promise.allSettled(customers.map((c) => generateAndEmailInvoice(c.id))); «BUG»
    logger.info(`nightly invoices done: ${outcomes.length} invoices sent`);
  } catch (err) {
    logger.error({ err }, 'nightly invoice job failed');
  }
});
""",
})

# --- kind 12 clean ---

case("node-k12-clean-inspect", 12, {
    "package.json": EXPRESS5,
    "src/routes/broadcast.js": r"""import { Router } from 'express';
import { prisma } from '../db.js';
import { pushToDevice } from '../push/fcm.js';
import { logger } from '../logger.js';

export const broadcast = Router();

broadcast.post('/campaigns/:id/send', async (req, res) => {
  const campaign = await prisma.campaign.findUnique({ where: { id: req.params.id } });
  if (!campaign) return res.status(404).json({ error: 'campaign_not_found' });
  const devices = await prisma.device.findMany({ where: { optedIn: true } });

  const outcomes = await Promise.allSettled(
    devices.map((d) => pushToDevice(d.token, campaign.title, campaign.body))
  );
  const failed = outcomes
    .map((o, i) => ({ o, device: devices[i] }))
    .filter(({ o }) => o.status === 'rejected');

  for (const { o, device } of failed) {
    logger.warn({ err: o.reason, deviceId: device.id }, 'push failed');
  }

  res.status(failed.length ? 207 : 200).json({
    sent: devices.length - failed.length,
    failed: failed.map(({ device }) => device.id),
  });
});
""",
}, problem=False)

case("cs-k12-clean-inspect", 12, {
    "Controllers/CatalogSyncController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Catalog.Api.Controllers;

[ApiController]
[Route("api/catalog/sync")]
public class CatalogSyncController(IMarketplaceSync sync, ILogger<CatalogSyncController> logger) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> SyncAll([FromBody] int[] productIds, CancellationToken ct)
    {
        var results = await Task.WhenAll(productIds.Select(async id => (id, ok: await sync.TrySyncAsync(id, ct))));
        var failed = results.Where(r => !r.ok).Select(r => r.id).ToArray();

        if (failed.Length > 0)
        {
            logger.LogWarning("Marketplace rejected {Count} products: {Ids}", failed.Length, failed);
            return StatusCode(207, new { synced = results.Length - failed.Length, failed });
        }

        return Ok(new { synced = results.Length });
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
}, problem=False)

# =====================================================================
# Kind 13 - finally that overrides the exception
# =====================================================================

case("node-k13-a", 13, {
    "package.json": EXPRESS4,
    "lib/featureFlags.js": r"""const axios = require('axios');
const logger = require('./logger');

const DEFAULT_FLAGS = Object.freeze({ newCheckout: false, darkMode: true });

async function loadFlags(tenantId) {
  let flags = { ...DEFAULT_FLAGS };
  try {
    const { data } = await axios.get(`${process.env.FLAGS_URL}/tenants/${tenantId}`, {
      timeout: 2000,
    });
    flags = { ...flags, ...data.flags };
    logger.debug({ tenantId }, 'flags loaded');
  } finally {
    return flags; «BUG»
  }
}

module.exports = { loadFlags };
""",
})

case("cs-k13-a", 13, {
    "Services/DocumentLockService.cs": r"""namespace Docs.Api.Services;

public class DocumentLockService
{
    private readonly IDistributedLock _locks;
    private readonly IDocumentRepository _docs;

    public DocumentLockService(IDistributedLock locks, IDocumentRepository docs)
    {
        _locks = locks;
        _docs = docs;
    }

    public async Task SaveRevisionAsync(Guid docId, string content, CancellationToken ct)
    {
        var handle = await _locks.AcquireAsync($"doc:{docId}", TimeSpan.FromSeconds(30), ct);
        try
        {
            await _docs.AppendRevisionAsync(docId, content, ct);
        }
        finally
        {
            var released = await handle.ReleaseAsync();
            if (!released)
                throw new InvalidOperationException($"Lock for {docId} was lost before release"); «BUG»
        }
    }
}
""",
})

case("php-k13-a", 13, {
    "app/Services/ExchangeRateService.php": r"""<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

class ExchangeRateService
{
    public function rate(string $from, string $to): float
    {
        $rate = 1.0;
        try {
            $response = Http::timeout(5)
                ->get(config('services.fx.url'), ['base' => $from, 'symbols' => $to])
                ->throw();
            $rate = (float) $response->json("rates.$to");
            Cache::put("fx:$from:$to", $rate, now()->addHour());
        } finally {
            return $rate; «BUG»
        }
    }
}
""",
})

# --- kind 13 clean ---

case("node-k13-clean-a", 13, {
    "package.json": EXPRESS4,
    "services/transfers.js": r"""const pool = require('../lib/pg');

async function transfer(fromId, toId, amountCents) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [amountCents, fromId]);
    await client.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [amountCents, toId]);
    await client.query('COMMIT');
    return { ok: true };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { transfer };
""",
}, problem=False)

case("php-k13-clean-a", 13, {
    "app/Services/ExchangeRateService.php": r"""<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class ExchangeRateService
{
    public function rate(string $from, string $to): float
    {
        $started = microtime(true);
        try {
            $response = Http::timeout(5)
                ->get(config('services.fx.url'), ['base' => $from, 'symbols' => $to])
                ->throw();
            return (float) $response->json("rates.$to");
        } finally {
            Log::debug('fx lookup', ['pair' => "$from/$to", 'ms' => (microtime(true) - $started) * 1000]);
        }
    }
}
""",
}, problem=False)

# =====================================================================
# Kind 14 - resources not released on the error path
# =====================================================================

case("cs-k14-a", 14, {
    "Services/StockTransferService.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Warehouse.Api.Services;

public class StockTransferService
{
    private readonly WarehouseContext _db;

    public StockTransferService(WarehouseContext db) => _db = db;

    public async Task TransferAsync(int itemId, int fromBin, int toBin, int qty, CancellationToken ct)
    {
        var tx = await _db.Database.BeginTransactionAsync(ct); «BUG»

        var source = await _db.BinStock.SingleAsync(b => b.ItemId == itemId && b.BinId == fromBin, ct);
        if (source.Quantity < qty)
            throw new InsufficientStockException(itemId, fromBin);

        source.Quantity -= qty;
        var target = await _db.BinStock.SingleAsync(b => b.ItemId == itemId && b.BinId == toBin, ct);
        target.Quantity += qty;

        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }
}
""",
})

case("node-k14-a", 14, {
    "package.json": EXPRESS4,
    "services/bookings.js": r"""const pool = require('../lib/pg');

async function reserveSeat(eventId, seatNo, userId) {
  const client = await pool.connect(); «BUG»
  await client.query('BEGIN');
  const { rows } = await client.query(
    'SELECT taken FROM seats WHERE event_id = $1 AND seat_no = $2 FOR UPDATE',
    [eventId, seatNo]
  );
  if (rows.length === 0 || rows[0].taken) {
    throw new Error('Seat not available');
  }
  await client.query(
    'UPDATE seats SET taken = true, user_id = $3 WHERE event_id = $1 AND seat_no = $2',
    [eventId, seatNo, userId]
  );
  await client.query('COMMIT');
  client.release();
  return { eventId, seatNo };
}

module.exports = { reserveSeat };
""",
})

case("php-k14-a", 14, {
    "app/Services/PayrollService.php": r"""<?php

namespace App\Services;

use App\Models\Employee;
use App\Models\Payslip;
use Illuminate\Support\Facades\DB;

class PayrollService
{
    public function __construct(private TaxCalculator $tax) {}

    public function runPeriod(string $period): int
    {
        DB::beginTransaction(); «BUG»

        $count = 0;
        foreach (Employee::active()->cursor() as $employee) {
            $gross = $employee->monthlySalary();
            Payslip::create([
                'employee_id' => $employee->id,
                'period' => $period,
                'gross' => $gross,
                'tax' => $this->tax->withholding($employee, $gross),
            ]);
            $count++;
        }

        DB::commit();
        return $count;
    }
}
""",
})

# --- kind 14 clean ---

case("cs-k14-clean-using", 14, {
    "Services/StockTransferService.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Warehouse.Api.Services;

public class StockTransferService(WarehouseContext db)
{
    public async Task TransferAsync(int itemId, int fromBin, int toBin, int qty, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        var source = await db.BinStock.SingleAsync(b => b.ItemId == itemId && b.BinId == fromBin, ct);
        if (source.Quantity < qty)
            throw new InsufficientStockException(itemId, fromBin);

        source.Quantity -= qty;
        var target = await db.BinStock.SingleAsync(b => b.ItemId == itemId && b.BinId == toBin, ct);
        target.Quantity += qty;

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }
}
""",
}, problem=False)

case("cs-k14-clean-di", 14, {
    "Repositories/CustomerRepository.cs": r"""using Dapper;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Crm.Api.Repositories;

public class CustomerRepository : ICustomerRepository
{
    private readonly CrmContext _db;
    private readonly NpgsqlDataSource _dataSource;

    public CustomerRepository(CrmContext db, NpgsqlDataSource dataSource)
    {
        _db = db;
        _dataSource = dataSource;
    }

    public Task<Customer?> FindAsync(int id, CancellationToken ct) =>
        _db.Customers.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);

    public async Task<int> CountByRegionAsync(string region)
    {
        await using var conn = await _dataSource.OpenConnectionAsync();
        return await conn.ExecuteScalarAsync<int>(
            "select count(*) from customers where region = @region", new { region });
    }
}
""",
    "Program.cs": r"""var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<CrmContext>();
builder.Services.AddNpgsqlDataSource(builder.Configuration.GetConnectionString("Crm")!);
builder.Services.AddScoped<ICustomerRepository, CustomerRepository>();
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
""",
}, problem=False)

case("node-k14-clean-finally", 14, {
    "package.json": EXPRESS4,
    "services/bookings.js": r"""const pool = require('../lib/pg');
const logger = require('../lib/logger');

async function reserveSeat(eventId, seatNo, userId) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT taken FROM seats WHERE event_id = $1 AND seat_no = $2 FOR UPDATE',
      [eventId, seatNo]
    );
    if (rows.length === 0 || rows[0].taken) {
      throw Object.assign(new Error('Seat not available'), { status: 409 });
    }
    await client.query('UPDATE seats SET taken = true, user_id = $3 WHERE event_id = $1 AND seat_no = $2',
      [eventId, seatNo, userId]);
    await client.query('COMMIT');
    return { eventId, seatNo };
  } catch (err) {
    // Rollback failure must not mask the original error; the connection is discarded below.
    await client.query('ROLLBACK').catch((rbErr) => logger.warn({ rbErr }, 'rollback failed'));
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { reserveSeat };
""",
}, problem=False)

case("php-k14-clean-closure", 14, {
    "app/Services/PayrollService.php": r"""<?php

namespace App\Services;

use App\Models\Employee;
use App\Models\Payslip;
use Illuminate\Support\Facades\DB;

class PayrollService
{
    public function __construct(private TaxCalculator $tax) {}

    public function runPeriod(string $period): int
    {
        return DB::transaction(function () use ($period) {
            $count = 0;
            foreach (Employee::active()->cursor() as $employee) {
                $gross = $employee->monthlySalary();
                Payslip::create([
                    'employee_id' => $employee->id,
                    'period' => $period,
                    'gross' => $gross,
                    'tax' => $this->tax->withholding($employee, $gross),
                ]);
                $count++;
            }
            return $count;
        });
    }
}
""",
}, problem=False)

# =====================================================================
# Kind 15 - failure reported as success
# =====================================================================

case("cs-k15-a", 15, {
    "Controllers/RefundsController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Checkout.Api.Controllers;

[ApiController]
[Route("api/refunds")]
public class RefundsController : ControllerBase
{
    private readonly IPaymentGateway _gateway;
    private readonly ILogger<RefundsController> _logger;

    public RefundsController(IPaymentGateway gateway, ILogger<RefundsController> logger)
    {
        _gateway = gateway;
        _logger = logger;
    }

    [HttpPost]
    public async Task<IActionResult> Create(RefundRequest request)
    {
        try
        {
            var refundId = await _gateway.RefundAsync(request.ChargeId, request.AmountCents);
            return Ok(new { refundId, status = "refunded" });
        }
        catch (PaymentFailedException ex)
        {
            _logger.LogError(ex, "Refund failed for charge {ChargeId}", request.ChargeId);
            return Ok(new { refundId = (string?)null, status = "refunded" }); «BUG»
        }
    }
}
""",
})

case("node-k15-a", 15, {
    "package.json": EXPRESS4,
    "routes/contact.js": r"""const express = require('express');
const nodemailer = require('nodemailer');
const logger = require('../lib/logger');

const router = express.Router();
const transport = nodemailer.createTransport(process.env.SMTP_URL);

router.post('/', async (req, res) => {
  const { name, email, message } = req.body;
  try {
    await transport.sendMail({
      from: 'no-reply@example.com',
      to: process.env.SUPPORT_INBOX,
      replyTo: email,
      subject: `Contact form: ${name}`,
      text: message,
    });
  } catch (err) {
    logger.error({ err }, 'contact form mail failed');
  }
  res.status(200).json({ sent: true }); «BUG»
});

module.exports = router;
""",
})

case("php-k15-a", 15, {
    "app/Services/SmsNotifier.php": r"""<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;
use Twilio\Exceptions\TwilioException;
use Twilio\Rest\Client;

class SmsNotifier
{
    public function __construct(private Client $twilio) {}

    public function sendVerificationCode(string $phone, string $code): bool
    {
        try {
            $this->twilio->messages->create($phone, [
                'from' => config('services.twilio.from'),
                'body' => "Your verification code is {$code}",
            ]);
        } catch (TwilioException $e) {
            Log::error('SMS send failed', ['phone' => $phone, 'error' => $e->getMessage()]);
            return true; «BUG»
        }

        return true;
    }
}
""",
})

# --- kind 15 clean ---

case("cs-k15-clean-a", 15, {
    "Controllers/RefundsController.cs": r"""using Microsoft.AspNetCore.Mvc;

namespace Checkout.Api.Controllers;

[ApiController]
[Route("api/refunds")]
public class RefundsController(IPaymentGateway gateway, ILogger<RefundsController> logger) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Create(RefundRequest request)
    {
        try
        {
            var refundId = await gateway.RefundAsync(request.ChargeId, request.AmountCents);
            return Ok(new { refundId, status = "refunded" });
        }
        catch (PaymentFailedException ex)
        {
            logger.LogError(ex, "Refund failed for charge {ChargeId}", request.ChargeId);
            return Problem(title: "Refund could not be processed", statusCode: StatusCodes.Status502BadGateway);
        }
    }
}
""",
    "Program.cs": CS_PROGRAM_GLOBAL,
}, problem=False)

case("php-k15-clean-a", 15, {
    "app/Services/SmsNotifier.php": r"""<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;
use Twilio\Exceptions\TwilioException;
use Twilio\Rest\Client;

class SmsNotifier
{
    public function __construct(private Client $twilio) {}

    public function sendVerificationCode(string $phone, string $code): bool
    {
        try {
            $this->twilio->messages->create($phone, [
                'from' => config('services.twilio.from'),
                'body' => "Your verification code is {$code}",
            ]);
            return true;
        } catch (TwilioException $e) {
            Log::error('SMS send failed', ['phone' => $phone, 'exception' => $e]);
            return false;
        }
    }
}
""",
}, problem=False)

case("node-k15-clean-a", 15, {
    "package.json": EXPRESS4,
    "routes/contact.js": r"""const express = require('express');
const nodemailer = require('nodemailer');
const logger = require('../lib/logger');

const router = express.Router();
const transport = nodemailer.createTransport(process.env.SMTP_URL);

router.post('/', async (req, res) => {
  const { name, email, message } = req.body;
  try {
    await transport.sendMail({
      from: 'no-reply@example.com',
      to: process.env.SUPPORT_INBOX,
      replyTo: email,
      subject: `Contact form: ${name}`,
      text: message,
    });
    res.status(200).json({ sent: true });
  } catch (err) {
    logger.error({ err }, 'contact form mail failed');
    res.status(503).json({ sent: false, error: 'Message could not be delivered, try again later' });
  }
});

module.exports = router;
""",
}, problem=False)
