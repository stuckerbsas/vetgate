# Payment and pricing rules (C#, Node.js / TypeScript, PHP, SQL schema)

Focus `security`. Engine: `vetgate/payments.py` (shared); each pack turns its functions into units in
`vetgate/languages/<pack>/payments.py`. Deterministic, offline, one function at a time, single file.
These are heuristics about business logic: they flag the shapes coding agents get wrong most often, and stay quiet
when a guard is visible anywhere in the function (or, for signatures and locks, the file).

## Which functions are checked

| Pack | Endpoints (request handlers) | Request roots |
|---|---|---|
| C# | `[Http*]` actions, HTTP-trigger `[Function]`s, `app.Map*("/route", lambda)`, methods passed to `Map*` by name | `Request`, `HttpContext`, every parameter that is not a service (DbContext, `I*Service`, `ILogger`, `CancellationToken`, `[FromServices]`...) |
| Node | `app/router.post('/route', ...mw, handler)` (inline or a same-file function by name), Next.js `export function POST(req)` / pages `handler(req, res)`, NestJS `@Post/@Put/...` methods, any function whose first parameter is `req` / `request` / `ctx` | that first parameter; NestJS `@Body/@Query/@Param/@Req` parameters |
| PHP | methods of `*Controller` classes, with a `*Request` parameter or a `#[Route]` attribute; route closures (`Route::post`, `$app->post`); functions reading superglobals; a class-less script reading `$_POST` / `$_GET` / `php://input` | `$_POST`, `$_GET`, `$_REQUEST`, `request()`, `Request::`, `$this->request`, `*Request` parameters |

Request data is followed through aliases (`var body = req.body`, `$data = $request->validated()`,
`const body = await req.json()`, `JsonSerializer.Deserialize(...)`), destructuring, `foreach` / `for...of`, and the
lambda parameters of `.map/.Select/.Sum/.forEach/array_map/collect()->map` over request collections. A monetary value
is a request field whose name has `price`, `amount`, `total`, `subtotal`, `discount`, `cost`, `fee` or `tax` as a word
(`unitPrice`, `unit_amount`, `shipping_fee`), but not `*_code`, `*_id`, `count`, `quantity`, `currency`,
`totalPages`, `costCenter`, `hasDiscount`... Coercions (`Number(...)`, `(float)`, `(long)(x * 100)`) keep it monetary.
Names are split into words (camelCase, snake_case, path segments), so `payload` is not `pay` and `OrderBy` is not an order.
Keyword gates read the function name, route, attributes / decorators, class name and the file's stem plus its
parent folder (`routes/payments`), never the absolute path. A provider sink needs a real SDK / API marker in the
function (`stripe`, `mercadopago`, `new Payment(client)`, `PreferenceClient`, `paypal`, `PaymentIntent*`,
`SessionCreateOptions`, `checkout.sessions`, `braintree`, `adyen`...); words like `paymentMethod` or `line_items`
alone are not one.

## Rules

| Rule | Severity | Flags | Safe / not flagged |
|---|---|---|---|
| CLIENT_TRUSTED_PRICE | high / medium / low | A handler whose name, route, class or file has `checkout`, `order(s)`, `payment(s)`, `pay`, `cart`, `purchase`, `invoice`, `subscribe`, `preference`, `charge` sends a monetary request value to a **payment provider field** (high): Stripe `amount` / `unit_amount` (PaymentIntent, Checkout Session `price_data`), MercadoPago `unit_price` (preference items) / `transaction_amount` (payment), PayPal `value`, Braintree / Adyen `amount`, or passes the client's `line_items` / `items` / `purchase_units` straight through. **Persisting** it into an order / invoice (`Total = dto.Total` with `SaveChanges`/`Add`, Prisma / Sequelize / Mongoose `create`, Eloquent `create`, `INSERT`) is medium when the request also carries a product / plan / item reference, else low. Admin, donation, tip, top-up, deposit, wallet and `Roles =` contexts are always low (the amount is legitimately typed by a person). Refund handlers (`refund` in the name / route) are not checked: REFUND_UNBOUNDED judges the amount against the captured one. A tip / donation field the handler bounds (`request.TipAmount < 0` rejected) is the payer's choice, not a price: a total that only adds it to a server fare is not reported. Lambda parameters are scoped: in `request.Lines.Any(l => ...)` then `order.Lines.Sum(l => l.UnitPrice * l.Quantity)` the second `l` is the server line | the price reloaded from the catalog in the same function (`Products.Find/FirstOrDefault`, `prisma.product.findMany`, `Product::findOrFail`, `stripe.prices.retrieve`, `SELECT ... FROM products`, helpers like `GetProductPrice` / `calculateTotal` / `QuoteAsync(productId)`), the client value compared with a non-literal server value (`if (dto.Total != expected)`; a range check like `amount <= 0` does not count), lookups on the request's own collection (`req.Items.Where(...)`) do not count either, `validate*Price/Total(...)`, quantity-only input, Stripe Price ids |
| PAYMENT_WEBHOOK_UNVERIFIED | high / medium | An inbound handler named / routed `webhook`, `notification`, `notify`, `ipn` or `callback`, in a payment context (`stripe`, `mercadopago`, `mp`, `paypal`, `braintree`, `adyen`, `payment`, `checkout`, `charge`, `invoice`), that marks something paid: `status = "paid"/"approved"/"completed"/"succeeded"...`, `Status = OrderStatus.Paid`, `IsPaid = true`, `paid_at = now()`, `update({ status: 'paid' })`, `->update(['status' => 'paid'])`, `SET status = 'paid'`, `markAsPaid(...)`. **High**: no signature check and no provider fetch. **Medium**: a provider fetch exists but the status is written before it, or the status is copied from the request body | Signature verification anywhere in the function, its route middleware / attributes or the file (a `verify*` / `validate*` middleware mounted on the webhook route, such as `router.post('/paddle', verifyPaddle, handler)`, counts: the check lives in another file; `verifyToken` / `validateBody`-style names do not): Stripe `Webhook.ConstructEvent` / `stripe.webhooks.constructEvent` / `\Stripe\Webhook::constructEvent`, MercadoPago `x-signature` HMAC, PayPal `verify-webhook-signature`, `createHmac` / `hash_hmac` / `HMACSHA256` + `timingSafeEqual` / `hash_equals` / `FixedTimeEquals`, a webhook / signing secret passed to a call (declaring or exporting it is not enough); or the payment fetched from the provider first (`PaymentClient.GetAsync`, `new Payment(client).get`, `/v1/payments/{id}`, `paymentIntents.retrieve`, `checkout.sessions.retrieve`, `PaymentIntentService`, `OrdersGetRequest`...). Status comparisons (`=== 'approved'`), `where` filters, response bodies (`res.json({ status: 'success' })`, `Ok(new { status = ... })`) and status locals (`var status = body.status`) are not writes |
| COUPON_REUSE_RACE | medium / low | Any function (endpoint or service) that loads a coupon / voucher / promo code, checks its usage (`IsUsed`, `used`, `redeemed`, `UsedCount`, `times_used`, `uses`...) and later writes it in a separate statement (`coupon.IsUsed = true`, `UsedCount++`, `->times_used = ... + 1`, `update({ data: { used: true } })`, `->increment('uses')`, `UPDATE coupons SET ...`). **Medium** without a transaction, row lock, concurrency token or duplicate-key handling in the file. **Low** for a multi-use counter with no per-user check in the function (no user / customer / account id), only next to an unguarded or transaction-only write: once the redemption is locked, how many uses one account may take is a business policy | the update is itself conditional: `UPDATE ... WHERE id = ? AND used = false` / `uses < max_uses`, `updateMany({ where: { id, used: false } })`, `.Where(c => !c.IsUsed).ExecuteUpdate(...)`, `->whereColumn('uses', '<', 'max_uses')->increment(...)`, Mongo filters with `used: false` / `$lt`; `BeginTransaction` / `TransactionScope` / `prisma.$transaction` / `DB::transaction` / `sequelize.transaction`, `FOR UPDATE`, `UPDLOCK`, `lockForUpdate`, Doctrine `LockMode::PESSIMISTIC_WRITE`, `RowVersion` / `[ConcurrencyCheck]`, catching `P2002` / `23505` / `ER_DUP_ENTRY` unique violations (a bare `catch (DbUpdateException)` around the update is not a guard: it does not stop the race), distributed locks |
| DB_COUPON_NO_UNIQUE | low | `db` pack: a table whose name has `coupon` / `voucher` / `promo` and `redemption` / `redeem` / `usage` / `use(s)` / `used` / `claim` with no PRIMARY KEY / UNIQUE constraint / unique index covering a coupon / code column plus a user / customer / account / order column, or a coupon / code column alone | `UNIQUE (coupon_id, user_id)`, `CREATE UNIQUE INDEX ... (voucher_id, user_id)`, `UNIQUE (code)`, composite PK; added in any migration of the schema |

CLIENT_TRUSTED_PRICE also treats a **payment-gateway charge call** as a sink, in any endpoint (no checkout word
needed): a method named `charge*` / `capture*` / `create*Charge*` / `create*Payment*` / `process*Payment*` on a
receiver named like a gateway / payment / billing / charge client (`_paymentClient.CaptureChargeAsync(...)`,
`paymentService.captureFee({...})`, `$this->billingGateway->capture(...)`), receiving a client monetary value:
**medium**, reported on the argument and on the line where the value was taken from the request. A
`validate|verify|check*(price|total|amount|fee|fare|charge|cost|discount)*(...)` helper silences it, as before.
`fare` is a money word. A type check (`typeof body.fareCents !== 'number'`) is not a price comparison.

## Money and paid-resource rules (focus practices, all low)

Engine: `vetgate/money.py`, text heuristics on one file, function by function; strings and comments are blanked
first. They report and never block. Since 6.20 v1 (`vetgate/money_ast.py`) function bodies, member calls (receiver
and method), `* 100` and `(1 - discount)` / `discount / 100` come from the tree-sitter tree the pack already built
(only real code, C# `100M` is a number, `enrollmentService` is not an LLM client); without a clean tree the regex path
runs.

| Rule | Flags | Not flagged |
|---|---|---|
| MONEY_FLOAT | a money-named value (`price`, `amount`, `total`, `tax`, `fee`, `credit`, `balance`, `fare`, `dollars`, `cents`...; not `rate`, `ratio`, `pct`, `count`...) declared `double` / `float` (C#), typed or cast `float` / a function named like money returning `float` (PHP), or in JS assigned `x * (1 + rate)`, `x * rate` / a fractional literal, or a `*Dollars` value from arithmetic, without `Math.round` / `toFixed` / a decimal library | `decimal`, integer cents, rounded results, non-money names (`remainingFraction`, `taxRate`) |
| CHARGE_NO_IDEMPOTENCY | a charge / capture call on a gateway SDK (`stripe`, `braintree`, `adyen`, `paypal`...), or a POST to a `/charges` / `/payments` / `/payment_intents` URL, in a function with no idempotency key, or with one set to `null` / `""` (reported there). The app's own wrapper (`_billingClient.ChargeAsync(...)`, `$this->gateway->charge(...)`, `createCharge({...})`): reported when its declaration (same file or another project file) offers a key and the call leaves it out (named, object field or by position), or when the call is retried (retry loop / policy, `attempt`, Polly, a queued / scheduled job, a `*Job` / `*Worker` file) | `idempotencyKey` / `IdempotencyKey` / `Idempotency-Key` anywhere in the function; refund / void / cancel calls; a wrapper whose declaration takes no key, called once from a request handler (the key, if any, is the wrapper's job), or whose body sets its own key; `?string $idempotencyKey = null` in a signature (an optional parameter, not a null key); `router.post('/payments', ...)` route registrations |
| PAID_CALL_UNCAPPED | a paid call (SMS, LLM completion, geocoding, PDF / receipt rendering and sending; by method name, or a paid-sounding receiver such as `smsClient`, `llmClient`, `mapsClient`, `pdfProvider` with a send / create / complete verb). Plain transactional e-mail from a mail service is not counted inside a loop, `.map` / `.forEach` / `Select` / `array_map` callback or `Promise.all` | a cap or guard in the function (`.Take(`, `.slice(0, ...)`, `array_slice`, chunking, `MAX_*` / `MaxPerRun`-style names, quota, throttle, rate limit, cooldown, dedupe / already-sent checks, `break`, a cache in use), or a client typed as a capped / throttled / cached wrapper in the file |
| PAID_CALL_NO_CACHE | a geocoding / places / distance lookup outside a loop in a file with no cache in use | any `*cache*.get/set/[...]`, `IMemoryCache`, `remember(`, `GetOrCreate`, memoization in the file |
| BALANCE_LOST_UPDATE | `UPDATE t SET balance = @value` (balance, credit, remaining, stock, points, wallet, quantity...) where the value is a bare parameter and the WHERE does not check the old value, in a file with no transaction / row lock; also reported on the `SELECT` of that column from the same table | `SET balance = balance - @x`, `WHERE ... AND balance >= @x` / `= @expected`, a transaction, `FOR UPDATE`, `UPDLOCK`, `lockForUpdate`, row versions |
| CLIENT_DISCOUNT_UNBOUNDED | a discount applied as `(1 - discount)` / `discount / 100` (also `100m`) with no bound on it in the function | `min` / `max` / `clamp` / `Range` / a validator, or a comparison with 0 / 1 / 100 on a line that names the discount |
| MONEY_FLOAT (parse) | `parseFloat` / `floatval` / `double.Parse` / `Convert.ToDouble` of a money value; `Math.floor` / `(int)` of a money value times 100 (19.99 * 100 floors to 1998) | non-money names; `Math.round` |
| CHARGE_NO_IDEMPOTENCY (SDK) | `stripe.charges.create`, `paymentIntents.create` / `PaymentIntentService.CreateAsync` with `confirm: true` / `off_session`, `paymentIntents.confirm`, a POST to PayPal `/v2/checkout/orders` | an idempotency key, `PayPal-Request-Id` |
| PAID_CALL_UNCAPPED (per request) | an LLM / SMS SDK call (`messages.create`, `chat.completions.create`, `generateContent`, Twilio `messages->create` / `MessageResource.CreateAsync`) in a file that handles requests and has no rate limit, quota, budget or captcha | `rate limit`, `throttle`, `quota`, `RateLimiter`, `[EnableRateLimiting]`, captcha / Turnstile, a usage check in the file |
| BALANCE_LOST_UPDATE (object) | `if (card.balance < x) ...; update({ data: { balance: card.balance - x } })`, `card.Balance -= x`, `$c->setBalance($c->getBalance() - $x)` after a check on the same field | a transaction / row lock / row version in the file, an atomic `decrement` / `increment` of that field, a concurrency token on the entity in its own project file (a class named like the object, `account` -> `CreditAccount`, declaring the field and `[Timestamp]` / `RowVersion` / `[ConcurrencyCheck]` / `IsConcurrencyToken` / Doctrine `Version` / `@VersionColumn` / `version: true`) |
| REFUND_UNBOUNDED | a refund call whose amount comes from the request (a local assigned from it, or `request.Amount` passed straight in) and is never compared | a comparison / `min` on the amount, a `max:` validator, a `refundable` check, or the amount handed before the refund to a same-file function that compares that parameter (`$this->reserveRefund($id, $amountCents)` checking it against captured - refunded under a lock) |
| CLIENT_BILLING_TERM | a trial length (`trial_days`, `trialDays`...) or a tax / VAT rate read straight from the request (`$data['trial_days']`, `{ taxRateBps } = parsed.data`) | a server table indexed by a request key (`$plans[$data['plan']]['trial_days']`), a trial with an upper bound (`max:`, `<= 30`, `min(...)`) |
| CURRENCY_MINOR_UNITS | an amount times 100 (`* 100`, `bcmul(.., '100')`) in a file where the currency comes from a variable | a zero-decimal table, a minor-unit exponent, a money library (brick/money, moneyphp, dinero) |
| PAYMENT_STATUS_UNCHECKED | a provider session / payment fetched (`stripe.checkout.sessions.retrieve`, `PaymentIntent::retrieve`) and the order then marked paid without reading the fetched object's status | `session.payment_status`, `.status`, `.paid`, `amount_received` read |
| WEBHOOK_REPLAY_CREDIT | a balance credited (`Balance + x`, `+=`, `increment`) in a webhook / notification / callback file with no check that the event was already applied | `already` / `processed` / `credited` checks, `X == null` on a completion field, affected-rows `== 0`, event id records, `ON CONFLICT`, `INSERT IGNORE`, unique constraints |
| CLIENT_QUANTITY_UNBOUNDED | a quantity parsed from input (`Number(item.quantity)`, `(int) $q`) in a request handler that prices orders, with no lower-bound check | `qty < 1` / `> 0` checks, `isInteger`, `min:1`, `Range(1, ...)`, `Math.max(1, ...)` |

## r3 additions (problem kinds from the payments spec)

- **CLIENT_TRUSTED_PRICE, price attributes** (medium on a provider / charge / subscription call, low persisted): a
  request field that changes what an amount is worth (`currency`, billing `interval` / `period`, minor-unit `exponent`)
  lands next to a server price (`Currency = request.Currency` in `PaymentIntentCreateOptions`, `order.Currency =
  dto.CurrencyCode` saved, `UpdateSubscriptionAsync(..., plan.MonthlyPrice, ..., req.Interval)`), in a checkout /
  order / payment / billing / plan handler. Quiet when the field is compared with a server value
  (`string.Equals(dto.Currency, product.Currency)`) or selects the price (`p.Currency == dto.Currency` inside the
  lookup, `GetPriceAsync(dto.ProductId, dto.Currency)`). A comparison with a single literal does not count.
- **CLIENT_TRUSTED_PRICE, request helpers (C#)**: a same-file method that an endpoint calls with request data
  (`_pricing.CreateOrderAsync(userId, command, ct)`) is checked like the endpoint, with that parameter as request data
  (`line.UnitPrice * line.Quantity` summed in the service).
- **PAYMENT_WEBHOOK_UNVERIFIED** also reports what a forged event buys besides "paid", when the route / handler /
  class names the payment (`stripe`, `payment`, `billing`...): `IsActive = true`, `status = 'active'`,
  `credits = credits + $1`, `->increment('credit...')`, `_subscriptions.ActivateAsync(...)`, `fulfillOrder(...)`,
  `creditWallet(...)`. A signature header tested only for presence (`ContainsKey("Stripe-Signature")`,
  `if (!sig)`, `sig == null`) is not a check; the header passed to a verifier or compared with a computed value is.
  The check may wrap the handler: an attribute / `[ServiceFilter(typeof(X))]` / `.AddEndpointFilter<X>()` on the
  action or controller, Node middleware in the route slot or `router.use(x)`, and through the project walk
  `app.use('/prefix', ..., x, router)` (also split into separate `use` statements, aliased imports) mounting this
  file's router, or ASP.NET Core `UseMiddleware<X>` scoped by `StartsWithSegments("/prefix")` covering the route. X
  counts when its name says signature / HMAC / verify+webhook, or its declaration verifies (HMAC + constant-time
  compare, constructEvent...). Outside a git checkout only the names are read.
- **CLIENT_DISCOUNT_UNBOUNDED, coupon conditions** (low): a coupon / voucher / promotion looked up by its code and its
  value applied to an amount, in a function that never reads its validity window (expiry / start / end date, in the
  query or on the object) and calls no validity method / scope (`isValid()`, `isRedeemableFor(...)`, `isExpired()`,
  `->valid()`, `validateCoupon(...)`). An active flag alone is not enough; a coupon received as a parameter is not
  judged. `$request->validate([...])` is input validation, not a coupon check.
- **REFUND_UNBOUNDED**: a positive-only check (`amount <= 0` rejected) is no bound, and an upper bound that reads
  only the captured total (`amount > charge.Amount`) while the function records the refund misses earlier partial
  refunds. A local holding the remaining balance (`var maxRefund = p.Amount - p.RefundedAmount`) is a bound.
- **CHARGE_NO_IDEMPOTENCY**: Stripe .NET through any field name (`_intents.CreateAsync(new
  PaymentIntentCreateOptions { Confirm = true })`, `ChargeCreateOptions`). A helper / service whose caller handles
  the idempotency key at the endpoint (same file, or a project file calling it with a key before the call) is quiet.
- **MONEY_FLOAT (JS)**: a money value times a file constant holding a fraction (`const TAX_RATE = 0.0825`,
  `subtotal * TAX_RATE`) or an upper-case `*_RATE` / `*_PCT` constant, unrounded. Integer cents rounded once
  (`Math.round(subtotalCents * VAT)`) stay quiet.

## r4 additions (trap / miss notes)

- **REFUND_UNBOUNDED, through the callee**: any method naming the refund (`RefundAsync`, `IssueRefundAsync`,
  `processRefund`, not `getRefunds` / `refundable`) handed a request amount is a refund sink. Its declaration (this
  file or, through the project walk, the implementing class) decides: a body that bounds that parameter by the
  remaining balance (`amount > ledger.RefundableCents`, `amount > remaining` with `remaining = captured - refunded`,
  `min(...)`) makes the endpoint safe; bodies that take it unbounded are reported at the endpoint's call line. No
  visible body: the call site is judged alone, as before.
- **CLIENT_TRUSTED_PRICE, nothing priced**: a charge / persist finding needs something priced: a product / item /
  plan / order reference in the request, a catalog lookup, line items, or a priced entity declared in the project.
  Without any, the amount is the operation's parameter ("charge this account this amount"). Provider fields
  (Stripe `amount` from the request) are still reported. Arithmetic over request prices in a reduce / sum
  (`items.reduce((s, i) => s + i.price * i.quantity, 0)`, Laravel `collect($lines)->sum(fn ($l) => ...)`) is money.
- **CHARGE_NO_IDEMPOTENCY, direct charge endpoints**: a local charge / capture wrapper (`captureCharge(...)`,
  `_processor.CaptureAsync(...)`) handed both a request amount and a request payment instrument (card token, nonce,
  payment method), with no idempotency key in the function.
- **PAYMENT_CHECK_STUB** (new, low): a payment / settlement / transfer verifier (`VerifyPaymentAsync`, `isPaid`,
  `confirmSettlement`, `IsTransferSettledAsync`) whose body only returns a constant success (`true`,
  `Task.FromResult(true)`, `{ success: true, ... }` with literal / pass-through values, `Status.Approved`). Reported at
  the return. Fake / mock / stub / sandbox / test files and classes are skipped.

Suppress one line with `// vetgate-ignore: CLIENT_TRUSTED_PRICE -- reason` (`#` in PHP, `--` in SQL).

## Limits (by design: low noise first)

- Single file. A signature check in a middleware file, a price lookup in another service, or a UNIQUE constraint in
  a migration are not visible to the code rules: move the guard into the handler's file, or suppress with a reason.
  In-file proxies count (middleware / attribute names with verify / signature / HMAC, duplicate-key catches).
- Two project-wide lookups (vetgate/projectdefs.py, same walk and bias as the absence facts): the declaration of an
  app's charge wrapper (CHARGE_NO_IDEMPOTENCY) and a concurrency token on the entity that owns a balance field
  (BALANCE_LOST_UPDATE). The hook / `--diff` scope and files outside a git checkout read only the file itself.
- Guards are function-wide and not dominance-checked: a catalog lookup anywhere in the handler silences
  CLIENT_TRUSTED_PRICE even if the client price is still used later.
- Flow-insensitive tracking: a local is monetary if any assignment to it reads a monetary request field.
- The webhook ordering check (medium) compares the first fetch with each status write by position in the source.
- Business intent is not visible: a marketplace where sellers set their own prices on purpose will be flagged;
  suppress it with the reason.

## Calibration

- A private ~2,800-file .NET API and its React portal (`--focus security --min-severity low`): 0 findings of
  these rules. Neither has checkout, payment-provider or coupon code, so this validates the name / context gates
  (sort orders, cost reports, outbound alert webhooks, Azure subscriptions), not precision on real payment code.
- Fixtures: `fixtures/{csharp,nodejs,php}/payments_test_fixture.*`, `fixtures/db/coupon_fixture.sql`; severity
  tiers and false-positive shapes in `tests/test_payments.py`.
