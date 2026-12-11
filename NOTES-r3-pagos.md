# r3 pagos: blind improvement from the abstract spec (branch r3-pagos, base 856ce04)

Source of truth: `wt-r3-specs/pagos.md` (9 kinds K1-K9, 8 clean traps). No test set seen.
Own cases: `tests/r3_pagos/<kind>/<bad|ok>/<case>/...` (each case scanned as its own git project by
`tests/r3_pagos/run_cases.py` and `tests/test_money_r3.py`). Bad = at least one payments finding; ok = none, any severity.
`tests/r3_pagos/miss/` keeps accepted misses (not run).

## Kind -> rule
| Kind | Rule id (existing unless noted) |
|---|---|
| K1 client total charged | CLIENT_TRUSTED_PRICE |
| K2 client unit prices summed | CLIENT_TRUSTED_PRICE |
| K3 client currency / unit / interval | CLIENT_TRUSTED_PRICE (new "price attribute" branch) |
| K4 webhook unverified | PAYMENT_WEBHOOK_UNVERIFIED |
| K5 coupon without validity checks | CLIENT_DISCOUNT_UNBOUNDED (new coupon branch; no new id, see doubts) |
| K6 coupon limit non-atomic | COUPON_REUSE_RACE |
| K7 refund not bounded | REFUND_UNBOUNDED |
| K8 charge without idempotency | CHARGE_NO_IDEMPOTENCY |
| K9 float money | MONEY_FLOAT |

## Baseline on own cases (856ce04): 62/80
Failing:
- K2 `cs_service`: price summed in a service method (not an endpoint) fed by a command from the endpoint.
- K3 all 3 bad: no rule looks at a request currency / interval next to a server amount.
- K4 bad `cs_header_presence` (header presence only; `ParseEvent`; activation call), `cs_minimal_activate`
  (`IsActive = true`), `node_credits` (credits + `active = true`): the "acts on it" sinks only know "paid" writes.
  `stripe-signature` in a header-presence check counts as a signature check (SIGNATURE_RE word).
- K4 ok `cs_filter_attr` ([ServiceFilter(typeof(ProviderSignatureFilter))]), `cs_middleware` (UseWhen + UseMiddleware in
  Program.cs), `node_mount` (app.use('/webhooks', verify..., router) in app.js): verifier outside the handler file.
- K5 all 4 bad: no rule.
- K7 `cs_captured_only`: bounded by the captured amount but not by what was already refunded.
- K8 `cs_stripe_confirm`: `_intents.CreateAsync(new PaymentIntentCreateOptions { Confirm = true })` missed (receiver
  name `_intents` is not `paymentIntents`). `k8/ok/cs_endpoint_key` quiet only because of the same miss.
- K8 ok `node_key`: SDK call in a same-file helper; the route handler requires + persists the key.
- K9 `node_reduce`: `subtotal * TAX_RATE` where TAX_RATE is a file constant 0.0825.
Passing traps already: server totals (K1), reloaded prices (K2), server discounts, conditional update / lock (K6),
bounded refund (K7), decimal / cents (K9).

## Plan per kind
- K1: keep. Already general (provider / persist / charge sinks, compare / lookup guards).
- K2: the lookup guard is too coarse ("a lookup exists anywhere silences" is already lowered to low; ok). Add: a
  non-endpoint function whose parameter is a command / request type (`PlaceOrderCommand`, `*Request`, `*Dto`) passed
  from a same-file endpoint body is analyzed with that parameter as a request root. Low.
- K3: new branch in CLIENT_TRUSTED_PRICE: a request field naming a price attribute (currency, interval, period, unit,
  exponent) lands in a provider / charge / persist sink in a checkout context. Guard: the field is compared with a
  server value, or used inside the price lookup (`p.Currency == dto.Currency` in the query). Medium on a provider /
  charge sink, low persisted.
- K4: sinks widened to activation / fulfil / credit writes (`IsActive = true`, `active = true`, `Activate*(`,
  `fulfil*(`, `credits + x`) under the existing webhook + payment gates. A header presence check is not verification
  (drop `stripe-signature` / `x-signature` header names as proof on their own). Traps: resolve what wraps the handler:
  attribute / ServiceFilter / TypeFilter / AddEndpointFilter type, `UseMiddleware<T>` mounted on a path prefix of the
  route, Node `app.use(prefix, ..., mw, router)` mounting the route's router; the wrapper counts when its body verifies
  (HMAC + constant-time compare / constructEvent). Needs the project walk (git checkout); single-file fallback: the
  wrapper type name says signature / hmac / verify.
- K5: coupon / voucher / promo / gift card loaded by a code and its value used in an amount, with no validity evidence
  in the function: no expiry / start / active / status / enabled field read or query filter, no `isValid*` /
  `isRedeemable*` / `canBeUsed*` / `validate*` call, no `valid()`/`active()` scope. Partial check (only active):
  reported when a date-window field is not checked anywhere. Low.
- K6: keep (transaction-only stays low).
- K7: a bound that only reads the captured / charged amount while the function also accumulates a refunded total is
  not a bound on the refundable balance. Low.
- K8: C# SDK marker `PaymentIntentCreateOptions` with `Confirm = true` / `OffSession = true`; guard: the calling chain
  requires a key: a same-file caller (or a project file calling the method) that reads an Idempotency-Key header /
  field and persists it.
- K9: `x * NAME` where NAME is a file constant with a fractional literal (`const TAX_RATE = 0.0825`), money-named
  target, not rounded, not cents-named operands.

## What changed (per kind)
- K1: unchanged (already caught all variants; traps quiet).
- K2: C# same-file helper promotion: a method called from an endpoint with request data gets that parameter as a
  request root (copies, only for the payment rules). Existing "lookup exists -> low, not silent" keeps the
  existence-check variants (`AnyAsync`, unused `ToDictionaryAsync`) reported.
- K3: new branch of CLIENT_TRUSTED_PRICE (`client_price_attribute`): request currency / interval / period /
  exponent in a provider field (medium), a charge / subscribe / create-update-payment call (medium) or a persisted
  field (low). Guards: equality with a non-literal, or used inside a lookup call (Get/Find/Single/Where...).
- K4: sinks widened (activation, fulfilment, credits) only when the route / name / class names the payment;
  header-name-only "signature" evidence removed (presence checks are not verification); verifier wrappers resolved:
  attributes / filters / endpoint filters / route-slot and router.use middleware (by name or by declaration body),
  plus project-walk mounts (`app.use(prefix, ..., mw, router)`, split `use` statements, aliased imports,
  `UseMiddleware<T>` under `StartsWithSegments`). HINT prefilter also takes webhook / notif / ipn / callback files.
- K5: new branch of CLIENT_DISCOUNT_UNBOUNDED (`coupon_unchecked`): coupon / voucher / promotion found by code and its
  value used in arithmetic, with no validity-window read and no validity method / scope / coupon validator.
- K6: unchanged (all variants and traps already right).
- K7: positive-only check and captured-only bound (while a refund is recorded) are no longer "bounded"; a local
  remaining balance (`maxRefund = Amount - Refunded`) counts as a bound (also for the refunded-increment form).
- K8: Stripe .NET marker by options type (`PaymentIntentCreateOptions` + `Confirm/OffSession`, `ChargeCreateOptions`)
  regardless of field name; guard: a caller of the helper (same file or project) carries an idempotency key.
- K9: JS money times a fraction-valued file constant or an upper-case RATE / PCT constant, unrounded.

## Results on own cases
- With a git checkout (project walk on): 96/96 (was 62/80 on the first 80; 16 cases added after the review).
- Without `.git` (no project walk): 92/96. Cross-file traps then fire: k4/ok/cs_middleware (UseMiddleware in
  Program.cs), k4/ok/node_mount, k4/ok/node_mount_split (verifier mounted in app.js / server.js) at high, and
  k8/ok/cs_endpoint_key (key handled by the controller in another file) at low.
- Accepted miss: tests/r3_pagos/miss/k9_node_compare (float sums of `.amount` cannot be told from integer cents).

## Questions for advisor
- Are the sealed cases scanned inside a git checkout? Without `.git` the project walk is off (by design, also for
  r1's lookups) and the cross-file K4 / K8 traps above are reported.

## Doubts
- K5 reported under CLIENT_DISCOUNT_UNBOUNDED (no new rule id, so any existing pagos predicate counts it); the
  reason text is coupon-specific. An active flag alone (no date window) is still reported; dates without an
  active flag are not.
- K3: a comparison with a single literal (`!= "USD"`) is not a guard (the server price may still be in another
  currency); a whitelist `Contains(dto.Currency)` is not a guard either.
- K4 high-severity widening: activation / credit sinks need the payment word in route / name / class; a
  newsletter "subscription" webhook is not touched unless that context names billing / payment.
- K8: an opaque wrapper (`_gateway.ChargeAsync(...)` with no visible key) called once from an endpoint is still quiet
  (r1 policy), so K8 is only caught through SDK / raw HTTP calls or a wrapper whose declaration offers a key.
- K9: two-step rounding (`const tax = cents * RATE; ... Math.round(tax)`) is reported on the first line.
- K6: transaction-only (no lock) stays low, as before.

## Real-repo noise (payments rules, `--focus security,practices --min-severity low`)
- Kryoss: base 0, after 0 (17538 total findings, identical count).
- wt-bench-apps: base 7, after 7 (same files / lines; 456 total).

## Tests
- tests/test_money_r3.py (96 cases, per-kind rule ids), fixtures/{csharp,nodejs,php}/payments_r3_fixture.*.
- Full suite `pytest -q -p no:cacheprovider`: 1294 passed. `run_fixtures.py --skip-fp`: all green.


# Round 2 (pagos-traps-r4.md; held-out at 9f7e34d: det 15/24, FA 2/24)
- A1/B1 refund: refund sink = any method naming the refund (verb prefixes too); the callee's declaration (same file /
  project walk, interface -> implementation) decides; reported at the endpoint call when every body found takes the
  amount unbounded. Without the project walk the call site is judged alone (A1 then still fires: no `.git`).
- A2: CLIENT_TRUSTED_PRICE charge / persist findings need something priced (product / item / plan / order reference,
  catalog lookup, line items, or a priced entity in the project). Not keyed on idempotency at all. Provider-field
  findings unchanged. My k1/bad/cs_minimal (amount + nonce, nothing priced) moved to k8/bad (B5 shape).
- B2: Tracker upgrades a request alias to money when it is arithmetic / reduce / sum over request prices; PHP
  `collect(...)->sum(fn ...)` lambda parameter was never bound (group index bug).
- B3: already reported (low) at 9f7e34d on my fixture; kept as a case.
- B4: already handled (presence / length checks are not verification); length-check variant added.
- B5: CHARGE_NO_IDEMPOTENCY on a local charge/capture/pay wrapper (also bare `captureCharge(...)`) receiving a request
  amount and a request payment instrument, with no key in the function.
- B6: new PAYMENT_CHECK_STUB (low) at the constant return of a payment / settlement verifier stub.
- Own cases: 116/116 with `.git` (kind-specific rule now required for bad cases). Cheap tests (r3, payments, money_*, hook): 58 passed; run_fixtures all green. test_payments admin-invoice expectation changed to silent (A2).
- Doubt: A2 silence also drops the medium "charge" finding for unpriced direct charges (e.g. `/api/pay` with amount +
  nonce only); such endpoints are now reported only by CHARGE_NO_IDEMPOTENCY (B5).
- Doubt: `_project_priced` reads the whole project walk; in a big repo any Product / Plan class keeps the old behaviour.
- Noise diff vs 856ce04 (noise_diff.py, rules PAY*,CHARGE*,REFUND*,CLIENT_*,COUPON*,MONEY*,BALANCE*,WEBHOOK*,PAID_*; Kryoss + 6 bench apps): new 0, lost 0.
