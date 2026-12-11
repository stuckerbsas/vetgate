# r1 pagos: cut false alarms (branch r1-pagosfa, base d978556)

## Goal
- Held-out status (not seen here): pagos detection 50%, false alarms 21% (any level).
- Target: false alarms <= 5% (excellent <= 2.5%) with detection >= 25% (excellent >= 50%).
- Practice detection must not drop more than 1 point.

## Practice sets (open, already seen)
Scorer `wt-vetgate-measure/tools/score_mini.py --jobs 2`; FA = any rule matching the pagos predicate in a clean case.
- c3 = wt-vetgate-pagos-ciego3 (case.json, 30 problem / 30 clean)
- p68 = wt-vetgate-pagos68-ciego, p68b = wt-vetgate-pagos68-ciego2/set, agareas = wt-vetgate-ag-areas (payments-cost only);
  manifest.jsonl converted to case.json folders in a scratch dir (same files, same lines).

## Baseline (d978556)
| set | det | FA |
|---|---|---|
| c3 | 16/30 | 4/30 |
| p68 | 27/30 | 5/30 |
| p68b | 24/30 | 4/30 |
| agareas | 27/30 | 4/30 |
| **total** | **94/120 = 78.3%** | **17/120 = 14.2%** |

False alarms by rule (cases): CHARGE_NO_IDEMPOTENCY 7, CLIENT_TRUSTED_PRICE 5, COUPON_REUSE_RACE 2,
PAYMENT_WEBHOOK_UNVERIFIED 1, CURRENCY_MINOR_UNITS 1, REFUND_UNBOUNDED 1, PAID_API_UNBOUNDED 1, BALANCE_LOST_UPDATE 1.

## Why they fired (general causes) and the fix
| Rule | Cause on clean code | Fix |
|---|---|---|
| CHARGE_NO_IDEMPOTENCY | every call to the app's own wrapper (`_billing.ChargeAsync`, `$this->gateway->charge`) without the word "idempotency" in the function, even when the wrapper takes no key, sets its own, or got one by position; `?string $idempotencyKey = null` in a signature read as a null key; `router.post('/webhooks/payments')` read as a POST to a payments URL | wrapper calls are judged by the wrapper's declaration (same file or project, `vetgate/projectdefs.py`): reported when it offers a key and the call leaves it out, or when the call is retried (retry loop / policy, queued / scheduled job); quiet when the wrapper sets its own key. SDK / raw HTTP paths unchanged |
| CLIENT_TRUSTED_PRICE | flow-insensitive lambda names (`request.Lines.Any(l => ..)` made the later `order.Lines.Sum(l => l.UnitPrice ..)` a client value); a bounded tip added to a server fare; refund handlers whose amount is bounded by the captured one | lambda parameters over server values are scoped; bounded tip / donation fields are not prices; refund handlers with a refund-vs-captured bound are left to REFUND_UNBOUNDED |
| PAYMENT_WEBHOOK_UNVERIFIED | verifier middleware from another file on the route (`router.post(path, verifyPaddle, handler)`) | `verify*` / `validate*` middleware in the route slot counts (not verifyToken / validateBody) |
| COUPON_REUSE_RACE | Doctrine `LockMode::PESSIMISTIC_WRITE` not known; per-user low tier fired even when the redemption is locked | pessimistic lock is a guard; per-user tier only next to an unguarded / transaction-only write |
| BALANCE_LOST_UPDATE | `[Timestamp] RowVersion` on the entity in its own file | project lookup: class named like the object, declaring the field and a concurrency token |
| REFUND_UNBOUNDED | amount bounded inside a same-file helper (`reserveRefund($id, $amount)` under a lock) | helper parameter comparison counts |
| PAID_API_UNBOUNDED (PHP) | run cap `if ($generated >= $limit) return` not seen | a counter compared with a `$limit` / `$max*` variable is a cap |
| PAID_API_UNBOUNDED (JS, known hole) | the word "cache" anywhere (comment, string) silenced the file | read as code only |

## After (practice sets, same scorer)
| set | det | FA |
|---|---|---|
| c3 | 16/30 | 2/30 |
| p68 | 27/30 | 1/30 |
| p68b | 24/30 | 0/30 |
| agareas | 27/30 | 0/30 |
| **total** | **94/120 = 78.3%** (=) | **3/120 = 2.5%** (was 14.2%) |

Left on purpose (the rule is right, the case is labelled clean for another issue):
- pg3-027 CLIENT_TRUSTED_PRICE medium: `/internal/renewals` charges `body.AmountCents` from the request.
- pg3-044 CLIENT_TRUSTED_PRICE high: PaymentIntent `Amount = MinorUnits.From(req.Amount, ...)` from the request.
- bl-cs-c06 CURRENCY_MINOR_UNITS low: `invoice.Total * 100m` with `invoice.Currency` per record.

Noise on the other open clean cases (ag-areas debug / quality / performance, ag-practice; 102 cases): 3 with a pagos
finding, all real shapes (client UnitPrice summed into an order, float money in PHP).

## Doubtful / policy changes
- CHARGE_NO_IDEMPOTENCY: an opaque wrapper called once from a request handler is now quiet (double submit through an
  app client whose declaration is not visible / takes no key). Interactive double submit is still caught when the
  declaration offers a key, and through SDK / raw HTTP calls.
- COUPON_REUSE_RACE per-user low tier dropped when the redemption is locked (doc said "even when guarded").
- CLIENT_TRUSTED_PRICE in a refund handler is dropped only when a refund-vs-captured bound is visible (unbounded
  store-credit refunds are still reported, low).
