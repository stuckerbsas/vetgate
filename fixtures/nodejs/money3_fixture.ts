// FIXTURE-RULES: CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, REFUND_UNBOUNDED, CURRENCY_MINOR_UNITS, CLIENT_QUANTITY_UNBOUNDED, BALANCE_LOST_UPDATE
import { z } from 'zod';
import pLimit from 'p-limit';
import { pool, prisma } from './db';
import { createCharge } from './gateway';
import { geocoder } from './geo';

// the app's own charge helper, called without a receiver and without a key: its declaration is not visible (no key
// offered) and nothing retries the call, so the key is the helper's business (money_r1_fixture.ts: a helper that
// offers a key and a caller that leaves it out)
export async function payPermit(permit: { id: string; feeCents: number }, pm: string) {
  return createCharge({ amountCents: permit.feeCents, currency: 'EUR', paymentMethodId: pm });
}

// the same helper in a retry loop: every attempt is a new charge
export async function payPermitRetried(permit: { id: string; feeCents: number }, pm: string) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await createCharge({ amountCents: permit.feeCents, currency: 'EUR', paymentMethodId: pm }); // EXPECT: CHARGE_NO_IDEMPOTENCY
    } catch (e) { if (attempt === 2) throw e; }
  }
}

export async function payPermitSafe(permit: { id: string; feeCents: number }, pm: string) {
  return createCharge({ amountCents: permit.feeCents, currency: 'EUR', paymentMethodId: pm,
    idempotencyKey: `permit-${permit.id}` });
}

// p-limit bounds concurrency, not the number of billed lookups
export async function geocodeStops(rows: { address: string }[]) {
  const limit = pLimit(5);
  return Promise.all(rows.map((row) => limit(async () => geocoder.geocode(row.address)))); // EXPECT: PAID_CALL_UNCAPPED
}

const MAX_STOPS = 500;
export async function geocodeStopsSafe(rows: { address: string }[]) {
  if (rows.length > MAX_STOPS) throw new Error('too many stops');
  const limit = pLimit(5);
  return Promise.all(rows.map((row) => limit(async () => geocoder.geocode(row.address))));
}

// refunded total raised with no bound against what was captured
export async function refundDeposit(paymentId: string, amountCents: number) {
  await pool.query('UPDATE payments SET refunded_cents = refunded_cents + $1 WHERE id = $2', [amountCents, paymentId]); // EXPECT: REFUND_UNBOUNDED
}

export async function refundDepositSafe(paymentId: string, amountCents: number) {
  const r = await pool.query(
    'UPDATE payments SET refunded_cents = refunded_cents + $1 WHERE id = $2 AND refunded_cents + $1 <= captured_cents',
    [amountCents, paymentId],
  );
  return r.rowCount === 1;
}

// euros sent in a field the gateway reads as cents
export function intentBody(order: { totalEur: { toNumber(): number } }) {
  return { amountMinor: order.totalEur.toNumber(), currency: 'EUR' }; // EXPECT: CURRENCY_MINOR_UNITS
}

export function intentBodySafe(order: { totalCents: number }) {
  return { amountMinor: order.totalCents, currency: 'EUR' };
}

// order line quantity accepted with no lower bound
export const orderLine = z.object({
  productId: z.string(),
  quantity: z.number().int(), // EXPECT: CLIENT_QUANTITY_UNBOUNDED
});

export const orderLineSafe = z.object({
  productId: z.string(),
  quantity: z.number().int().min(1).max(50),
});

// read outside, checked, written back inside a plain transaction: still a lost update
export async function spendGiftCard(code: string, amountCents: number) {
  const card = await prisma.giftCard.findUnique({ where: { code } });
  if (!card || card.balanceCents < amountCents) throw new Error('insufficient');
  return prisma.$transaction(async (tx) => {
    await tx.giftCard.update({ where: { id: card.id }, data: { balanceCents: card.balanceCents - amountCents } }); // EXPECT: BALANCE_LOST_UPDATE
  });
}

export async function spendGiftCardSafe(code: string, amountCents: number) {
  return prisma.$transaction(async (tx) => {
    const r = await tx.giftCard.updateMany({
      where: { code, balanceCents: { gte: amountCents } },
      data: { balanceCents: { decrement: amountCents } },
    });
    if (r.count !== 1) throw new Error('insufficient');
  });
}
