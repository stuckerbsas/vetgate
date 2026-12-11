// FIXTURE-RULES: CHARGE_NO_IDEMPOTENCY, PAYMENT_WEBHOOK_UNVERIFIED, CLIENT_TRUSTED_PRICE
// r1 pagos: false-alarm shapes (quiet) next to their vulnerable twins (EXPECT).
import { Router } from 'express';
import { verifyGateway } from './lib/webhookAuth';
import { orders } from './repos/orders';
import { pool } from './db';

export interface CardChargeInput {
  amountCents: number;
  currency: string;
  paymentMethodId: string;
  idempotencyKey?: string;
}

// the app's charge helper takes an optional key and forwards it
export async function chargeCard(input: CardChargeInput) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (input.idempotencyKey) headers['idempotency-key'] = input.idempotencyKey;
  return fetch('https://gateway.example/v1/charges', { method: 'POST', headers, body: JSON.stringify(input) });
}

export const router = Router();

router.post('/tickets/:id/pay', async (req, res) => {
  const ticket = await orders.findTicket(req.params.id);
  // the helper offers a key and this call leaves it out: a double submit charges twice
  const charge = await chargeCard({ amountCents: ticket.priceCents, currency: 'EUR', paymentMethodId: req.body.pm }); // EXPECT: CHARGE_NO_IDEMPOTENCY
  res.json(charge);
});

router.post('/tickets/:id/pay-once', async (req, res) => {
  const ticket = await orders.findTicket(req.params.id);
  const charge = await chargeCard({ amountCents: ticket.priceCents, currency: 'EUR', paymentMethodId: req.body.pm,
    idempotencyKey: `ticket-${ticket.id}` });
  res.json(charge);
});

// signature checked by the verifier mounted on the route (defined in another file)
router.post('/webhooks/payments', verifyGateway, async (req, res) => {
  const event = req.body;
  if (event.meta.event_name === 'order_created') {
    await orders.markPaid(event.data.attributes.order_id);
  }
  res.sendStatus(200);
});

router.post('/webhooks/payments-open', async (req, res) => {
  const event = req.body; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  if (event.meta.event_name === 'order_created') {
    await orders.markPaid(event.data.attributes.order_id); // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  }
  res.sendStatus(200);
});

// a refund amount is typed by staff on purpose; once bounded by what was captured it is not a client price
router.post('/rentals/:rentalId/refunds', async (req, res) => {
  const { amountCents } = req.body;
  const reserved = await pool.query(
    'UPDATE rental_payments SET refunded_cents = refunded_cents + $1 WHERE rental_id = $2 AND refunded_cents + $1 <= captured_cents',
    [amountCents, req.params.rentalId]);
  if (reserved.rowCount !== 1) return res.status(409).end();
  await pool.query('INSERT INTO rental_refunds (rental_id, amount_cents) VALUES ($1, $2)', [req.params.rentalId, amountCents]);
  res.status(201).json({ amountCents });
});

// the same refund with no bound: still reported (low, refund context)
router.post('/rentals/:rentalId/refunds-open', async (req, res) => {
  const { amountCents } = req.body; // EXPECT: CLIENT_TRUSTED_PRICE
  await prisma.rentalRefund.create({ data: { rentalId: req.params.rentalId, amountCents } }); // EXPECT: CLIENT_TRUSTED_PRICE
  res.status(201).end();
});
