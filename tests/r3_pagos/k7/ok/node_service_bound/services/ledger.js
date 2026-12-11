const db = require('../db');
const gateway = require('./gateway');

async function processRefund(paymentId, amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) return { ok: false, error: 'invalid amount' };
  return db.$transaction(async (tx) => {
    const [payment] = await tx.$queryRaw`SELECT * FROM payments WHERE id = ${paymentId} FOR UPDATE`;
    const remaining = payment.captured_cents - payment.refunded_cents;
    if (amountCents > remaining) return { ok: false, error: 'exceeds refundable balance' };
    const refund = await gateway.refund(payment.charge_id, amountCents);
    await tx.payment.update({ where: { id: paymentId }, data: { refundedCents: { increment: amountCents } } });
    return { ok: true, refund };
  });
}

module.exports = { processRefund };
