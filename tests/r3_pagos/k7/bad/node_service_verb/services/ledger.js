const db = require('../db');
const gateway = require('./gateway');

async function findPayment(id) {
  return db.payment.findUnique({ where: { id } });
}

async function processRefund(paymentId, amountCents) {
  const payment = await db.payment.findUnique({ where: { id: paymentId } });
  const refund = await gateway.refund(payment.chargeId, amountCents);
  await db.payment.update({ where: { id: paymentId }, data: { refundedCents: { increment: amountCents } } });
  return refund;
}

module.exports = { findPayment, processRefund };
