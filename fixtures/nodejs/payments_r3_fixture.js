// FIXTURE-RULES: PAYMENT_WEBHOOK_UNVERIFIED, CLIENT_DISCOUNT_UNBOUNDED, MONEY_FLOAT
// r3 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
// ---- k4 bad: node_presence
const express = require('express');
const Order = require('../models/Order');
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  if (!req.headers['stripe-signature']) return res.status(400).send('missing signature');
  const sig = req.get('Stripe-Signature');
  if (!sig || sig == null) return res.sendStatus(400);
  const event = req.body;  // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  if (event.type === 'payment_intent.succeeded') {
    await Order.updateOne({ paymentIntentId: event.data.object.id }, { $set: { status: 'paid' } });  // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  }
  res.json({ received: true });
});

module.exports = router;
// ---- k5 bad: node_sequelize
const { Coupon, Order } = require('../models');

async function applyDiscount(req, res) {
  const { orderId, couponCode } = req.body;
  const order = await Order.findByPk(orderId);
  const coupon = await Coupon.findOne({ where: { code: couponCode } });
  if (!coupon) return res.status(400).json({ message: 'Coupon not found' });
  const discount = coupon.type === 'percent' ? Math.floor(order.subtotal * coupon.value / 100) : coupon.value;  // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
  await order.update({ discount, total: order.subtotal - discount });
  return res.json(order);
}

module.exports = { applyDiscount };
// ---- k5 ok: node_expired_method
const { Coupon, Order } = require('../models');

async function applyDiscount(req, res) {
  const { orderId, couponCode } = req.body;
  const order = await Order.findByPk(orderId);
  const coupon = await Coupon.findOne({ where: { code: couponCode } });
  if (!coupon || !coupon.enabled || coupon.isExpired() || order.subtotal < coupon.minimumSubtotal) {
    return res.status(400).json({ message: 'Coupon not applicable' });
  }
  const discount = Math.floor(order.subtotal * coupon.value / 100);
  await order.update({ discount, total: order.subtotal - discount });
  return res.json(order);
}

module.exports = { applyDiscount };
// ---- k9 bad: node_reduce
const TAX_RATE = 0.0825;

function cartTotals(items) {
  const subtotal = items.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const tax = subtotal * TAX_RATE;  // EXPECT: MONEY_FLOAT
  const total = subtotal + tax;
  return { subtotal, tax, total };
}

async function checkout(req, res) {
  const cart = await loadCart(req.user.id);
  const { total } = cartTotals(cart.items);
  const order = await Order.create({ userId: req.user.id, total });
  res.json({ orderId: order.id, total });
}

module.exports = { cartTotals, checkout };
// ---- k9 ok: node_cents_rate
const VAT = 0.21;

function addVat(order) {
  const subtotalCents = order.lines.reduce((s, l) => s + l.priceCents * l.quantity, 0);
  const vatCents = Math.round(subtotalCents * VAT);
  return { subtotalCents, vatCents, totalCents: subtotalCents + vatCents };
}

module.exports = { addVat };
