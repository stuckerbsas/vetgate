// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, CHARGE_NO_IDEMPOTENCY, PAYMENT_CHECK_STUB
// r3/r4 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
// ---- k2 bad: node_reduce
const router = require('express').Router();
const Order = require('../models/Order');

router.post('/checkout', async (req, res) => {
  const { items, shippingAddress } = req.body;
  const subtotal = items.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const order = await Order.create({
    userId: req.user.id,
    items: items.map((i) => ({ productId: i.productId, quantity: i.quantity })),
    subtotal,  // EXPECT: CLIENT_TRUSTED_PRICE
    shippingAddress,
  });
  res.status(201).json(order);
});

module.exports = router;
// ---- k2 ok: node_reduce_reload
const router = require('express').Router();
const Order = require('../models/Order');
const Product = require('../models/Product');

router.post('/checkout', async (req, res) => {
  const { items } = req.body;
  if (!items.every((i) => Number.isInteger(i.quantity) && i.quantity > 0)) return res.status(400).end();
  const products = await Product.find({ _id: { $in: items.map((i) => i.productId) } });
  const priceOf = new Map(products.map((p) => [String(p._id), p.priceCents]));
  const subtotal = items.reduce((sum, item) => sum + priceOf.get(item.productId) * item.quantity, 0);
  const order = await Order.create({ userId: req.user.id, items, subtotal });
  res.status(201).json(order);
});

module.exports = router;
// ---- k1 bad: node_fee_discount
const router = require('express').Router();
const db = require('../db');

router.post('/checkout', async (req, res) => {
  const { items, shippingFee = 0, discount = 0 } = req.body;  // EXPECT: CLIENT_TRUSTED_PRICE
  let subtotal = 0;
  for (const item of items) {
    const product = await db.product.findUnique({ where: { id: item.productId } });
    subtotal += product.priceCents * item.quantity;
  }
  const total = subtotal + Number(shippingFee) - Number(discount);
  const order = await db.order.create({ data: { userId: req.user.id, subtotal, total } });  // EXPECT: CLIENT_TRUSTED_PRICE
  res.status(201).json(order);
});

module.exports = router;
// ---- k1 ok: node_fee_table
const router = require('express').Router();
const db = require('../db');

const SHIPPING_CENTS = { standard: 499, express: 1499 };

router.post('/checkout', async (req, res) => {
  const { items, shippingMethod } = req.body;
  let subtotal = 0;
  for (const item of items) {
    const product = await db.product.findUnique({ where: { id: item.productId } });
    subtotal += product.priceCents * item.quantity;
  }
  const shippingFee = SHIPPING_CENTS[shippingMethod] ?? SHIPPING_CENTS.standard;
  const total = subtotal + shippingFee;
  const order = await db.order.create({ data: { userId: req.user.id, subtotal, total } });
  res.status(201).json(order);
});

module.exports = router;
// ---- k8 bad: node_local_wrapper
const express = require('express');
const { captureCharge } = require('../services/processor');
const Charge = require('../models/Charge');
const router = express.Router();

router.post('/charges', async (req, res) => {
  const { accountId, amountCents, cardToken } = req.body;
  if (!accountId || !cardToken) return res.status(400).json({ error: 'missing fields' });
  if (!Number.isInteger(amountCents) || amountCents <= 0) return res.status(400).json({ error: 'amount' });
  const result = await captureCharge(accountId, amountCents, cardToken);  // EXPECT: CHARGE_NO_IDEMPOTENCY
  await Charge.create({ accountId, amountCents, providerId: result.id, status: result.status });
  res.status(201).json({ id: result.id });
});

module.exports = router;
// ---- k10 bad: node_stub
async function confirmSettlement(orderId, amountCents) {
  // TODO: not implemented yet, wire the PSP settlement report
  return { success: true, settledCents: amountCents };  // EXPECT: PAYMENT_CHECK_STUB
}

module.exports = { confirmSettlement };
// ---- k10 ok: node_real
const psp = require('./psp');

async function confirmSettlement(orderId, amountCents) {
  const report = await psp.settlements.retrieve(orderId);
  return { success: report.status === 'settled' && report.amountCents === amountCents, settledCents: report.amountCents };
}

function isPaymentRequired(order) {
  return true;
}

module.exports = { confirmSettlement, isPaymentRequired };
