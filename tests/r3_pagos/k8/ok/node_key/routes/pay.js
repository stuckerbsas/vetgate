const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const Order = require('../models/Order');
const IdempotencyRecord = require('../models/IdempotencyRecord');
const router = express.Router();

async function chargeOrder(order, token) {
  return stripe.charges.create({ amount: order.totalCents, currency: 'usd', source: token });
}

router.post('/orders/:id/pay', async (req, res) => {
  const key = req.get('Idempotency-Key');
  if (!key) return res.status(400).json({ error: 'Idempotency-Key required' });
  const previous = await IdempotencyRecord.findOne({ key, userId: req.user.id });
  if (previous) return res.status(previous.statusCode).json(previous.body);
  try {
    await IdempotencyRecord.create({ key, userId: req.user.id, statusCode: 102 });
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ error: 'in progress' });
    throw err;
  }
  const order = await Order.findById(req.params.id);
  const charge = await chargeOrder(order, req.body.token);
  const body = { chargeId: charge.id };
  await IdempotencyRecord.updateOne({ key, userId: req.user.id }, { statusCode: 200, body });
  res.json(body);
});

module.exports = router;
