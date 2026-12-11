const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const Order = require('../models/Order');
const router = express.Router();

router.post('/orders/:id/pay', async (req, res) => {
  const order = await Order.findById(req.params.id);
  const intent = await stripe.paymentIntents.create(
    { amount: order.totalCents, currency: 'usd', payment_method: req.body.paymentMethod, confirm: true },
    { idempotencyKey: `order-${order.id}-attempt-${order.paymentAttempt}` },
  );
  res.json({ status: intent.status });
});

module.exports = router;
