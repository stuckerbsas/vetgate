const express = require('express');
const Stripe = require('stripe');
const Order = require('../models/Order');
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  const intentId = req.body?.data?.object?.id;
  if (!intentId) return res.status(400).end();
  const intent = await stripe.paymentIntents.retrieve(intentId);
  if (intent.status === 'succeeded') {
    await Order.updateOne({ paymentIntentId: intent.id }, { $set: { status: 'paid' } });
  }
  res.json({ received: true });
});

module.exports = router;
