const express = require('express');
const Order = require('../models/Order');
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  if (!req.headers['stripe-signature']) return res.status(400).send('missing signature');
  const sig = req.get('Stripe-Signature');
  if (!sig || sig == null) return res.sendStatus(400);
  const event = req.body;
  if (event.type === 'payment_intent.succeeded') {
    await Order.updateOne({ paymentIntentId: event.data.object.id }, { $set: { status: 'paid' } });
  }
  res.json({ received: true });
});

module.exports = router;
