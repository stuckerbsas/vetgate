const express = require('express');
const { verifyStripeSignature } = require('../lib/stripeSignature');
const Order = require('../models/Order');
const router = express.Router();

router.use(express.raw({ type: 'application/json' }));
router.use(verifyStripeSignature);

router.post('/webhooks/stripe', async (req, res) => {
  const event = req.stripeEvent;
  if (event.type === 'checkout.session.completed') {
    await Order.updateOne({ sessionId: event.data.object.id }, { $set: { status: 'paid' } });
  }
  res.json({ received: true });
});

module.exports = router;
