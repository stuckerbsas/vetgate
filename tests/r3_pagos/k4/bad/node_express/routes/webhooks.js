const express = require('express');
const Order = require('../models/Order');
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  const event = req.body;
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object;
      await Order.updateOne({ checkoutSessionId: session.id }, { $set: { status: 'paid', paidAt: new Date() } });
      break;
    }
    default:
      break;
  }
  res.json({ received: true });
});

module.exports = router;
