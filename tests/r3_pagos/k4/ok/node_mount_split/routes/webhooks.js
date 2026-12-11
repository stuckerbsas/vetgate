const express = require('express');
const Order = require('../models/Order');
const router = express.Router();

router.post('/payments', async (req, res) => {
  const event = req.body;
  if (event.type === 'payment.succeeded') {
    await Order.updateOne({ _id: event.data.orderId }, { $set: { status: 'paid' } });
  }
  res.json({ received: true });
});

module.exports = { router };
