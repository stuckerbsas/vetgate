const crypto = require('crypto');
const express = require('express');
const Order = require('../models/Order');
const router = express.Router();

router.post('/payments/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.get('X-Signature');
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  if (signature !== expected) return res.status(401).end();
  const event = JSON.parse(req.body.toString('utf8'));
  if (event.status === 'approved') {
    await Order.update({ status: 'paid' }, { where: { id: event.orderId } });
  }
  res.sendStatus(204);
});

module.exports = router;
