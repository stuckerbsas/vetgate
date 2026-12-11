const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const Order = require('../models/Order');
const router = express.Router();

router.post('/orders/:id/pay', async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (!order || order.userId !== req.user.id) return res.sendStatus(404);
  const charge = await stripe.charges.create({
    amount: order.totalCents,
    currency: 'usd',
    source: req.body.token,
    description: `Order ${order.id}`,
  });
  order.status = 'paid';
  order.chargeId = charge.id;
  await order.save();
  res.json({ chargeId: charge.id });
});

module.exports = router;
