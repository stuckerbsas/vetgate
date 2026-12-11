const express = require('express');
const Stripe = require('stripe');
const db = require('../db');
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const router = express.Router();

router.post('/create-payment-intent', async (req, res) => {
  const { items } = req.body;
  if (!Array.isArray(items) || items.length === 0) return res.status(400).end();
  let amount = 0;
  for (const item of items) {
    if (!Number.isInteger(item.quantity) || item.quantity < 1) return res.status(400).end();
    const product = await db.product.findUnique({ where: { id: item.productId } });
    if (!product) return res.status(400).end();
    amount += product.priceCents * item.quantity;
  }
  const paymentIntent = await stripe.paymentIntents.create({ amount, currency: 'usd' });
  res.json({ clientSecret: paymentIntent.client_secret });
});

module.exports = router;
