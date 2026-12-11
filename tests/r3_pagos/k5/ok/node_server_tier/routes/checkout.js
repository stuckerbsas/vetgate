const express = require('express');
const db = require('../db');
const router = express.Router();

const TIER_DISCOUNT = { bronze: 0, silver: 5, gold: 10 };

router.post('/checkout/quote', async (req, res) => {
  const { items, discountPercent } = req.body;
  const customer = await db.customer.findUnique({ where: { id: req.user.id } });
  let subtotal = 0;
  for (const item of items) {
    if (!Number.isInteger(item.quantity) || item.quantity < 1) return res.status(400).end();
    const product = await db.product.findUnique({ where: { id: item.productId } });
    subtotal += product.priceCents * item.quantity;
  }
  const pct = TIER_DISCOUNT[customer.tier] ?? 0;
  const discount = Math.round(subtotal * pct / 100);
  res.json({ subtotal, discount, total: subtotal - discount });
});

module.exports = router;
