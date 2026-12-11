const express = require('express');
const Coupon = require('../models/Coupon');
const Cart = require('../models/Cart');
const router = express.Router();

router.post('/cart/apply-coupon', async (req, res) => {
  const cart = await Cart.findOne({ userId: req.user.id });
  const coupon = await Coupon.findOne({ code: String(req.body.code).toUpperCase() });
  const now = new Date();
  if (!coupon || !coupon.active) return res.status(404).json({ error: 'Invalid coupon' });
  if (coupon.startsAt > now || coupon.expiresAt < now) return res.status(400).json({ error: 'Coupon expired' });
  if (coupon.minSubtotalCents && cart.subtotalCents < coupon.minSubtotalCents) {
    return res.status(400).json({ error: 'Cart total too low' });
  }
  if (coupon.maxUses !== null && coupon.timesUsed >= coupon.maxUses) return res.status(400).json({ error: 'Coupon exhausted' });
  const discount = Math.round(cart.subtotalCents * coupon.percentOff / 100);
  cart.discountCents = discount;
  cart.couponCode = coupon.code;
  await cart.save();
  res.json({ discountCents: discount });
});

module.exports = router;
