const express = require('express');
const Coupon = require('../models/Coupon');
const Cart = require('../models/Cart');
const router = express.Router();

router.post('/cart/apply-coupon', async (req, res) => {
  const cart = await Cart.findOne({ userId: req.user.id });
  const coupon = await Coupon.findOne({ code: req.body.code.toUpperCase() });
  if (!coupon) return res.status(404).json({ error: 'Invalid coupon' });
  const discount = Math.round(cart.subtotalCents * coupon.percentOff / 100);
  cart.discountCents = discount;
  cart.couponCode = coupon.code;
  await cart.save();
  res.json({ discountCents: discount, totalCents: cart.subtotalCents - discount });
});

module.exports = router;
