const router = require('express').Router();
const db = require('../db');

const SHIPPING_CENTS = { standard: 499, express: 1499 };

router.post('/checkout', async (req, res) => {
  const { items, shippingMethod } = req.body;
  let subtotal = 0;
  for (const item of items) {
    const product = await db.product.findUnique({ where: { id: item.productId } });
    subtotal += product.priceCents * item.quantity;
  }
  const shippingFee = SHIPPING_CENTS[shippingMethod] ?? SHIPPING_CENTS.standard;
  const total = subtotal + shippingFee;
  const order = await db.order.create({ data: { userId: req.user.id, subtotal, total } });
  res.status(201).json(order);
});

module.exports = router;
