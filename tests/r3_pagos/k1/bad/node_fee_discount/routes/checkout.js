const router = require('express').Router();
const db = require('../db');

router.post('/checkout', async (req, res) => {
  const { items, shippingFee = 0, discount = 0 } = req.body;
  let subtotal = 0;
  for (const item of items) {
    const product = await db.product.findUnique({ where: { id: item.productId } });
    subtotal += product.priceCents * item.quantity;
  }
  const total = subtotal + Number(shippingFee) - Number(discount);
  const order = await db.order.create({ data: { userId: req.user.id, subtotal, total } });
  res.status(201).json(order);
});

module.exports = router;
