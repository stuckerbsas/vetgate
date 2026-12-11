const router = require('express').Router();
const Order = require('../models/Order');

router.post('/checkout', async (req, res) => {
  const { items, shippingAddress } = req.body;
  const subtotal = items.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const order = await Order.create({
    userId: req.user.id,
    items: items.map((i) => ({ productId: i.productId, quantity: i.quantity })),
    subtotal,
    shippingAddress,
  });
  res.status(201).json(order);
});

module.exports = router;
