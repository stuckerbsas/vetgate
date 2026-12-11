const router = require('express').Router();
const Order = require('../models/Order');
const Product = require('../models/Product');

router.post('/checkout', async (req, res) => {
  const { items } = req.body;
  if (!items.every((i) => Number.isInteger(i.quantity) && i.quantity > 0)) return res.status(400).end();
  const products = await Product.find({ _id: { $in: items.map((i) => i.productId) } });
  const priceOf = new Map(products.map((p) => [String(p._id), p.priceCents]));
  const subtotal = items.reduce((sum, item) => sum + priceOf.get(item.productId) * item.quantity, 0);
  const order = await Order.create({ userId: req.user.id, items, subtotal });
  res.status(201).json(order);
});

module.exports = router;
