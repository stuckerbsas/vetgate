const router = require('express').Router();
const Product = require('../models/Product');
const Order = require('../models/Order');

router.post('/orders', async (req, res) => {
  const product = await Product.findById(req.body.productId);
  const quantity = Math.max(1, parseInt(req.body.quantity, 10));
  const subtotal = product.price * quantity;
  const tax = subtotal * 0.07;
  const shipping = subtotal > 50 ? 0 : 4.99;
  const total = subtotal + tax + shipping;
  const order = await Order.create({ productId: product.id, quantity, subtotal, tax, shipping, total, userId: req.user.id });
  res.status(201).json(order);
});

module.exports = router;
