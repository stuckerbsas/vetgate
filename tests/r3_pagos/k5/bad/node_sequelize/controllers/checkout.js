const { Coupon, Order } = require('../models');

async function applyDiscount(req, res) {
  const { orderId, couponCode } = req.body;
  const order = await Order.findByPk(orderId);
  const coupon = await Coupon.findOne({ where: { code: couponCode } });
  if (!coupon) return res.status(400).json({ message: 'Coupon not found' });
  const discount = coupon.type === 'percent' ? Math.floor(order.subtotal * coupon.value / 100) : coupon.value;
  await order.update({ discount, total: order.subtotal - discount });
  return res.json(order);
}

module.exports = { applyDiscount };
