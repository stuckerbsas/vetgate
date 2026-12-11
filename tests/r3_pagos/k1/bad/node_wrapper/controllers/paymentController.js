const paymentService = require('../services/paymentService');
const Order = require('../models/order');

exports.pay = async (req, res, next) => {
  try {
    const order = await Order.findById(req.params.orderId);
    if (!order) return res.status(404).json({ error: 'not found' });
    const charge = await paymentService.chargeCard({
      customerId: req.user.stripeCustomerId,
      amountCents: req.body.amountCents,
      description: `Order ${order.id}`,
    });
    order.status = 'paid';
    order.chargeId = charge.id;
    await order.save();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
};
