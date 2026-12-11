const TAX_RATE = 0.0825;

function cartTotals(items) {
  const subtotal = items.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const tax = subtotal * TAX_RATE;
  const total = subtotal + tax;
  return { subtotal, tax, total };
}

async function checkout(req, res) {
  const cart = await loadCart(req.user.id);
  const { total } = cartTotals(cart.items);
  const order = await Order.create({ userId: req.user.id, total });
  res.json({ orderId: order.id, total });
}

module.exports = { cartTotals, checkout };
