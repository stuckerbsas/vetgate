function applyCoupon(cart, coupon) {
  const discountCents = Math.round(cart.subtotalCents * coupon.percentOff / 100);
  return { ...cart, discountCents, totalCents: cart.subtotalCents - discountCents };
}

module.exports = { applyCoupon };
