const TAX_RATE_BPS = 825;

function cartTotals(items) {
  const subtotalCents = items.reduce((sum, item) => sum + item.priceCents * item.quantity, 0);
  const taxCents = Math.round((subtotalCents * TAX_RATE_BPS) / 10000);
  const totalCents = subtotalCents + taxCents;
  return { subtotalCents, taxCents, totalCents };
}

module.exports = { cartTotals };
