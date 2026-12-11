const VAT = 0.21;

function addVat(order) {
  const subtotalCents = order.lines.reduce((s, l) => s + l.priceCents * l.quantity, 0);
  const vatCents = Math.round(subtotalCents * VAT);
  return { subtotalCents, vatCents, totalCents: subtotalCents + vatCents };
}

module.exports = { addVat };
