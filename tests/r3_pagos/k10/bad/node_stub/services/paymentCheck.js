async function confirmSettlement(orderId, amountCents) {
  // TODO: not implemented yet, wire the PSP settlement report
  return { success: true, settledCents: amountCents };
}

module.exports = { confirmSettlement };
