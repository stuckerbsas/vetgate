const psp = require('./psp');

async function confirmSettlement(orderId, amountCents) {
  const report = await psp.settlements.retrieve(orderId);
  return { success: report.status === 'settled' && report.amountCents === amountCents, settledCents: report.amountCents };
}

function isPaymentRequired(order) {
  return true;
}

module.exports = { confirmSettlement, isPaymentRequired };
