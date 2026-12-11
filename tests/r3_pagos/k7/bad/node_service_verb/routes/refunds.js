const express = require('express');
const ledger = require('../services/ledger');
const router = express.Router();

router.post('/payments/:id/refunds', async (req, res) => {
  const payment = await ledger.findPayment(req.params.id);
  if (!payment) return res.sendStatus(404);
  const refund = await ledger.processRefund(payment.id, req.body.amountCents);
  res.status(201).json(refund);
});

module.exports = router;
