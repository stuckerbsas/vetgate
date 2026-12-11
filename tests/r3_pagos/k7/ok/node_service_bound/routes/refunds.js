const express = require('express');
const ledger = require('../services/ledger');
const router = express.Router();

router.post('/payments/:id/refunds', async (req, res) => {
  const result = await ledger.processRefund(req.params.id, req.body.amountCents);
  if (!result.ok) return res.status(422).json({ error: result.error });
  res.status(201).json(result.refund);
});

module.exports = router;
