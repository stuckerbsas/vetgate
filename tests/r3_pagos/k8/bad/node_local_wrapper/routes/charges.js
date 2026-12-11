const express = require('express');
const { captureCharge } = require('../services/processor');
const Charge = require('../models/Charge');
const router = express.Router();

router.post('/charges', async (req, res) => {
  const { accountId, amountCents, cardToken } = req.body;
  if (!accountId || !cardToken) return res.status(400).json({ error: 'missing fields' });
  if (!Number.isInteger(amountCents) || amountCents <= 0) return res.status(400).json({ error: 'amount' });
  const result = await captureCharge(accountId, amountCents, cardToken);
  await Charge.create({ accountId, amountCents, providerId: result.id, status: result.status });
  res.status(201).json({ id: result.id });
});

module.exports = router;
