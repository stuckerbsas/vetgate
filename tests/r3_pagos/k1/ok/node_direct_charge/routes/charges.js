const express = require('express');
const { capturePayment } = require('../services/processor');
const db = require('../db');
const router = express.Router();

router.post('/charges', async (req, res) => {
  const key = req.get('Idempotency-Key');
  if (!key) return res.status(400).json({ error: 'Idempotency-Key required' });
  const saved = await db.idempotencyRecord.findUnique({ where: { key } });
  if (saved) return res.status(saved.status).json(JSON.parse(saved.body));
  const { accountId, amountCents, cardToken } = req.body;
  if (!Number.isInteger(amountCents) || amountCents <= 0) return res.status(400).json({ error: 'amount' });
  const charge = await capturePayment({ accountId, amountCents, cardToken, idempotencyKey: key });
  const body = { id: charge.id, accountId, amountCents, status: charge.status };
  await db.idempotencyRecord.create({ data: { key, status: 201, body: JSON.stringify(body) } });
  res.status(201).json(body);
});

module.exports = router;
