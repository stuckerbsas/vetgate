const express = require('express');
const { activateSubscription, fulfillOrder } = require('./services/billing');

const app = express();
app.use(express.json());

app.post('/api/payments/webhook', async (req, res) => {
  const signature = req.headers['x-provider-signature'];
  if (!signature || signature.length < 16) return res.status(401).json({ error: 'unauthorized' });
  const { type, data } = req.body;
  if (type === 'subscription.paid') await activateSubscription(data.customerId);
  if (type === 'order.paid') await fulfillOrder(data.orderId);
  res.sendStatus(200);
});

app.listen(3000);
