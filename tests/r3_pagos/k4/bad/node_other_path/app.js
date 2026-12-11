const express = require('express');
const { verifyProviderSignature } = require('./middleware/signature');
const billingRoutes = require('./routes/billing');
const webhookRoutes = require('./routes/webhooks');

const app = express();
app.use('/billing/events', express.raw({ type: 'application/json' }), verifyProviderSignature, billingRoutes);
app.use('/hooks', express.json(), webhookRoutes);
module.exports = app;
