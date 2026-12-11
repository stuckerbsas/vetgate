const express = require('express');
const { verifyProviderSignature } = require('./middleware/signature');
const webhookRoutes = require('./routes/webhooks');

const app = express();
app.use('/webhooks', express.raw({ type: 'application/json' }), verifyProviderSignature, webhookRoutes);
app.use(express.json());
module.exports = app;
