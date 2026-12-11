// FIXTURE-RULES: ERROR_MIDDLEWARE_ARITY, ERROR_MIDDLEWARE_BEFORE_ROUTES, EMPTY_CATCH_BLOCK
const express = require('express');

const app = express();
const router = express.Router();

function errorHandler(err, req, res) { // EXPECT: ERROR_MIDDLEWARE_ARITY
  res.status(500).json({ error: 'failed' });
}

function goodErrorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  return res.status(500).json({ error: 'failed' });
}

// SAFE: a helper with the same shape, called directly from catch blocks
function sendError(err, req, res) {
  return res.status(500).json({ error: 'failed' });
}

app.use(express.json());
app.use(goodErrorHandler); // EXPECT: ERROR_MIDDLEWARE_BEFORE_ROUTES
app.use('/api/orders', router);
app.post('/api/pay', async (req, res) => {
  try {
    await charge(req.body);
    res.json({ ok: true });
  } catch (err) { return; } // EXPECT: EMPTY_CATCH_BLOCK
});
app.get('/api/x', async (req, res) => {
  try {
    await charge(req.body);
  } catch (err) {
    return sendError(err, req, res); // SAFE: handled
  }
});
app.use(errorHandler);
app.use((err, req, res) => { // EXPECT: ERROR_MIDDLEWARE_ARITY
  res.status(500).end();
});

const app2 = express();
app2.get('/health', (req, res) => res.send('ok'));
app2.use(goodErrorHandler); // SAFE: mounted last

module.exports = { app, app2 };

function onMessage(raw) {
  let message;
  try { message = JSON.parse(raw.toString()); } catch (_error) { return; } // SAFE: malformed input dropped
  handle(message);
}
