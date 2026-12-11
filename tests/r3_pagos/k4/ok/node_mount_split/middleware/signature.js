const crypto = require('crypto');

exports.verifyProviderSignature = (req, res, next) => {
  const sig = Buffer.from(req.get('x-signature') || '', 'hex');
  const mac = crypto.createHmac('sha256', process.env.PAYMENT_WEBHOOK_SECRET).update(req.body).digest();
  if (sig.length !== mac.length || !crypto.timingSafeEqual(sig, mac)) return res.status(401).end();
  req.body = JSON.parse(req.body.toString('utf8'));
  next();
};
