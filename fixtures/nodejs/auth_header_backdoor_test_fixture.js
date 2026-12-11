// FIXTURE-RULES: AUTH_BYPASS_PATTERN
const jwt = require('jsonwebtoken');

// VULNERABLE: a client-chosen header switch grants access
function requireAuth(req, res, next) {
  if (req.headers['x-dev-bypass'] === '1') { // EXPECT: AUTH_BYPASS_PATTERN
    req.user = { id: 1, role: 'admin' };
    return next();
  }
  return verify(req, res, next);
}

// SAFE: the header is compared with a configured secret (internal service token)
function requireService(req, res, next) {
  if (req.get('x-internal-token') === process.env.INTERNAL_TOKEN) {
    return next();
  }
  return res.status(401).end();
}

// SAFE: a debug header that only changes logging
function traceRequest(req, res, next) {
  if (req.headers['x-debug-trace']) {
    console.log('trace', req.path);
  }
  return next();
}

// SAFE: a skip header whose branch denies
function strict(req, res, next) {
  if (req.headers['x-skip-auth']) {
    return res.status(403).json({ error: 'not allowed' });
  }
  req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
  return next();
}

// SAFE: an ordinary header, and a non-auth function routing internal traffic
function tagDevice(req, res, next) {
  if (req.headers['x-device-id']) {
    req.deviceId = req.headers['x-device-id'];
    return next();
  }
  return next();
}

function routeInternal(req, res, next) {
  if (req.headers['x-internal']) {
    req.queue = 'internal';
    return next();
  }
  return next();
}

module.exports = { requireAuth, requireService, traceRequest, strict, tagDevice, routeInternal };
