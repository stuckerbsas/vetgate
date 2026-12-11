// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
function devOnly(err, req, res, next) {
  const status = err.statusCode || 500;
  const body = { error: status >= 500 ? 'Internal server error' : err.message };
  if (process.env.NODE_ENV === 'development') {
    body.stack = err.stack;
  }
  return res.status(status).json(body); // SAFE: stack dev-only, message only below 500
}

function wrongBranch(err, req, res, next) {
  const status = err.statusCode || 500;
  const body = { error: status >= 500 ? err.message : 'Bad request' };
  return res.status(status).json(body); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
}

function unguardedStack(err, req, res, next) {
  const status = err.statusCode || 500;
  const body = { error: status < 500 ? err.message : 'Internal' };
  body.stack = err.stack;
  return res.status(status).json(body); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
}

function exposeFlag(err, req, res, next) {
  const body = { error: err.expose ? err.message : 'Internal server error' };
  return res.status(err.status || 500).json(body); // SAFE: http-errors expose flag
}

module.exports = { devOnly, wrongBranch, unguardedStack, exposeFlag };
