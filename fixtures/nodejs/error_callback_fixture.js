// FIXTURE-RULES: ERROR_CALLBACK_IGNORED, CLIENT_RELEASE_SKIPPED_ON_ERROR
const fs = require('fs');

function readConfig(path, res) {
  fs.readFile(path, 'utf8', (err, data) => { // EXPECT: ERROR_CALLBACK_IGNORED
    res.json(JSON.parse(data));
  });
}

function readChecked(path, res, next) {
  fs.readFile(path, 'utf8', (err, data) => { // SAFE: err checked
    if (err) return next(err);
    res.json(JSON.parse(data));
  });
}

function listErrors(errors) {
  return errors.map((error, i) => i); // SAFE: array iteration
}

async function transfer(pool, a, b) {
  const client = await pool.connect(); // EXPECT: CLIENT_RELEASE_SKIPPED_ON_ERROR
  await client.query('BEGIN');
  await client.query('UPDATE accounts SET balance = balance - 1 WHERE id = $1', [a]);
  await client.query('COMMIT');
  client.release();
}

async function transferSafe(pool, a) {
  const client = await pool.connect(); // SAFE: released in finally
  try {
    await client.query('UPDATE accounts SET balance = balance - 1 WHERE id = $1', [a]);
  } finally {
    client.release();
  }
}

module.exports = { readConfig, readChecked, listErrors, transfer, transferSafe };
