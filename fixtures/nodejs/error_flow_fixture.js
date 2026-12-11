// FIXTURE-RULES: FINALLY_OVERRIDES_EXCEPTION, SETTLED_REJECTIONS_IGNORED, CATCH_LEAVES_REQUEST_HANGING, PROMISE_REJECTION_SWALLOWED, WORKER_LOOP_UNCAUGHT_EXCEPTION, TIMER_UNHANDLED_REJECTION, CATCH_RETRIES_FOREVER, CATCH_ALL_AS_CLIENT_ERROR, RESOURCE_LEAK_ON_ERROR, UNHANDLED_MISSING_RECORD
const express = require('express');
const router = express.Router();

async function importRows(db, rows) {
  try {
    for (const row of rows) await db.insert(row);
  } finally {
    return rows.length; // EXPECT: FINALLY_OVERRIDES_EXCEPTION
  }
}

async function importSafe(db, rows) {
  try {
    for (const row of rows) await db.insert(row);
  } finally {
    db.close(); // SAFE: cleanup only
  }
}

async function notifyAll(users, mailer) {
  await Promise.allSettled(users.map((u) => mailer.send(u))); // EXPECT: SETTLED_REJECTIONS_IGNORED
  const results = await Promise.allSettled(users.map((u) => mailer.send(u))); // SAFE: outcomes inspected
  return results.filter((r) => r.status === 'rejected').length;
}

router.post('/orders', async (req, res) => {
  try {
    const order = await req.db.create(req.body);
    res.status(201).json(order);
  } catch (err) { // EXPECT: CATCH_LEAVES_REQUEST_HANGING
    console.log(err);
  }
});

router.get('/feed', async (req, res) => {
  let extra = [];
  try {
    extra = await req.recs.load();
  } catch (err) { // SAFE: responds after the try
    console.warn(err);
  }
  res.json({ extra });
});

router.post('/audit', (req, res) => {
  req.audit.record(req.body).catch(() => {}); // EXPECT: PROMISE_REJECTION_SWALLOWED
  // best-effort: the cache entry expires on its own
  req.cache.del(req.body.key).catch(() => {}); // SAFE: reason given
  res.sendStatus(202);
});

async function worker(queue) {
  while (true) { // EXPECT: WORKER_LOOP_UNCAUGHT_EXCEPTION
    const job = await queue.pop();
    await job.run();
  }
}

async function paginate(api) {
  let cursor = null;
  while (true) { // SAFE: leaves the loop when done
    const page = await api.list(cursor);
    if (!page.next) break;
    cursor = page.next;
  }
}

function startSync(svc) {
  setInterval(async () => { // EXPECT: TIMER_UNHANDLED_REJECTION
    await svc.sync();
  }, 60000);
  setInterval(async () => { // SAFE: caught
    try {
      await svc.sync();
    } catch (err) {
      console.error(err);
    }
  }, 60000);
}

async function connect(client) {
  for (;;) {
    try {
      await client.connect();
      return client;
    } catch (err) { // EXPECT: CATCH_RETRIES_FOREVER
      console.error(err.message);
    }
  }
}

router.get('/products/:id', async (req, res) => {
  try {
    res.json(await req.db.findById(req.params.id));
  } catch (err) { // EXPECT: CATCH_ALL_AS_CLIENT_ERROR
    res.status(404).json({ error: 'not found' });
  }
});

router.get('/items/:id', async (req, res, next) => {
  try {
    res.json(await req.db.findById(req.params.id));
  } catch (err) { // SAFE: type test
    if (err.name === 'CastError') return res.status(400).json({ error: 'bad id' });
    next(err);
  }
});

async function transfer(pool, a) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - 1 WHERE id = $1', [a]);
    await client.query('COMMIT');
  } catch (err) { // EXPECT: RESOURCE_LEAK_ON_ERROR
    throw err;
  } finally {
    client.release();
  }
}

router.get('/users/:id', async (req, res) => {
  const user = await req.User.findById(req.params.id);
  res.json({ name: user.name }); // EXPECT: UNHANDLED_MISSING_RECORD
});

router.get('/u2/:id', async (req, res) => {
  const user = await req.User.findById(req.params.id);
  if (!user) return res.sendStatus(404); // SAFE: checked
  res.json({ name: user.name });
});

module.exports = { router, importRows, importSafe, notifyAll, worker, paginate, startSync, connect, transfer };
