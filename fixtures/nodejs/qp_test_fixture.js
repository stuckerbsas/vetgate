// FIXTURE-RULES: SHARED_MUTABLE_STATE, CANCELLATION_NOT_FORWARDED, REQUEST_BODY_UNVALIDATED, STREAM_PIPE_CRASH, CALLBACK_CRASHES_PROCESS, RESPONSE_WITHOUT_RETURN, LOOSE_EQUALITY, CLIENT_PER_REQUEST, UNBOUNDED_QUERY, BLOCKING_CALL_IN_HANDLER, SEQUENTIAL_AWAITS, UNBOUNDED_CACHE, STATIC_ASSETS_NO_CACHE
const express = require('express');
const fs = require('fs');
const bcrypt = require('bcrypt');
const { Pool } = require('pg');
const User = require('./models/user');

const app = express();
const router = express.Router();
const pool = new Pool();
let currentUser = null; // EXPECT: SHARED_MUTABLE_STATE
let client;
const geoCache = new Map(); // EXPECT: UNBOUNDED_CACHE
const COUNTRIES = new Map();
COUNTRIES.set('AR', 'Argentina');

app.use(express.static('public')); // EXPECT: STATIC_ASSETS_NO_CACHE
app.use('/assets', express.static('assets', { maxAge: '7d' }));

router.use((req, res, next) => {
  currentUser = req.user; // EXPECT: SHARED_MUTABLE_STATE
  res.locals.user = req.user;
  next();
});

router.post('/users', async (req, res) => {
  const user = await User.create(req.body); // EXPECT: REQUEST_BODY_UNVALIDATED
  res.status(201).json(user);
});

router.post('/admins', validate(adminSchema), async (req, res) => {
  res.status(201).json(await User.create(req.body));
});

router.get('/report', (req, res) => {
  fs.createReadStream('/srv/report.pdf').pipe(res); // EXPECT: STREAM_PIPE_CRASH
});

router.post('/upload', (req, res) => {
  fs.writeFile('/tmp/x', req.body, (err) => {
    if (err) throw err; // EXPECT: CALLBACK_CRASHES_PROCESS
    res.sendStatus(201);
  });
});

router.get('/items/:id', async (req, res) => {
  const item = await User.findById(req.params.id);
  if (!item) {
    res.status(404).json({ error: 'not found' }); // EXPECT: RESPONSE_WITHOUT_RETURN
  }
  if (req.query.admin == true) { // EXPECT: LOOSE_EQUALITY
    return res.json(item);
  }
  if (item.owner == null) return res.json({});
  res.json(item);
});

router.get('/search', async (req, res) => {
  const controller = new AbortController();
  req.on('close', () => controller.abort());
  const a = await fetch(`https://a.example.com/q?x=${encodeURIComponent(req.query.q)}`); // EXPECT: CANCELLATION_NOT_FORWARDED, SEQUENTIAL_AWAITS
  const b = await fetch('https://b.example.com/q', { signal: controller.signal });
  res.json({ a: await a.json(), b: await b.json() });
});

router.get('/orders', async (req, res) => {
  const db = new Pool(); // EXPECT: CLIENT_PER_REQUEST
  if (!client) {
    client = new Pool();
  }
  const { rows } = await pool.query('SELECT id, total FROM orders ORDER BY id'); // EXPECT: UNBOUNDED_QUERY
  const { rows: mine } = await pool.query('SELECT id FROM orders WHERE user_id = $1', [req.user.id]);
  res.json({ rows, mine, db: !!db });
});

router.post('/register', async (req, res) => {
  const hash = bcrypt.hashSync(req.body.password, 12); // EXPECT: BLOCKING_CALL_IN_HANDLER
  const ok = await bcrypt.hash(req.body.password, 12);
  res.json({ hash, ok });
});

async function geo(ip) {
  if (geoCache.has(ip)) return geoCache.get(ip);
  const data = await (await fetch(`https://geo.example.com/${ip}`)).json();
  geoCache.set(ip, data); // EXPECT: UNBOUNDED_CACHE
  return data;
}

app.use(router);
module.exports = { app, geo };
