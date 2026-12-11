// FIXTURE-RULES: PATH_TRAVERSAL, OPEN_REDIRECT, SSRF, INSECURE_COOKIE
// Item 3.2: allow-list checks made through a same-file helper, and cookie flags on non-session cookies.
const express = require('express');
const path = require('path');
const fs = require('fs');
const Router = require('koa-router');
const app = express();
const router = new Router();
const PUBLIC = path.join(__dirname, 'public');
const ALLOWED = new Set(['logo.png', 'app.css']);
const TARGETS = ['/docs', '/pricing'];
const HOSTS = ['cdn.example.com', 'img.example.com'];

function isAllowedAsset(name) {
  return ALLOWED.has(name);
}
function isBlockedTarget(u) {
  return !TARGETS.includes(u);
}
function isListedTarget(u) {
  return TARGETS.includes(u);
}
function looksFine(u) {
  return u.length > 0;
}
function isAllowedHost(u) {
  try {
    return HOSTS.includes(new URL(u).hostname);
  } catch (e) {
    return false;
  }
}

app.get('/a/:name', (req, res) => {
  if (!isAllowedAsset(req.params.name)) return res.sendStatus(404);
  res.sendFile(path.join(PUBLIC, req.params.name)); // SAFE: helper allow-list with early exit
});

app.get('/b/:name', (req, res) => {
  if (!looksFine(req.params.name)) return res.sendStatus(404);
  res.sendFile(path.join(PUBLIC, req.params.name)); // EXPECT: PATH_TRAVERSAL
});

router.get('/go1', async (ctx) => {
  const to = ctx.query.url;
  ctx.redirect(isListedTarget(to) ? to : '/'); // SAFE: helper allow-list picks the value
});

router.get('/go2', async (ctx) => {
  const to = ctx.query.url;
  ctx.redirect(isListedTarget(to) ? '/' : to); // EXPECT: OPEN_REDIRECT
});

router.get('/go3', async (ctx) => {
  const to = ctx.query.url;
  ctx.redirect(isBlockedTarget(to) ? to : '/'); // EXPECT: OPEN_REDIRECT
});

router.get('/go4', async (ctx) => {
  const to = ctx.query.url;
  ctx.redirect(looksFine(to) ? to : '/'); // EXPECT: OPEN_REDIRECT
});

router.get('/p1', async (ctx) => {
  const target = ctx.query.target;
  if (!isAllowedHost(target)) ctx.throw(400, 'host not allowed');
  ctx.body = await fetch(target); // SAFE: host allow-list, koa ctx.throw exits
  ctx.type = fs.readFileSync(target); // EXPECT: PATH_TRAVERSAL
});

router.get('/p2', async (ctx) => {
  const target = ctx.query.target;
  if (!looksFine(target)) ctx.throw(400, 'bad');
  ctx.body = await fetch(target); // EXPECT: SSRF
});

app.post('/theme', (req, res) => {
  res.cookie('theme', req.body.theme === 'dark' ? 'dark' : 'light', { httpOnly: false, secure: false }); // EXPECT: INSECURE_COOKIE (low only: UI preference cookie)
  res.cookie('session', req.body.s, { httpOnly: true, secure: false }); // EXPECT: INSECURE_COOKIE
  res.cookie('remember_me', '1', { httpOnly: true, secure: false }); // EXPECT: INSECURE_COOKIE
  res.sendStatus(204);
});

module.exports = { app, router };
