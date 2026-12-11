// FIXTURE-RULES: ENDPOINT_NO_AUTH
const express = require('express');
const router = express.Router();

// SAFE: endpoints a caller without a session must reach
router.post('/login', (req, res) => res.json(signIn(req.body)));
router.post('/signup', (req, res) => res.json(createAccount(req.body)));
router.post('/password/forgot', (req, res) => res.json(sendResetMail(req.body.email)));
router.post('/token/refresh', (req, res) => res.json(refresh(req.body.refreshToken)));

// VULNERABLE: a write endpoint with no middleware
router.delete('/accounts/:id', (req, res) => res.json(closeAccount(req.params.id))); // EXPECT: ENDPOINT_NO_AUTH

module.exports = router;
