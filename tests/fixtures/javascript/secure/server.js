const express = require('express');
const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const User = require('./user');
const db = require('./db');

const app = express();
const BASE = path.resolve('/srv/files');
app.use(cors({ origin: ['https://app.example.org'], credentials: true }));

app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_HOOK);
  await db.query('INSERT INTO events (id) VALUES ($1) ON CONFLICT DO NOTHING', [event.id]);
  res.json({ received: true });
});

app.post('/login', rateLimit({ windowMs: 60000, max: 5 }), async (req, res) => {
  const user = await User.findOne({ name: String(req.body.name) });
  const token = jwt.sign({ id: user.id }, process.env.KEY, { expiresIn: '15m' });
  res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ ok: true });
});

app.use(requireAuth);

app.get('/user', async (req, res) => {
  res.json(await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]));
});

app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', '127.0.0.1'], (err, out) => res.json(out));
});

app.get('/file', (req, res) => {
  const full = path.resolve(BASE, req.query.name);
  if (!full.startsWith(BASE + path.sep)) return res.status(404).end();
  res.json(fs.readFileSync(full, 'utf8'));
});

app.get('/hello', (req, res) => {
  res.json({ hello: req.query.name });
});

app.get('/next', (req, res) => {
  res.redirect('/home');
});

app.post('/profile', async (req, res) => {
  const { name, city } = req.body;
  await User.create({ name: String(name), city: String(city), owner: req.user.id });
  res.json({ ok: true });
});

app.get('/verify', (req, res) => {
  res.json(jwt.verify(req.query.t, process.env.KEY, { algorithms: ['HS256'] }));
});

const key = Buffer.from(process.env.KEY, 'hex');
const cipher = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
const inviteCode = crypto.randomBytes(16).toString('hex');
