const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const ejs = require('ejs');
const serialize = require('node-serialize');
const cors = require('cors');
const User = require('./user');
const db = require('./db');

const app = express();
app.use(cors({ origin: true, credentials: true })); // expect: api.cors-any

app.get('/user', async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`); // expect: inj.sql
  res.json(rows);
});

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.json(out)); // expect: inj.cmd
});

app.get('/calc', (req, res) => {
  res.json(eval(req.query.sum)); // expect: inj.code
});

app.post('/login', async (req, res) => { // expect: auth.no-login-limit
  const user = await User.findOne({ name: req.body.name, password: req.body.password }); // expect: inj.nosql
  const token = jwt.sign({ id: user.id }, process.env.KEY); // expect: auth.jwt-no-expiry
  res.cookie('session', token); // expect: auth.cookie-httponly
  res.json({ ok: true });
});

app.get('/file', (req, res) => {
  res.json(fs.readFileSync('/srv/files/' + req.query.name, 'utf8')); // expect: inj.path
});

app.get('/fetch', async (req, res) => {
  const answer = await axios.get(req.query.url); // expect: inj.ssrf
  res.json(answer.data);
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>'); // expect: inj.xss
});

app.get('/next', (req, res) => {
  res.redirect(req.query.next); // expect: inj.redirect
});

app.get('/page', (req, res) => {
  res.json(ejs.render(req.query.template, {})); // expect: inj.ssti
});

app.post('/load', (req, res) => {
  res.json(serialize.unserialize(req.body.data)); // expect: inj.deser
});

app.get('/match', (req, res) => {
  res.json(new RegExp(req.query.pattern).test('some text')); // expect: inj.regex
});

app.post('/profile', async (req, res) => {
  await User.create(req.body); // expect: inj.massassign
  res.json({ ok: true });
});

app.post('/settings', (req, res) => {
  const settings = {};
  settings[req.body.group][req.body.key] = req.body.value; // expect: inj.proto
  res.json(settings);
});

app.get('/verify', (req, res) => {
  res.json(jwt.verify(req.query.t, null)); // expect: auth.jwt-unverified
});

const key = Buffer.from(process.env.KEY, 'hex');
const cipher = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16)); // expect: crypto.fixed-iv
const old = crypto.createCipheriv('des-ede3', key, null); // expect: crypto.weak-cipher
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // expect: crypto.short-key
const inviteCode = Math.random().toString(36).slice(2); // expect: auth.weak-random

app.post('/webhooks/stripe', express.json(), async (req, res) => { // expect: api.webhook-unsigned
  if (req.body.type === 'checkout.session.completed') {
    await db.query('UPDATE orders SET paid = true WHERE id = $1', [req.body.data.object.id]);
  }
  res.json({ received: true });
});
