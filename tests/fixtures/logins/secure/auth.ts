import bcrypt from 'bcrypt';
import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';
import jwt from 'jsonwebtoken';
import { users, logger, sendMail, mustHave } from './own';

const app = express();
const JWT_SECRET = mustHave('JWT_SECRET');
const siteKey = process.env.TURNSTILE_SITE_KEY ?? 'public-site-value';
const issuer = process.env.JWT_ISSUER || 'https://shop.example';
const tokenUrl = process.env.TOKEN_URL || 'https://login.example/token';

app.use(session({ resave: false, saveUninitialized: false, secret: mustHave('SESSION_SECRET') }));

app.post('/password-reset', async (req, res) => {
  logger.info({ route: 'password-reset', fields: Object.keys(req.body) });
  const code = crypto.randomInt(100000, 1000000);
  await sendMail(req.body.email, code);
  res.json({ ok: true });
});

app.post('/partner/login', async (req, res) => {
  const claims = jwt.verify(req.body.token, JWT_SECRET, { algorithms: ['HS256'] }) as { sub: string };
  res.json(await users.byId(claims.sub));
});

export function sign(sub: string) {
  const options = { expiresIn: '15m', issuer };
  return jwt.sign({ sub }, JWT_SECRET, options);
}

export async function store(password: string) {
  return bcrypt.hash(password, 12);
}

export function pickColour(list: string[]) {
  const id = Math.floor(Math.random() * list.length);
  return list[id];
}

app.get('/files/:name', (req, res) => {
  const name = req.params.name;
  if (!name.includes('/')) {
    res.sendFile(path.resolve('manuals/', name));
  }
});

app.get('/report', async (req, res) => {
  try {
    res.json(await users.report());
  } catch (err) {
    logger.error('report failed', err);
    res.status(500).send({ error: 'The report failed.' });
  }
});
