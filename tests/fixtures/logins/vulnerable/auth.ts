import bcrypt from 'bcrypt';
import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';
import jwt from 'jsonwebtoken';
import { users, logger, sendMail } from './own';

const app = express();
const JWT_SECRET = process.env.JWT_SECRET || 'local-dev-only'; // expect: auth.fixed-key
const mailKey = process.env['MAIL_API_KEY'] ?? 'mail-local-4711'; // expect: secret.named
const pepper = config.get<string>('auth.PASSWORD_SALT', 'pepper-for-all'); // expect: auth.fixed-key

app.use(
  session({
    resave: false,
    secret: 'please change this', // expect: auth.fixed-key
  }),
);

app.post('/password-reset', async (req, res) => {
  logger.info('reset asked', req.body); // expect: log.whole-request
  const code = Math.floor(Math.random() * 1000000); // expect: auth.weak-random
  await sendMail(req.body.email, code);
  res.json({ ok: true });
});

app.post('/partner/login', async (req, res) => {
  const claims = jwt.decode(req.body.token) as { sub: string }; // expect: auth.jwt-unverified
  res.json(await users.byId(claims.sub));
});

export async function store(password: string, rounds?: number) {
  return bcrypt.hash(password, rounds || 4); // expect: auth.weak-cost
}

export const derive = (password: string, salt: string) => crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha256'); // expect: auth.weak-cost

app.get('/report', async (req, res) => {
  try {
    res.json(await users.report());
  } catch (err) {
    res.status(500).send(err); // expect: api.error-detail
  }
});
