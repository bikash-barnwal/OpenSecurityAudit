import { Hono } from 'hono';
import { exec } from 'node:child_process';
import { requireAuth } from './auth';
import { createHandlers, orderSchema, validate } from './factory';
import { buildInvoices } from './invoices';

const app = new Hono();

// This router is mounted before the login check, so the check never runs for it.
app.route('/invoices', buildInvoices());
app.use('/orders/*', requireAuth);

const ping = createHandlers(validate('json', orderSchema), async (c) => {
  const { host } = c.req.valid('json');
  exec('ping -c 1 ' + host); // expect: inj.cmd
  return c.json({ ok: true });
});
app.post('/orders/ping', ...ping);

export default app;
