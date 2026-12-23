import { Hono } from 'hono';
import { db } from './db';

export function buildInvoices() {
  const router = new Hono();
  router.delete('/:id', async (c) => { // expect: auth.missing
    await db.delete(invoices).where(eq(invoices.id, c.req.param('id')));
    return c.json({ ok: true });
  });
  return router;
}
