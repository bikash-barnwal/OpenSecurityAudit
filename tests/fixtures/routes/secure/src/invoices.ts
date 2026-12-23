import { Hono } from 'hono';
import { db } from './db';

export function buildInvoices() {
  const router = new Hono();
  router.delete('/:id', async (c) => {
    const user = c.get('user');
    await db.delete(invoices).where(and(eq(invoices.id, c.req.param('id')), eq(invoices.ownerId, user.id)));
    return c.json({ ok: true });
  });
  return router;
}
