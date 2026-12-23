import { Hono } from 'hono';
import { requireAuth, requireRole } from './auth';
import { buildInvoices } from './invoices';
import { buildReports } from './reports';

const app = new Hono();
app.use('*', requireAuth);
app.route('/invoices', buildInvoices());
app.route('/reports', buildReports());

const purge = [requireRole('admin'), async (c) => c.json(await wipe())];
app.delete('/cache', ...purge);

export default app;
