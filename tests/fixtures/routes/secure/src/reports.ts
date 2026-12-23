import { Hono } from 'hono';
import { lookup } from 'node:dns/promises';

// Same variable name as in the other builder. The two routers must not be mixed up.
export function buildReports() {
  const router = new Hono();
  router.post('/', async (c) => {
    const { target } = await c.req.json();
    await assertAllowedHost(target);
    const answer = await fetch(target, { redirect: 'error' });
    return c.text(await answer.text());
  });
  return router;
}

async function assertAllowedHost(address: string) {
  const { hostname } = new URL(address);
  const { address: ip } = await lookup(hostname);
  if (isPrivate(ip)) throw new Error('This address is not allowed.');
}
