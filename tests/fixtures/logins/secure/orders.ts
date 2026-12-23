import { Router } from 'express';
import { prisma } from './db';
import { requireAuth } from './session';

export const orders = Router();
orders.use(requireAuth);

orders.patch('/orders/:id', async (req, res) => {
  const { note, address } = req.body.changes;
  const changes = { note: String(note), address: String(address) };
  const order = await prisma.order.update({
    where: { id: req.params.id, ownerId: req.user.id },
    data: { ...changes, updatedAt: new Date() },
  });
  res.json(order);
});

orders.patch('/profile', async (req, res) => {
  const profile = { name: '', city: '' };
  Object.assign(profile, { name: String(req.body.profile.name), city: String(req.body.profile.city) });
  await prisma.user.update({ where: { id: req.user.id }, data: profile });
  res.json({ ok: true });
});
