import { Router } from 'express';
import { prisma } from './db';
import { requireAuth } from './session';

export const orders = Router();
orders.use(requireAuth);

orders.patch('/orders/:id', async (req, res) => {
  const order = await prisma.order.update({ // expect: inj.massassign
    where: { id: req.params.id, ownerId: req.user.id },
    data: { ...req.body.changes, updatedAt: new Date() },
  });
  res.json(order);
});

orders.patch('/profile', async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.user.id } });
  Object.assign(user, req.body.profile); // expect: inj.massassign
  await prisma.user.update({ where: { id: req.user.id }, data: user });
  res.json({ ok: true });
});
