'use server';
import { db } from '@/lib/db';
import { auth } from '@/lib/auth';

export async function rename(id: string, name: string) {
  const session = await auth();
  await db.team.update({ where: { id, ownerId: session.user.id }, data: { name } });
}

export async function invite(email: string) {
  const session = await auth();
  await db.invite.create({ data: { email, by: session.user.id } });
}

export async function removeTeam(id: string) { // expect: auth.server-action
  await db.team.delete({ where: { id } });
}
