'use server';
import { db } from '@/lib/db';
import { auth } from '@/lib/auth';

export async function removeTeam(id: string) {
  const session = await auth();
  if (!session) throw new Error('not logged in');
  await db.team.delete({ where: { id, ownerId: session.user.id } });
}
