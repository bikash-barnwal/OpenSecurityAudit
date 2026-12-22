import { db } from '@/lib/db';

export async function GET() {
  return Response.json(await db.order.findMany());
}

export async function POST(request: Request) {
  const { item } = await request.json();
  return Response.json(await db.order.create({ data: { item: String(item) } }));
}
