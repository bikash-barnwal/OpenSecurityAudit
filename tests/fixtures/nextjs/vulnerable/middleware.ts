import { NextResponse } from 'next/server';

export function middleware(request) {
  if (!request.cookies.get('session')) return NextResponse.redirect(new URL('/login', request.url)); // expect: auth.middleware-only
}
export const config = { matcher: ['/api/:path*'] };
