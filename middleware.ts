import { NextRequest, NextResponse } from 'next/server';
import { jwtVerify } from 'jose';

const JWT_SECRET = new TextEncoder().encode(
  process.env.JWT_SECRET ?? 'traveloop-dev-secret-change-in-prod'
);
const COOKIE_NAME = 'traveloop_auth';

const PROTECTED_PREFIXES = ['/dashboard', '/trips', '/new-trip', '/profile'];
const AUTH_PATHS = ['/auth'];

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const token = request.cookies.get(COOKIE_NAME)?.value;

  const isProtected = PROTECTED_PREFIXES.some((p) => pathname.startsWith(p)) && !pathname.includes('/public');
  const isAuthPage = AUTH_PATHS.some((p) => pathname.startsWith(p));

  // Redirect unauthenticated users away from protected routes
  if (isProtected) {
    if (!token) {
      return NextResponse.redirect(new URL('/auth', request.url));
    }
    try {
      await jwtVerify(token, JWT_SECRET);
    } catch {
      const res = NextResponse.redirect(new URL('/auth', request.url));
      res.cookies.delete(COOKIE_NAME);
      return res;
    }
  }

  // Redirect authenticated users away from auth page
  if (isAuthPage && token) {
    try {
      await jwtVerify(token, JWT_SECRET);
      return NextResponse.redirect(new URL('/dashboard', request.url));
    } catch {
      // Invalid token — let them through to /auth
    }
  }

  return NextResponse.next();
}

export const config = {
  // Skip Next.js internals, static files, and API routes (API routes do their own auth)
  matcher: ['/((?!api|_next/static|_next/image|favicon.ico|.*\\..*).*)'],
};
