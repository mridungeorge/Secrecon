import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

/** GET /api/health — liveness for deploy.sh / uptime checks. No tenant data, no auth. */
export function GET() {
  return NextResponse.json({ ok: true });
}
