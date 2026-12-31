import { NextResponse } from 'next/server';
import { listInstallations } from '@/lib/github-app';
import { getAuthUser } from '@/lib/plan-gate';
import { isAdminEmail, isAdminUser } from '@/lib/admin';

export async function GET() {
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }
  if (!isAdminEmail(user.email ?? null) && !isAdminUser(user.subjectId)) {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }
  const installations = await listInstallations();
  return NextResponse.json({ installations });
}
