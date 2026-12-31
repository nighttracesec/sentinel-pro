import { NextResponse } from 'next/server';
import { generateJWT, listInstallations } from '@/lib/github-app';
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

  const hasAppId = !!process.env.GITHUB_APP_ID;
  const hasPrivateKey = !!process.env.GITHUB_APP_PRIVATE_KEY;
  const hasWebhookSecret = !!process.env.GITHUB_APP_WEBHOOK_SECRET;

  let jwtValid = false;
  let jwtError: string | null = null;
  if (hasAppId && hasPrivateKey) {
    try {
      generateJWT();
      jwtValid = true;
    } catch (err: unknown) {
      jwtError = err instanceof Error ? err.message : String(err);
    }
  }

  let installationCount = 0;
  let installationsError: string | null = null;
  try {
    const installations = await listInstallations();
    installationCount = installations.length;
  } catch (err: unknown) {
    installationsError = err instanceof Error ? err.message : String(err);
  }

  return NextResponse.json({
    configured: hasAppId && hasPrivateKey && hasWebhookSecret,
    jwt: { valid: jwtValid, error: jwtError },
    installations: { count: installationCount, error: installationsError },
    env: {
      GITHUB_APP_ID: !!process.env.GITHUB_APP_ID,
      GITHUB_APP_PRIVATE_KEY: !!process.env.GITHUB_APP_PRIVATE_KEY,
      GITHUB_APP_WEBHOOK_SECRET: !!process.env.GITHUB_APP_WEBHOOK_SECRET,
    },
  });
}
