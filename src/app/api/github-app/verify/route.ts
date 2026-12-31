import { NextRequest, NextResponse } from 'next/server';
import { getAppSlug } from '@/lib/github-app';

export async function POST(_request: NextRequest) {
  const hasAppId = Boolean(process.env.GITHUB_APP_ID);
  const hasPrivateKey = Boolean(process.env.GITHUB_APP_PRIVATE_KEY);
  const hasWebhookSecret = Boolean(process.env.GITHUB_APP_WEBHOOK_SECRET);

  if (!hasAppId || !hasPrivateKey || !hasWebhookSecret) {
    return NextResponse.json({ configured: false }, { status: 200 });
  }

  try {
    const slug = await getAppSlug();
    return NextResponse.json({
      configured: true,
      appSlug: slug,
      appUrl: slug ? `https://github.com/apps/${slug}` : null,
    });
  } catch (err: unknown) {
    return NextResponse.json({
      configured: false,
      error: err instanceof Error ? err.message : String(err),
    }, { status: 200 });
  }
}
