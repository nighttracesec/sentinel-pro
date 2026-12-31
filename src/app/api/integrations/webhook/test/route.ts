import { NextRequest, NextResponse } from 'next/server';
import { dispatchWebhookAlert } from '@/lib/webhook-notifier';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';

export async function POST(req: NextRequest) {
  const csrf = csrfGuard(req);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  try {
    const { webhookUrl, repoFullName } = await req.json();
    if (!webhookUrl || typeof webhookUrl !== 'string') {
      return NextResponse.json({ error: 'Missing webhookUrl parameter' }, { status: 400 });
    }

    const testPayload = {
      repoFullName: repoFullName || 'organization/repo-test',
      prNumber: 42,
      prTitle: 'test: sentinel enterprise telemetry verification',
      prUrl: 'https://github.com',
      riskScore: 85,
      verdict: 'CRITICAL',
      findingsCount: 3,
      criticalCount: 1,
      topFinding: 'OS_COMMAND_INJECTION detected in production path',
      eventHash: `test-audit-${Date.now().toString(36)}`,
      author: user.email?.split('@')[0] || 'sentinel-admin',
    };

    const result = await dispatchWebhookAlert(webhookUrl, testPayload);

    if (!result.success) {
      return NextResponse.json({ error: result.error || 'Failed to dispatch webhook' }, { status: 502 });
    }

    return NextResponse.json({ success: true, message: 'Test webhook delivered successfully' }, { status: 200 });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
