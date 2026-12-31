const SLACK_WEBHOOK = process.env.SLACK_WEBHOOK_URL;

export type AlertSeverity = 'info' | 'warning' | 'error' | 'critical';

interface AlertPayload {
  severity: AlertSeverity;
  title: string;
  message: string;
  metadata?: Record<string, unknown>;
}

export async function sendAlert(payload: AlertPayload): Promise<void> {
  if (!SLACK_WEBHOOK) {
    console.debug('[NOTIFIER] No SLACK_WEBHOOK_URL configured — alert skipped');
    return;
  }

  const colors: Record<AlertSeverity, string> = {
    info: '#36a64f',
    warning: '#ffcc00',
    error: '#ff6600',
    critical: '#cc0000',
  };

  const blocks: Record<string, unknown>[] = [
    {
      type: 'header',
      text: { type: 'plain_text', text: `[${payload.severity.toUpperCase()}] ${payload.title}` },
    },
    {
      type: 'section',
      text: { type: 'mrkdwn', text: payload.message },
    },
  ];

  if (payload.metadata && Object.keys(payload.metadata).length > 0) {
    const fields = Object.entries(payload.metadata).map(([k, v]) => ({
      type: 'mrkdwn',
      text: `*${k}:* ${typeof v === 'object' ? '```' + JSON.stringify(v, null, 2) + '```' : String(v)}`,
    }));
    blocks.push({ type: 'section', fields });
  }

  try {
    const res = await fetch(SLACK_WEBHOOK, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        attachments: [{
          color: colors[payload.severity],
          blocks,
          ts: Math.floor(Date.now() / 1000),
        }],
      }),
    });

    if (!res.ok) {
      console.error('[NOTIFIER] Slack webhook returned', res.status);
    }
  } catch (err) {
    console.error('[NOTIFIER] Failed to send alert:', err);
  }
}
