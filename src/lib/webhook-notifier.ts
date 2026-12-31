/**
 * Sentinel Security Intelligence: Webhook & SIEM Dispatcher
 * Multi-target dispatcher supporting Microsoft Teams, Slack, and Generic SIEMs.
 */

export interface WebhookAlertPayload {
  repoFullName: string;
  prNumber?: number;
  prTitle?: string;
  prUrl?: string;
  riskScore: number;
  verdict: string;
  findingsCount: number;
  criticalCount: number;
  topFinding?: string;
  eventHash?: string;
  author?: string;
}

export async function dispatchWebhookAlert(
  webhookUrl: string,
  payload: WebhookAlertPayload,
): Promise<{ success: boolean; status?: number; error?: string }> {
  if (!webhookUrl || !webhookUrl.startsWith('http')) {
    return { success: false, error: 'Invalid webhook URL provided' };
  }

  const isTeams = webhookUrl.includes('office.com') || webhookUrl.includes('microsoft.com') || webhookUrl.includes('webhook.office');
  const isSlack = webhookUrl.includes('slack.com') || webhookUrl.includes('hooks.slack.com');

  const riskColor = payload.riskScore >= 80 ? '#dc2626' : payload.riskScore >= 40 ? '#f59e0b' : '#10b981';
  const themeColor = payload.riskScore >= 80 ? 'dc2626' : payload.riskScore >= 40 ? 'f59e0b' : '10b981';

  let body: Record<string, unknown>;

  if (isTeams) {
    // Microsoft Teams MessageCard / Office 365 Connector format
    body = {
      '@type': 'MessageCard',
      '@context': 'https://schema.org/extensions',
      summary: `[Sentinel Alert] ${payload.verdict}: ${payload.repoFullName} PR #${payload.prNumber || 'N/A'}`,
      themeColor,
      title: `🚨 Sentinel Security Alert // ${payload.verdict}`,
      sections: [
        {
          activityTitle: `Repository: **${payload.repoFullName}** (PR #${payload.prNumber || 'N/A'})`,
          activitySubtitle: `Author: @${payload.author || 'unknown'} | Risk Score: **${payload.riskScore}/100**`,
          facts: [
            { name: 'PR Title', value: payload.prTitle || 'Pull Request Delta' },
            { name: 'Verdict', value: payload.verdict },
            { name: 'Total Findings', value: String(payload.findingsCount) },
            { name: 'Critical Threats', value: String(payload.criticalCount) },
            { name: 'Primary Signal', value: payload.topFinding || 'None detected' },
            { name: 'Audit Ref', value: payload.eventHash || 'N/A' },
          ],
          markdown: true,
        },
      ],
      potentialAction: payload.prUrl ? [
        {
          '@type': 'OpenUri',
          name: 'Inspect PR on GitHub',
          targets: [{ os: 'default', uri: payload.prUrl }],
        },
      ] : [],
    };
  } else if (isSlack) {
    // Slack Block Kit format
    body = {
      attachments: [
        {
          color: riskColor,
          blocks: [
            {
              type: 'header',
              text: {
                type: 'plain_text',
                text: `[SENTINEL ALERT] ${payload.verdict} — ${payload.repoFullName}`,
                emoji: true,
              },
            },
            {
              type: 'section',
              text: {
                type: 'mrkdwn',
                text: `*Pull Request:* #${payload.prNumber || 'N/A'} - *${payload.prTitle || 'Codebase Delta'}*\n*Author:* @${payload.author || 'unknown'}\n*Risk Score:* *${payload.riskScore}/100*\n*Critical Threats:* *${payload.criticalCount}*`,
              },
            },
            {
              type: 'section',
              fields: [
                { type: 'mrkdwn', text: `*Primary Signal:*\n\`${payload.topFinding || 'None'}\`` },
                { type: 'mrkdwn', text: `*Verdict:*\n*${payload.verdict}*` },
              ],
            },
          ],
        },
      ],
    };
  } else {
    // Generic SIEM JSON format (Splunk HEC / Datadog / Elastic / Custom Webhook)
    body = {
      source: 'sentinel-cloud-security',
      event_type: 'PULL_REQUEST_SECURITY_AUDIT',
      timestamp: new Date().toISOString(),
      repository: payload.repoFullName,
      pr_number: payload.prNumber,
      pr_title: payload.prTitle,
      author: payload.author,
      risk_score: payload.riskScore,
      verdict: payload.verdict,
      threat_counts: {
        total: payload.findingsCount,
        critical: payload.criticalCount,
      },
      primary_signal: payload.topFinding,
      event_hash: payload.eventHash,
      target_url: payload.prUrl,
    };
  }

  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Sentinel-Security-Intelligence/2.0',
      },
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      const errorText = await res.text().catch(() => 'No error response text');
      return { success: false, status: res.status, error: `Webhook returned HTTP ${res.status}: ${errorText.slice(0, 150)}` };
    }

    return { success: true, status: res.status };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Network failure';
    return { success: false, error: message };
  }
}
