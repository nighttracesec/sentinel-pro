/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { createClient } from '@supabase/supabase-js';

function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('Missing Supabase admin credentials');
  return createClient(url, key);
}

export async function syncThreatIntel(client?: ReturnType<typeof createClient>) {
  const admin = client || getSupabaseAdmin();
  const now = new Date().toISOString();

  const { data: events, error } = await admin
    .from('intelligence_events')
    .select('*')
    .or(`expires_at.is.null,expires_at.gt.${now}`)
    .eq('active', true);

  if (error) {
    console.error('[THREAT-INTEL-SYNC] Supabase query failed:', error.message);
    return { loaded: 0, error: error.message };
  }

  if (!events || events.length === 0) {
    return { loaded: 0 };
  }

  let loaded = 0;
  for (const event of events) {
    try {
      const threatIntel = require('../core/engine/threat_intel');
      threatIntel.addDynamicIntel({
        domain: event.domain,
        pattern: event.url_pattern,
        campaign: event.campaign,
        severity: event.severity,
        expiresAt: event.expires_at,
      });
      loaded++;
    } catch (e) {
      console.error('[THREAT-INTEL-SYNC] Failed to load IOC:', e);
    }
  }

  return { loaded };
}

export async function refreshThreatIntel(client?: ReturnType<typeof createClient>) {
  const admin = client || getSupabaseAdmin();
  const now = new Date().toISOString();

  const { data: events, error } = await admin
    .from('intelligence_events')
    .select('*')
    .gt('updated_at', new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString())
    .eq('active', true);

  if (error) {
    console.error('[THREAT-INTEL-SYNC] Refresh query failed:', error.message);
    return { refreshed: 0, error: error.message };
  }

  if (!events || events.length === 0) {
    return { refreshed: 0 };
  }

  try {
    const threatIntel = require('../core/engine/threat_intel');
    threatIntel.setDynamicIntel([]);
    for (const event of events) {
      threatIntel.addDynamicIntel({
        domain: event.domain,
        pattern: event.url_pattern,
        campaign: event.campaign,
        severity: event.severity,
        expiresAt: event.expires_at,
      });
    }
  } catch (e) {
    console.error('[THREAT-INTEL-SYNC] Refresh failed:', e);
    return { refreshed: 0, error: String(e) };
  }

  return { refreshed: events.length };
}
