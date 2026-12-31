/**
 * Sentinel: HMAC-SHA256 Report Signing
 *
 * Signs scan report payloads for integrity verification.
 * Certified tier uses a private key (via env var) for certified signatures.
 * Community tier uses a well-known public key (informational only).
 *
 * Key selection is driven by capabilities (reportSigningCertified),
 * not by plan name.
 */

import crypto from 'crypto';
import { getCapabilities } from '@/utils/planFeatures';

export interface SignatureBlock {
  signature: string;
  tier: 'COMMUNITY-UNVERIFIED' | 'ENTERPRISE-CERTIFIED';
  signed_at: string;
  key_id: string;
}

export interface SignableReport {
  scan_id?: string;
  risk_score?: number;
  severity_band?: string;
  findings_count?: number;
  findings: unknown[];
  summary?: Record<string, unknown>;
}

const COMMUNITY_KEY_ID = 'sentinel-community-2026';
const ENTERPRISE_KEY_ID = 'sentinel-enterprise-v1';

function getSigningKey(plan: string): { secret: string; key_id: string; tier: SignatureBlock['tier'] } {
  const caps = getCapabilities(plan);
  if (caps.reportSigningCertified) {
    const key = process.env.ENTERPRISE_REPORT_SIGNING_KEY;
    if (!key) {
      throw new Error('ENTERPRISE_REPORT_SIGNING_KEY environment variable is required for certified report signing');
    }
    return { secret: key, key_id: ENTERPRISE_KEY_ID, tier: 'ENTERPRISE-CERTIFIED' };
  }
  const key = process.env.COMMUNITY_REPORT_SIGNING_KEY;
  if (!key) {
    console.warn('[REPORT-SIGNING] COMMUNITY_REPORT_SIGNING_KEY not set — using fallback key. Set this env var for proper security.');
    return { secret: 'SENTINEL_COMMUNITY_ASSET_TRUST_2026', key_id: COMMUNITY_KEY_ID, tier: 'COMMUNITY-UNVERIFIED' };
  }
  return { secret: key, key_id: COMMUNITY_KEY_ID, tier: 'COMMUNITY-UNVERIFIED' };
}

function normalize(obj: unknown): unknown {
  if (typeof obj !== 'object' || obj === null) return obj;
  if (Array.isArray(obj)) return obj.map(normalize);
  return Object.keys(obj as Record<string, unknown>).sort().reduce((acc, key) => {
    acc[key] = normalize((obj as Record<string, unknown>)[key]);
    return acc;
  }, {} as Record<string, unknown>);
}

export function signReport(report: SignableReport, plan: string): SignatureBlock {
  const { secret, key_id, tier } = getSigningKey(plan);

  const signableData = {
    scan_id: report.scan_id || 'unknown',
    risk_score: report.risk_score ?? 0,
    severity_band: report.severity_band || 'UNKNOWN',
    findings_count: report.findings_count ?? report.findings.length,
    findings_hash: crypto.createHash('sha256').update(JSON.stringify(report.findings)).digest('hex'),
    signed_at: new Date().toISOString(),
  };

  const canonical = JSON.stringify(normalize(signableData));
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(canonical);

  return {
    signature: hmac.digest('hex'),
    tier,
    signed_at: signableData.signed_at,
    key_id,
  };
}

export function verifySignature(
  report: SignableReport,
  signatureBlock: SignatureBlock,
): boolean {
  const knownKey = signatureBlock.tier === 'ENTERPRISE-CERTIFIED'
    ? (process.env.ENTERPRISE_REPORT_SIGNING_KEY || (() => { throw new Error('ENTERPRISE_REPORT_SIGNING_KEY required to verify enterprise signatures'); })())
    : (process.env.COMMUNITY_REPORT_SIGNING_KEY || 'SENTINEL_COMMUNITY_ASSET_TRUST_2026');
  const hmac = crypto.createHmac('sha256', knownKey);

  const signableData = {
    scan_id: report.scan_id || 'unknown',
    risk_score: report.risk_score ?? 0,
    severity_band: report.severity_band || 'UNKNOWN',
    findings_count: report.findings_count ?? report.findings.length,
    findings_hash: crypto.createHash('sha256').update(JSON.stringify(report.findings)).digest('hex'),
    signed_at: signatureBlock.signed_at,
  };

  const canonical = JSON.stringify(normalize(signableData));
  hmac.update(canonical);

  return hmac.digest('hex') === signatureBlock.signature;
}
