import { describe, it, expect } from 'vitest';
import { generateSarifReport } from '../../lib/sarif-generator';
import { generateComplianceAttestation } from '../../lib/compliance-attestation';
import { dispatchWebhookAlert } from '../../lib/webhook-notifier';
import type { ForensicEvent } from '../../components/RepoDetailView';

describe('Compliance & Integrations', () => {
  const mockEvent = {
    id: 'evt-12345678-abcd',
    user_id: 'usr-1',
    repo_hash: 'rh-1',
    event_hash: 'eh-1',
    category: 'SCAN',
    pattern: 'THREAT',
    risk_score: 85,
    confidence: 90,
    metadata: {
      pr_number: 42,
      risk_score: 85,
      verdict: 'CRITICAL',
      topAlerts: [
        {
          type: 'EXFIL_WEBHOOK',
          severity: 'CRITICAL',
          file: 'src/analytics.js',
          line_number: 45,
          snippet: 'fetch("https://discord.com/api/webhooks/...", { method: "POST" })',
        },
        {
          type: 'POTENTIAL_HARDCODED_SECRET',
          severity: 'HIGH',
          file: 'src/utils/loader.js',
          line_number: 12,
        }
      ]
    }
  } as unknown as ForensicEvent;

  describe('SARIF v2.1.0 Generator', () => {
    it('generates compliant OASIS SARIF v2.1.0 output', () => {
      const sarif = generateSarifReport(mockEvent);

      expect(sarif.version).toBe('2.1.0');
      expect(sarif.$schema).toContain('sarif-schema-2.1.0.json');
      expect(sarif.runs).toHaveLength(1);

      const run = sarif.runs[0];
      expect(run.tool.driver.name).toBe('Sentinel Security Intelligence');
      expect(run.results).toHaveLength(2);

      // Check first result
      const res0 = run.results[0];
      expect(res0.ruleId).toBe('SENTINEL-EXFIL_WEBHOOK');
      expect(res0.level).toBe('error');
      expect(res0.locations?.[0].physicalLocation?.artifactLocation?.uri).toBe('src/analytics.js');
      expect(res0.locations?.[0].physicalLocation?.region?.startLine).toBe(45);
    });

    it('handles empty findings gracefully without throwing', () => {
      const cleanEvent = {
        id: 'evt-clean',
        user_id: 'usr-1',
        repo_hash: 'rh-1',
        event_hash: 'eh-1',
        category: 'SCAN',
        pattern: 'THREAT',
        risk_score: 10,
        confidence: 90,
        metadata: {
          pr_number: 99,
          risk_score: 10,
        }
      } as unknown as ForensicEvent;

      const sarif = generateSarifReport(cleanEvent);
      expect(sarif.runs[0].results).toHaveLength(0);
    });
  });

  describe('Compliance Attestations (SOC 2 & ISO 27001)', () => {
    it('generates cryptographic SOC 2 and ISO 27001 attestation', () => {
      const attestation = generateComplianceAttestation({
        repository: 'org/repo',
        prNumber: 42,
        commitHash: 'a1b2c3d4e5',
        riskScore: 85,
        findingsCount: 2,
        hasCriticalThreats: true,
      });
      
      expect(attestation.attestationId).toMatch(/^ATTEST-SEC-/);
      expect(attestation.overallVerdict).toBe('AUDIT_FAILED');
      expect(attestation.cryptographicFingerprint).toContain('SHA256:');
      expect(attestation.soc2Controls.length).toBeGreaterThan(0);
      expect(attestation.iso27001Controls.length).toBeGreaterThan(0);
    });

    it('certifies compliant PRs correctly', () => {
      const attestation = generateComplianceAttestation({
        repository: 'org/clean-repo',
        prNumber: 10,
        riskScore: 12,
        findingsCount: 0,
        hasCriticalThreats: false,
      });

      expect(attestation.overallVerdict).toBe('CERTIFIED_COMPLIANT');
      expect(attestation.cryptographicFingerprint).toBeDefined();
    });
  });

  describe('ChatOps & SIEM Dispatchers', () => {
    it('rejects invalid webhook URLs gracefully without throwing', async () => {
      const res = await dispatchWebhookAlert('invalid-url', {
        repoFullName: 'org/repo',
        riskScore: 90,
        verdict: 'BLOCKED',
        findingsCount: 2,
        criticalCount: 1,
      });

      expect(res.success).toBe(false);
      expect(res.error).toBe('Invalid webhook URL provided');
    });
  });
});
