'use strict';

/**
 * Maps each engine's alert/finding to the 10-weakness taxonomy of
 * Fares/Gamage/Baudry, "Unpacking Security Scanners for GitHub Actions
 * Workflows" (arXiv:2601.14455). Every mapping below is documented in
 * docs/benchmarks/github-actions-benchmark.md; unmapped alerts go to "other".
 *
 * Taxonomy keys (as used in the paper's detection_volume_matrix):
 *  artifact-integrity, control-flow, excessive-permission,
 *  github-runner-compatibility, hardening-gap, injection,
 *  known-vulnerable-component, privileged-trigger, secrets-exposure,
 *  unpinned-dependency
 */

const W = {
  AIW: 'artifact-integrity',
  CFW: 'control-flow',
  EPW: 'excessive-permission',
  GRCW: 'github-runner-compatibility',
  HGW: 'hardening-gap',
  IW: 'injection',
  KVCW: 'known-vulnerable-component',
  PTW: 'privileged-trigger',
  SEW: 'secrets-exposure',
  UDW: 'unpinned-dependency',
};

const TAXONOMY = Object.values(W);

function mapCloud(type) {
  switch (type) {
    case 'workflow-global-write-all':
      return W.EPW;
    case 'workflow-selfhosted-runner':
      return W.GRCW;
    case 'workflow-download-and-exec':
    case 'circleci-curl-pipe-bash':
    case 'gitlab-curl-pipe-bash':
    case 'generic-shell-execution':
    case 'workflow-action-injection':
      return W.IW;
    case 'jenkins-withCredentials-exposure':
    case 'workflow-token-not-masked':
    case 'workflow-secrets-in-run':
    case 'ci-cd-credential-theft':
    case 'SEMANTIC_SECRET_ACCESS':
    case 'building-block-env-access':
      return W.SEW;
    case 'workflow-registry-override':
    case 'workflow-npmrc-modification':
      return W.KVCW;
    case 'workflow-auto-publish':
    case 'workflow-self-modification':
    case 'living-off-the-land-tamper':
    case 'SEMANTIC_SYSTEM_TAMPERING':
      return W.CFW;
    default:
      if (typeof type === 'string' && /^SECRET_/.test(type)) return W.SEW;
      return null;
  }
}

function mapCli(subcode, type) {
  switch (subcode) {
    case 'WF-001':
    case 'WF-007':
      return W.PTW;
    case 'WF-002':
    case 'WF-003':
      return W.EPW;
    case 'WF-004':
      return W.CFW;
    case 'WF-005':
      return W.IW;
    case 'WF-006':
      return W.HGW;
  }
  if (subcode && (subcode.startsWith('SEC-') || subcode.startsWith('TOK-'))) return W.SEW;
  if (type && type.startsWith('SECRET')) return W.SEW;
  return null;
}

function mapOracle(find) {
  const cat = find.category;
  const title = (find.title || '').toLowerCase();
  if (cat === 'secret') return W.SEW;
  if (cat === 'workflow') {
    if (title.includes('pull_request_target')) return W.PTW;
    if (title.includes('excessive ci permissions') || title.includes('write-all')) return W.EPW;
    if (title.includes('self-hosted') || title.includes('runner')) return W.GRCW;
    if (title.includes('mutable') || title.includes('pin')) return W.UDW;
    return null;
  }
  if (cat === 'dependency') {
    if (title.includes('mutable tag') || title.includes('unpinned')) return W.UDW;
    if (title.includes('registry') || title.includes('compromised')) return W.KVCW;
    return null;
  }
  return null;
}

function mapOracleAnomaly(anomaly) {
  const t = (anomaly.type || '').toLowerCase();
  switch (t) {
    case 'trigger_change':
    case 'pull_request_target':
      return W.PTW;
    case 'runner_change':
    case 'runner':
      return W.GRCW;
    case 'continue_on_error':
    case 'conditional_skip':
    case 'paths_ignore':
      return W.HGW;
    case 'permission_escalation':
      return W.EPW;
    default:
      return null;
  }
}

/**
 * @returns {string|null} taxonomy key or null (unmapped -> "other")
 */
function mapWeakness(engine, alert) {
  if (engine === 'cloud') return mapCloud(alert.id || alert.type);
  if (engine === 'cli') return mapCli(alert.subcode, alert.type);
  if (engine === 'oracle') return mapOracle(alert);
  return null;
}

module.exports = { TAXONOMY, W, mapWeakness, mapOracleAnomaly };
