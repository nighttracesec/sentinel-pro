'use strict';

const crypto = require('crypto');

const GITHUB_API_URL = 'https://api.github.com';

const CONCLUSION_MAP = {
  success: 'success',
  warning: 'neutral',
  failure: 'failure',
  cancelled: 'cancelled',
  timed_out: 'timed_out',
  action_required: 'action_required',
  neutral: 'neutral',
  pass: 'success',
  warn: 'neutral',
  fail: 'failure',
  cancel: 'cancelled',
  PASS: 'success',
  WARNING: 'neutral',
  FAIL: 'failure',
  CANCELLED: 'cancelled',
  FAILURE: 'failure',
};

function normalizeConclusion(conclusion) {
  if (!conclusion) return undefined;
  return CONCLUSION_MAP[conclusion] || conclusion;
}

function getAppConfig() {
  const appId = process.env.GITHUB_APP_ID;
  const privateKey = process.env.GITHUB_APP_PRIVATE_KEY;
  if (!appId) throw new Error('GITHUB_APP_ID not set');
  if (!privateKey) throw new Error('GITHUB_APP_PRIVATE_KEY not set');
  return { appId, privateKey: privateKey.replace(/\\n/g, '\n') };
}

function base64URLEncode(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generateJWT() {
  const { appId, privateKey } = getAppConfig();
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    iat: now - 60,
    exp: now + 600,
    iss: appId,
  };
  const headerEnc = base64URLEncode(Buffer.from(JSON.stringify(header)));
  const payloadEnc = base64URLEncode(Buffer.from(JSON.stringify(payload)));
  const sign = crypto.createSign('RSA-SHA256');
  sign.update(`${headerEnc}.${payloadEnc}`);
  sign.end();
  const signature = sign.sign(privateKey, 'base64');
  return `${headerEnc}.${payloadEnc}.${base64URLEncode(Buffer.from(signature, 'base64'))}`;
}

async function getInstallationToken(installationId) {
  const jwt = generateJWT();
  const res = await fetch(`${GITHUB_API_URL}/app/installations/${installationId}/access_tokens`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept: 'application/vnd.github.v3+json',
    },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`getInstallationToken failed: ${err.message || res.statusText}`);
  }
  const data = await res.json();
  return data.token;
}

async function createCheckRun(installationId, repoFullName, sha, name, options) {
  const token = await getInstallationToken(installationId);
  const body = {
    name,
    head_sha: sha,
    status: options.status || 'queued',
  };
  if (options.conclusion) body.conclusion = normalizeConclusion(options.conclusion);
  if (options.output) body.output = options.output;

  const res = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/check-runs`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`createCheckRun failed: ${err.message || res.statusText}`);
  }

  return res.json();
}

async function updateCheckRun(installationId, repoFullName, checkRunId, options) {
  const token = await getInstallationToken(installationId);
  const body = {};
  if (options.status) body.status = options.status;
  if (options.conclusion) body.conclusion = normalizeConclusion(options.conclusion);
  if (options.output) body.output = options.output;

  const res = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/check-runs/${checkRunId}`, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`updateCheckRun failed: ${err.message || res.statusText}`);
  }
}

module.exports = {
  createCheckRun,
  updateCheckRun,
  normalizeConclusion,
};
