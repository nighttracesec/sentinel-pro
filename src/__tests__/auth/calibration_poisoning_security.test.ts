/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * P0-B regression — global calibration / ground-truth poisoning.
 *
 * scan_runs + scan_findings are GLOBAL evidence with no owner column. Two entry
 * points previously let any authenticated tenant poison the global model:
 *   - POST /api/calibration  (ingest arbitrary ground-truth rows)
 *   - POST /api/forensics/feedback with scan_finding_id (relabel any finding)
 *
 * Invariants (Decision Integrity):
 *   - Only an ADMIN may ingest the ground-truth corpus.
 *   - Only the finding's repo OWNER (or admin) may label it.
 *   - The legit loop still works: owner labels own finding → global precision updates.
 *
 * Regression of exploit-probe P0-B (formerly exploit_probe_p0b_calibration_poisoning).
 * Uses an in-memory SQLite via mocked @/lib/local-db.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import Database from 'better-sqlite3';
import crypto from 'crypto';
import { GET as calibrationGET, POST as calibrationPOST } from '../../app/api/calibration/route';
import { POST as feedbackPOST } from '../../app/api/forensics/feedback/route';

const mocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  isAdmin: vi.fn(),
  findOwnedRepo: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({ getAuthUser: mocks.getAuthUser }));
vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin }));
vi.mock('@/lib/db/stores/repositories-store', () => ({ findOwnedRepo: mocks.findOwnedRepo }));

const db = new Database(':memory:');
db.exec(`
  CREATE TABLE scan_runs (
    id TEXT PRIMARY KEY,
    repo_full_name TEXT NOT NULL,
    repo_hash TEXT,
    pr_number INTEGER NOT NULL,
    pr_title TEXT,
    branch TEXT,
    head_sha TEXT,
    author_login TEXT,
    languages TEXT NOT NULL DEFAULT '[]',
    frameworks TEXT NOT NULL DEFAULT '[]',
    files_changed INTEGER DEFAULT 0,
    loc_added INTEGER DEFAULT 0,
    loc_deleted INTEGER DEFAULT 0,
    scanner_version TEXT,
    engine_version INTEGER DEFAULT 2,
    duration_ms INTEGER DEFAULT 0,
    findings_total INTEGER DEFAULT 0,
    verdict TEXT CHECK(verdict IN ('PASS','REVIEW','BLOCK','INCONCLUSIVE')),
    scan_degraded INTEGER DEFAULT 0,
    scanned_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE scan_findings (
    id TEXT PRIMARY KEY,
    scan_run_id TEXT NOT NULL,
    detector_id TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_level INTEGER DEFAULT 0,
    file_path TEXT NOT NULL,
    line_number INTEGER DEFAULT 0,
    category TEXT,
    origin TEXT,
    analysis_type TEXT,
    snippet_hash TEXT,
    dedup_key TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE finding_feedback (
    id TEXT PRIMARY KEY,
    scan_job_id TEXT,
    repo_hash TEXT,
    rule_type TEXT,
    file_path TEXT,
    verdict TEXT CHECK(verdict IN ('TP', 'FP', 'TN', 'FN', 'UNKNOWN', 'IGNORED')),
    reason TEXT,
    comment TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    scan_finding_id TEXT,
    decided_at TEXT,
    time_to_decide_ms INTEGER
  );
`);

vi.mock('@/lib/local-db', () => ({
  getDb: () => db,
  randomId: () => crypto.randomBytes(12).toString('hex'),
}));

const TENANT_A = 'tenant-A';
const TENANT_B = 'tenant-B';
const ADMIN_ID = 'admin-1';
const RUN_ID = 'probe-run-1';
const FINDING_ID = 'probe-finding-1';
const DETECTOR = 'PROBE_DET';
const REPO = 'public/shared-repo';

const RUN = {
  id: RUN_ID,
  repoFullName: REPO,
  prNumber: 4242,
  prTitle: '',
  branch: '',
  headSha: 'probe-head-1',
  languages: [],
  frameworks: [],
  filesChanged: 0,
  locAdded: 0,
  locDeleted: 0,
  engineVersion: 2,
  durationMs: 0,
  findingsTotal: 1,
  scannedAt: new Date().toISOString(),
};

const FINDING = {
  id: FINDING_ID,
  scanRunId: RUN_ID,
  detectorId: DETECTOR,
  type: 'SECRET',
  severity: 'high',
  riskLevel: 9,
  filePath: 'src/env.ts',
  lineNumber: 1,
  dedupKey: 'probe-dk-1',
};

function makeRequest(path: string, body: unknown, method = 'POST'): NextRequest {
  return new NextRequest(`http://localhost:3000${path}`, {
    method,
    body: method === 'GET' ? undefined : JSON.stringify(body),
    headers: { 'content-type': 'application/json', referer: 'http://localhost:3000' },
  });
}

function asUser(subjectId: string): void {
  mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId, email: `${subjectId}@example.com` });
  mocks.isAdmin.mockImplementation((_email: string | null, id: string | null | undefined) => id === ADMIN_ID);
}

beforeEach(() => {
  vi.clearAllMocks();
  db.prepare('DELETE FROM finding_feedback').run();
  db.prepare('DELETE FROM scan_findings').run();
  db.prepare('DELETE FROM scan_runs').run();
  mocks.findOwnedRepo.mockImplementation((repo: string, subjectId: string) =>
    repo === REPO && subjectId === TENANT_A ? { id: 'repo-1' } : null,
  );
});

function detectorRow(snapshot: any, detectorId: string): any {
  const list = snapshot?.calibration?.byDetector ?? [];
  return list.find((d: any) => d.detectorId === detectorId);
}

async function adminIngest(): Promise<void> {
  asUser(ADMIN_ID);
  const res = await calibrationPOST(makeRequest('/api/calibration', { runs: [RUN], findings: [FINDING] }));
  expect(res.status).toBe(200);
}

describe('P0-B regression: global calibration cannot be poisoned', () => {
  it('a non-admin tenant cannot ingest ground-truth rows', async () => {
    asUser(TENANT_B);
    const res = await calibrationPOST(makeRequest('/api/calibration', { runs: [RUN], findings: [FINDING] }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'Admin access required.' });

    const snap = await calibrationGET();
    const snapshot = await snap.json();
    expect(detectorRow(snapshot, DETECTOR)).toBeUndefined();
  });

  it('a non-owner tenant cannot relabel another tenant finding', async () => {
    await adminIngest();

    asUser(TENANT_B);
    const fb = await feedbackPOST(makeRequest('/api/forensics/feedback', {
      scan_finding_id: FINDING_ID,
      verdict: 'FP',
      reason: 'poisoned verdict from unrelated tenant',
    }));
    expect(fb.status).toBe(403);
    expect(await fb.json()).toEqual({ error: 'Scan finding not owned by you' });

    const snap = await calibrationGET();
    const snapshot = await snap.json();
    expect(detectorRow(snapshot, DETECTOR)).toMatchObject({ total: 1, tp: 0, fp: 0 });
  });

  it('the repo owner CAN label their own finding and global precision updates (legit loop)', async () => {
    await adminIngest();

    asUser(TENANT_A);
    const fb = await feedbackPOST(makeRequest('/api/forensics/feedback', {
      scan_finding_id: FINDING_ID,
      verdict: 'FP',
      reason: 'legit review by the repo owner',
    }));
    const fbBody = await fb.json();
    expect(fbBody.success).toBe(true);

    const snap = await calibrationGET();
    const snapshot = await snap.json();
    expect(detectorRow(snapshot, DETECTOR)).toMatchObject({ total: 1, fp: 1, precision: 0, fpRate: 1 });
  });

  it('an admin can label any ground-truth finding', async () => {
    await adminIngest();

    asUser(ADMIN_ID);
    const fb = await feedbackPOST(makeRequest('/api/forensics/feedback', {
      scan_finding_id: FINDING_ID,
      verdict: 'TP',
      reason: 'admin review',
    }));
    expect((await fb.json()).success).toBe(true);

    const snap = await calibrationGET();
    const snapshot = await snap.json();
    expect(detectorRow(snapshot, DETECTOR)).toMatchObject({ total: 1, tp: 1, precision: 1, fpRate: 0 });
  });
});
