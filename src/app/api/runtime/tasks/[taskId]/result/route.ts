import { NextRequest, NextResponse } from 'next/server';
import { verifyRuntimeToken } from '@/lib/auth/runtime-tokens';
import { getSupabaseAdmin } from '@/lib/admin';
import { analyzeRuntimeTaskResult, hashTaskOutput } from '@/lib/runtime/investigation-task-contract';
import { HOST_INVESTIGATION_PLAYBOOKS } from '@/lib/runtime/investigation-task-contract';
import { canonicalJson } from '@/lib/runtime/incident-ingest';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const SHA256 = /^[a-f0-9]{64}$/i;

export async function POST(req: NextRequest, { params }: { params: Promise<{ taskId: string }> }) {
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || '';
  if (!token) return NextResponse.json({ ok: false, error: 'MISSING_BEARER_TOKEN' }, { status: 401 });
  const host = await verifyRuntimeToken(token);
  if (!host) return NextResponse.json({ ok: false, error: 'INVALID_OR_REVOKED_RUNTIME_TOKEN' }, { status: 401 });
  const { taskId } = await params;
  if (!/^inv_task_[a-f0-9]{24}$/.test(taskId)) return NextResponse.json({ ok: false, error: 'INVALID_TASK_ID' }, { status: 400 });

  const declaredBytes = Number(req.headers.get('content-length') || '0');
  if (declaredBytes > 150_000) return NextResponse.json({ ok: false, error: 'TASK_RESULT_TOO_LARGE' }, { status: 413 });
  let body: Record<string, unknown>;
  try {
    const parsed = await req.json();
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('invalid');
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json({ ok: false, error: 'INVALID_JSON' }, { status: 400 });
  }
  try {
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > 150_000) return NextResponse.json({ ok: false, error: 'TASK_RESULT_TOO_LARGE' }, { status: 413 });
  } catch {
    return NextResponse.json({ ok: false, error: 'INVALID_TASK_RESULT_SHAPE' }, { status: 400 });
  }
  if (body.task_id !== taskId || typeof body.nonce !== 'string' || !/^[a-f0-9]{32}$/.test(body.nonce)) {
    return NextResponse.json({ ok: false, error: 'TASK_ID_OR_NONCE_INVALID' }, { status: 400 });
  }
  if (!['COMPLETED', 'FAILED'].includes(String(body.status))) return NextResponse.json({ ok: false, error: 'INVALID_TASK_RESULT_STATUS' }, { status: 400 });
  if (typeof body.completed_at !== 'string' || !Number.isFinite(Date.parse(body.completed_at))) return NextResponse.json({ ok: false, error: 'INVALID_COMPLETION_TIMESTAMP' }, { status: 400 });
  if (typeof body.started_at === 'string' && (!Number.isFinite(Date.parse(body.started_at)) || Date.parse(body.started_at) > Date.parse(body.completed_at))) {
    return NextResponse.json({ ok: false, error: 'INVALID_TASK_TIME_RANGE' }, { status: 400 });
  }
  const duration = body.execution_duration_ms;
  if (typeof duration !== 'number' || !Number.isFinite(duration) || duration < 0 || duration > 30_000) return NextResponse.json({ ok: false, error: 'INVALID_EXECUTION_DURATION' }, { status: 400 });

  const supabase = getSupabaseAdmin();
  const { data: task, error: taskError } = await supabase.from('runtime_investigation_tasks')
    .select('*').eq('task_id', taskId).eq('host_id', host.id).maybeSingle();
  if (taskError) return NextResponse.json({ ok: false, error: 'TASK_QUEUE_UNAVAILABLE' }, { status: 503 });
  if (!task) return NextResponse.json({ ok: false, error: 'TASK_NOT_FOUND_FOR_HOST' }, { status: 404 });
  if (task.nonce !== body.nonce) return NextResponse.json({ ok: false, error: 'TASK_NONCE_MISMATCH' }, { status: 409 });

  const status = String(body.status);
  let output: unknown = null;
  let resultHash: string | null = null;
  let analysisSummary: Record<string, unknown> | null = null;
  let evidenceHash: string | null = null;
  let evidenceSequence: number | null = null;
  let errorCode: string | null = null;
  let errorReason: string | null = null;

  if (status === 'COMPLETED') {
    if (!HOST_INVESTIGATION_PLAYBOOKS.includes(task.playbook_id)) return NextResponse.json({ ok: false, error: 'TASK_PLAYBOOK_INVALID' }, { status: 409 });
    output = body.output_data;
    if (!output || typeof output !== 'object' || Array.isArray(output)) return NextResponse.json({ ok: false, error: 'TASK_OUTPUT_REQUIRED' }, { status: 400 });
    try { assertSafeJson(output); } catch { return NextResponse.json({ ok: false, error: 'INVALID_TASK_OUTPUT_SHAPE' }, { status: 400 }); }
    const canonicalOutput = canonicalJson(output);
    const outputBytes = Buffer.byteLength(canonicalOutput, 'utf8');
    if (outputBytes > task.max_output_bytes) return NextResponse.json({ ok: false, error: 'TASK_OUTPUT_EXCEEDS_PLAYBOOK_LIMIT' }, { status: 413 });
    resultHash = hashTaskOutput(output);
    if (typeof body.result_hash !== 'string' || !SHA256.test(body.result_hash) || body.result_hash.toLowerCase() !== resultHash) {
      return NextResponse.json({ ok: false, error: 'TASK_RESULT_HASH_MISMATCH' }, { status: 400 });
    }
    if (body.evidence_record_hash !== undefined && body.evidence_record_hash !== null) {
      if (typeof body.evidence_record_hash !== 'string' || !SHA256.test(body.evidence_record_hash)) return NextResponse.json({ ok: false, error: 'INVALID_EVIDENCE_RECORD_HASH' }, { status: 400 });
      evidenceHash = body.evidence_record_hash.toLowerCase();
    }
    if (body.evidence_sequence !== undefined && body.evidence_sequence !== null) {
      if (!Number.isSafeInteger(body.evidence_sequence) || Number(body.evidence_sequence) < 1) return NextResponse.json({ ok: false, error: 'INVALID_EVIDENCE_SEQUENCE' }, { status: 400 });
      evidenceSequence = Number(body.evidence_sequence);
    }
    analysisSummary = analyzeRuntimeTaskResult(task.playbook_id, output, {
      resultHash,
      evidenceRecordHash: evidenceHash,
      completedAt: body.completed_at,
    });
  } else {
    errorCode = typeof body.error_code === 'string' ? body.error_code.slice(0, 96) : 'RUNTIME_TASK_FAILED';
    errorReason = typeof body.error_reason === 'string' ? body.error_reason.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 512) : 'Runtime reported task execution failure.';
    resultHash = hashTaskOutput({ error_code: errorCode, error_reason: errorReason });
    if (body.result_hash !== undefined && body.result_hash !== null) {
      if (typeof body.result_hash !== 'string' || !SHA256.test(body.result_hash)) return NextResponse.json({ ok: false, error: 'INVALID_RESULT_HASH' }, { status: 400 });
      if (body.result_hash.toLowerCase() !== resultHash) return NextResponse.json({ ok: false, error: 'TASK_RESULT_HASH_MISMATCH' }, { status: 400 });
    }
  }

  if (task.status === 'COMPLETED' || task.status === 'FAILED') {
    const duplicate = task.nonce === body.nonce && task.status === status && task.result_hash === resultHash;
    return duplicate
      ? NextResponse.json({ ok: true, task_id: taskId, status: task.status, duplicate: true, result_hash: task.result_hash })
      : NextResponse.json({ ok: false, error: 'TASK_ALREADY_RESOLVED' }, { status: 409 });
  }
  if (task.status !== 'DISPATCHED') return NextResponse.json({ ok: false, error: 'TASK_NOT_DISPATCHED' }, { status: 409 });
  if (!task.expires_at || Date.parse(task.expires_at) <= Date.now()) return NextResponse.json({ ok: false, error: 'TASK_EXPIRED' }, { status: 409 });
  if (task.lease_expires_at && Date.parse(task.lease_expires_at) <= Date.now()) return NextResponse.json({ ok: false, error: 'TASK_LEASE_EXPIRED' }, { status: 409 });

  const receivedAt = new Date().toISOString();
  const updates = {
    status,
    completed_at: new Date(body.completed_at).toISOString(),
    result_received_at: receivedAt,
    started_at: typeof body.started_at === 'string' && Number.isFinite(Date.parse(body.started_at)) ? new Date(body.started_at).toISOString() : null,
    execution_duration_ms: Math.round(duration * 1000) / 1000,
    output_data: output,
    analysis_summary: analysisSummary,
    result_hash: resultHash,
    evidence_record_hash: evidenceHash,
    evidence_sequence: evidenceSequence,
    error_code: errorCode,
    error_reason: errorReason,
    agent_version: typeof body.agent_version === 'string' ? body.agent_version.slice(0, 64) : null,
    lease_expires_at: null,
  };
  const { data: updated, error: updateError } = await supabase.from('runtime_investigation_tasks')
    .update(updates).eq('id', task.id).eq('host_id', host.id).eq('nonce', body.nonce).eq('status', 'DISPATCHED')
    .gt('expires_at', receivedAt).gt('lease_expires_at', receivedAt)
    .select('task_id,status,result_hash').maybeSingle();
  if (updateError) return NextResponse.json({ ok: false, error: 'TASK_RESULT_STORE_FAILED' }, { status: 503 });
  if (!updated) return NextResponse.json({ ok: false, error: 'TASK_RESULT_RACE_CONFLICT' }, { status: 409 });
  return NextResponse.json({ ok: true, task_id: updated.task_id, status: updated.status, duplicate: false, result_hash: updated.result_hash });
}

function assertSafeJson(value: unknown, depth = 0, state = { nodes: 0 }): void {
  if (depth > 24 || ++state.nodes > 20_000) throw new TypeError('Task result exceeds JSON complexity limit.');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite task result number.');
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 2048) throw new TypeError('Task result array too long.');
    for (const item of value) assertSafeJson(item, depth + 1, state);
    return;
  }
  if (!value || typeof value !== 'object') throw new TypeError('Task result contains a non-JSON value.');
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length > 256 || keys.some((key) => key.length > 128 || ['__proto__','prototype','constructor'].includes(key))) throw new TypeError('Task result object key limits exceeded.');
  for (const key of keys) assertSafeJson(record[key], depth + 1, state);
}
