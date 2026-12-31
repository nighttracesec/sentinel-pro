import { describe, expect, it } from 'vitest';
import {
  PLAYBOOK_REGISTRY,
  INVESTIGATION_PACKAGES,
  createInvestigationTask,
  pollPendingTasksForHost,
  recordTaskResult,
  getTasksForIncident,
} from './investigation-orchestrator';

describe('Sentinel Investigation Orchestrator (L0 Protocol)', () => {
  it('registers all 16 L0 diagnostic playbooks with strict bounds', () => {
    const playbooks = Object.keys(PLAYBOOK_REGISTRY);
    expect(playbooks).toHaveLength(16);
    expect(playbooks).toContain('LINUX.PROCESS.IDENTITY');
    expect(playbooks).toContain('LINUX.PROCESS.TREE');
    expect(playbooks).toContain('LINUX.PROCESS.HISTORY');
    expect(playbooks).toContain('LINUX.NETWORK.SOCKETS');
    expect(playbooks).toContain('LINUX.NETWORK.CONNECTIONS');
    expect(playbooks).toContain('LINUX.NETWORK.CONNECTION_HISTORY');
    expect(playbooks).toContain('LINUX.CONTAINER.NAMESPACES');
    expect(playbooks).toContain('LINUX.CONTAINER.MOUNTS');
    expect(playbooks).toContain('LINUX.FILE.METADATA');
    expect(playbooks).toContain('LINUX.FILE.ACCESS_HISTORY');
    expect(playbooks).toContain('LINUX.SENSOR.HEALTH');
    expect(playbooks).toContain('LINUX.EVIDENCE.VERIFY');
    expect(playbooks).toContain('CLOUD.FIXTURE.VALIDATE');
    expect(playbooks).toContain('CLOUD.EVENT_NORMALIZATION.AUDIT');
    expect(playbooks).toContain('CLOUD.RUNTIME.OBSERVABILITY_REVIEW');
    expect(playbooks).toContain('CLOUD.EVIDENCE.CHAIN_RECOMPUTE');

    for (const pb of Object.values(PLAYBOOK_REGISTRY)) {
      expect(pb.authorization_level).toBe('L0_PASSIVE_READ');
      expect(pb.max_output_bytes).toBeLessThanOrEqual(65536);
      expect(pb.default_timeout_ms).toBeLessThanOrEqual(30000);
    }
  });

  it('creates an investigation task and filters arbitrary scope keys', () => {
    const task = createInvestigationTask({
      incident_id: 'inc_test_1',
      host_id: 'host_node_1',
      playbook_id: 'LINUX.PROCESS.IDENTITY',
      scope: {
        pid: 14200,
        boot_id: 'boot_01',
        malicious_arbitrary_key: 'rm -rf /', // must be dropped
      },
    });

    expect(task.task_id).toMatch(/^inv_task_/);
    expect(task.status).toBe('PENDING');
    expect(task.authorization.level).toBe('L0_PASSIVE_READ');
    expect(task.scope).toEqual({ pid: 14200, boot_id: 'boot_01' });
    expect((task.scope as Record<string, unknown>).malicious_arbitrary_key).toBeUndefined();
    expect(task.nonce).toHaveLength(32);
  });

  it('dispatches pending tasks to polling host via reverse outbound polling', () => {
    const task1 = createInvestigationTask({
      incident_id: 'inc_test_2',
      host_id: 'host_poller_1',
      playbook_id: 'LINUX.NETWORK.SOCKETS',
      scope: { pid: 4444 },
    });

    const polled = pollPendingTasksForHost('host_poller_1');
    expect(polled.some(t => t.task_id === task1.task_id)).toBe(true);

    const polledTask = polled.find(t => t.task_id === task1.task_id);
    expect(polledTask?.status).toBe('DISPATCHED');
    expect(polledTask?.dispatched_at).toBeDefined();

    // Second poll returns empty
    const polledAgain = pollPendingTasksForHost('host_poller_1');
    expect(polledAgain.some(t => t.task_id === task1.task_id)).toBe(false);
  });

  it('records verified task result from host and updates task status', () => {
    const task = createInvestigationTask({
      incident_id: 'inc_test_3',
      host_id: 'host_worker_2',
      playbook_id: 'LINUX.PROCESS.TREE',
      scope: { pid: 14200 },
    });

    pollPendingTasksForHost('host_worker_2');

    const completed = recordTaskResult({
      task_id: task.task_id,
      host_id: 'host_worker_2',
      success: true,
      result: {
        process_tree: [
          { pid: 1, comm: 'systemd' },
          { pid: 14100, comm: 'containerd-shim' },
          { pid: 14200, comm: 'container_agent' },
        ],
      },
    });

    expect(completed.status).toBe('COMPLETED');
    expect(completed.completed_at).toBeDefined();
    expect(completed.result?.process_tree).toHaveLength(3);

    const incidentTasks = getTasksForIncident('inc_test_3');
    expect(incidentTasks).toHaveLength(1);
    expect(incidentTasks[0].status).toBe('COMPLETED');
  });

  it('rejects task results submitted with mismatched host_id', () => {
    const task = createInvestigationTask({
      incident_id: 'inc_test_4',
      host_id: 'legitimate_host',
      playbook_id: 'LINUX.FILE.METADATA',
      scope: { path: '/etc/shadow' },
    });

    expect(() => {
      recordTaskResult({
        task_id: task.task_id,
        host_id: 'spoofed_host',
        success: true,
      });
    }).toThrow('Host ID mismatch');
  });

  it('blocks HOST_DISPATCH playbooks for synthetic incidents', () => {
    expect(() => {
      createInvestigationTask({
        incident_id: 'inc_syn_001',
        host_id: 'lab_host',
        playbook_id: 'LINUX.PROCESS.IDENTITY',
        is_synthetic: true,
      });
    }).toThrow('Synthetic incident: HOST_DISPATCH playbooks are blocked');
  });

  it('allows CLOUD_LOCAL playbooks for synthetic incidents', () => {
    const task = createInvestigationTask({
      incident_id: 'inc_syn_002',
      host_id: 'lab_host',
      playbook_id: 'CLOUD.FIXTURE.VALIDATE',
      scope: { scenario_id: 'sce_001', incident_id: 'inc_syn_002' },
      is_synthetic: true,
    });
    expect(task.status).toBe('PENDING');
    expect(task.playbook_id).toBe('CLOUD.FIXTURE.VALIDATE');
  });

  it('exports INVESTIGATION_PACKAGES with correct adapter_types', () => {
    expect(INVESTIGATION_PACKAGES.PROCESS_IDENTITY_INVESTIGATION.adapter_type).toBe('HOST_DISPATCH');
    expect(INVESTIGATION_PACKAGES.EVIDENCE_INTEGRITY_INVESTIGATION.adapter_type).toBe('CLOUD_LOCAL');
    expect(INVESTIGATION_PACKAGES.SENSOR_HEALTH_INVESTIGATION.adapter_type).toBe('CLOUD_LOCAL');
  });
});
