'use client';

import { useEffect, useState, useCallback } from 'react';
import type { SecurityRuleId, SecurityContract } from '@/types';
import { SECURITY_RULE_LABELS, SECURITY_RULE_DESCRIPTIONS } from '@/types';

const ALL_RULES: SecurityRuleId[] = [
  'no_eval',
  'no_child_process',
  'no_sockets',
  'no_external_domains',
  'no_hardcoded_secrets',
  'no_chmod',
  'no_prototype_pollution',
  'no_dynamic_require',
  'no_innerHTML',
  'no_process_env_secrets',
  'no_sql_injection',
  'no_unsafe_imports',
  'no_pull_request_target',
  'no_write_all_permissions',
  'no_binary_files',
  'no_large_files',
];

interface Props {
  repoFullName?: string;
  onSave?: () => void;
}

export default function SecurityContractPanel({ repoFullName, onSave }: Props) {
  const [rules, setRules] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  useEffect(() => {
    const params = repoFullName ? `?repo=${encodeURIComponent(repoFullName)}` : '';
    fetch(`/api/security-contract${params}`)
      .then(r => r.json())
      .then(data => {
        if (data.contracts?.length > 0) {
          setRules(data.contracts[0].rules);
        } else {
          const defaults: Record<string, boolean> = {};
          for (const key of ALL_RULES) defaults[key] = false;
          setRules(defaults);
        }
      })
      .catch(() => {
        const defaults: Record<string, boolean> = {};
        for (const key of ALL_RULES) defaults[key] = false;
        setRules(defaults);
      })
      .finally(() => setLoading(false));
  }, [repoFullName]);

  const toggle = useCallback((key: string) => {
    setRules(prev => ({ ...prev, [key]: !prev[key] }));
  }, []);

  const handleSave = useCallback(async () => {
    setSaving(true);
    setMessage(null);
    try {
      const res = await fetch('/api/security-contract', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo_full_name: repoFullName || null, rules }),
      });
      const data = await res.json();
      if (res.ok) {
        setMessage({ type: 'success', text: 'Contract saved successfully.' });
        onSave?.();
      } else {
        setMessage({ type: 'error', text: data.error || 'Failed to save contract.' });
      }
    } catch {
      setMessage({ type: 'error', text: 'Network error while saving contract.' });
    } finally {
      setSaving(false);
    }
  }, [rules, repoFullName, onSave]);

  if (loading) {
    return (
      <div className="flex items-center justify-center p-8">
        <div className="animate-spin w-6 h-6 border-2 border-[#00e5ff] border-t-transparent rounded-full" />
      </div>
    );
  }

  return (
    <div className="bg-[#0d1117] border border-[#30363d] rounded-lg p-6">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-lg font-semibold text-[#e6edf3]">
            Security Contract
          </h2>
          <p className="text-sm text-[#8b949e] mt-1">
            {repoFullName
              ? `Per-repo contract for ${repoFullName}`
              : 'Global contract — applies to all repos'}
          </p>
        </div>
      </div>

      <div className="space-y-2 mb-6">
        {ALL_RULES.map(key => (
          <label
            key={key}
            className="flex items-start gap-3 p-3 rounded-lg hover:bg-[#161b22] cursor-pointer transition-colors"
          >
            <input
              type="checkbox"
              checked={rules[key] || false}
              onChange={() => toggle(key)}
              className="mt-0.5 w-4 h-4 rounded border-[#30363d] bg-[#0d1117] text-[#00e5ff] focus:ring-[#00e5ff]"
            />
            <div className="flex-1">
              <div className="text-sm font-medium text-[#e6edf3]">
                {SECURITY_RULE_LABELS[key]}
              </div>
              <div className="text-xs text-[#8b949e] mt-0.5">
                {SECURITY_RULE_DESCRIPTIONS[key]}
              </div>
            </div>
          </label>
        ))}
      </div>

      {message && (
        <div
          className={`text-sm px-4 py-2 rounded-md mb-4 ${
            message.type === 'success'
              ? 'bg-[#1a3a2a] text-[#3fb950] border border-[#2ea043]'
              : 'bg-[#3a1a1a] text-[#f85149] border border-[#da3633]'
          }`}
        >
          {message.text}
        </div>
      )}

      <button
        onClick={handleSave}
        disabled={saving}
        className="w-full px-4 py-2 bg-[#00e5ff] text-[#0d1117] font-medium rounded-md hover:bg-[#00c8d6] disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
      >
        {saving ? 'Saving...' : 'Save Contract'}
      </button>

      <p className="text-xs text-[#8b949e] mt-3 text-center">
        Contract violations with CRITICAL severity will block PR scans.
      </p>
    </div>
  );
}
