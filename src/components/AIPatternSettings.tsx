'use client';

import React, { useEffect, useState } from 'react';
import type { AIPatternSettings as AIPatternSettingsType } from '@/app/api/settings/ai-patterns/route';

export default function AIPatternSettings() {
  const [settings, setSettings] = useState<AIPatternSettingsType>({ enabled: false, autoScanOnLogin: false });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetch('/api/settings/ai-patterns')
      .then(res => res.json())
      .then(data => {
        if (data && typeof data.enabled === 'boolean') setSettings(data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const updateSetting = async (key: keyof AIPatternSettingsType, value: boolean) => {
    setSaving(true);
    const updated = { ...settings, [key]: value };
    try {
      const res = await fetch('/api/settings/ai-patterns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Sentinel-CSRF': '1' },
        body: JSON.stringify(updated),
      });
      if (res.ok) setSettings(updated);
    } catch {
      // ignore
    } finally {
      setSaving(false);
    }
  };

  if (loading) return null;

  return (
    <div className="border border-black p-8">
      <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-400 mb-6">AI Pattern Detection</h2>

      <label className="flex items-center justify-between mb-4 cursor-pointer">
        <div>
          <p className="text-[11px] font-bold uppercase tracking-wider">Detect AI-Generated Code</p>
          <p className="text-[10px] text-gray-500 mt-1">Analyze PR diffs for patterns common in AI-generated code (verbose comments, generic error handling, excessive null checks, etc.)</p>
        </div>
        <div className={`relative w-10 h-5 rounded-full transition-colors ${settings.enabled ? 'bg-black' : 'bg-gray-300'} ${saving ? 'opacity-50' : ''}`}
             onClick={() => updateSetting('enabled', !settings.enabled)}>
          <div className={`absolute w-4 h-4 bg-white rounded-full top-0.5 transition-transform ${settings.enabled ? 'translate-x-5' : 'translate-x-0.5'}`} />
        </div>
      </label>

      {settings.enabled && (
        <label className="flex items-center justify-between cursor-pointer border-t border-gray-200 pt-4">
          <div>
            <p className="text-[11px] font-bold uppercase tracking-wider">Auto-Scan PRs on Login</p>
            <p className="text-[10px] text-gray-500 mt-1">When loading a repository, automatically scan open PRs and display AI pattern results</p>
          </div>
          <div className={`relative w-10 h-5 rounded-full transition-colors ${settings.autoScanOnLogin ? 'bg-black' : 'bg-gray-300'} ${saving ? 'opacity-50' : ''}`}
               onClick={() => updateSetting('autoScanOnLogin', !settings.autoScanOnLogin)}>
            <div className={`absolute w-4 h-4 bg-white rounded-full top-0.5 transition-transform ${settings.autoScanOnLogin ? 'translate-x-5' : 'translate-x-0.5'}`} />
          </div>
        </label>
      )}
    </div>
  );
}
