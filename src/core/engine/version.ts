'use client';

export const SENTINEL_ENGINE_VERSION = 2;

export function getEngineVersionLabel(version: number): string {
  if (version <= 1) return 'Legacy Engine v1';
  return `Engine v${version}`;
}
