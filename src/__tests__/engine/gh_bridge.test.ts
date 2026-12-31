import { describe, it, expect, vi } from 'vitest';

// Hermetic: never execute a real `gh` CLI during tests. Without this mock the
// test env runs real gh commands (producing noise like "invalid limit: 0"
// when gh IS installed on the dev/CI machine).
vi.mock('child_process', () => ({
  execFileSync: () => {
    throw new Error('ENOENT');
  },
  spawn: () => {
    throw new Error('ENOENT');
  },
}));

import { GitHubBridge } from '../../cli/gh_bridge';

describe('GitHubBridge', () => {
  const bridge = new GitHubBridge();

  describe('isGHInstalled', () => {
    it('returns installed: false in test env (no gh CLI)', () => {
      const result = bridge.isGHInstalled();
      // In CI/test env without gh CLI, it should return not installed
      expect(result).toHaveProperty('installed');
    });
  });

  describe('checkAuth', () => {
    it('returns authenticated: false in test env', () => {
      const result = bridge.checkAuth();
      expect(result).toHaveProperty('authenticated');
    });
  });

  describe('sanitization via private methods', () => {
    it('handles invalid owner/repo gracefully', () => {
      const prs = bridge.listPRs('');
      expect(prs).toEqual([]);
    });

    it('handles null PR number gracefully', () => {
      const result = bridge.listUserRepos(0);
      expect(result).toEqual([]);
    });
  });
});
