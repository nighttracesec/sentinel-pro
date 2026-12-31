import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';

describe('LandingPage — B-7: no hardcoded production URLs', () => {
  const filePath = path.resolve(__dirname, '../../components/LandingPage.tsx');
  const source = fs.readFileSync(filePath, 'utf-8');

  it('does not contain hardcoded vercel.app URLs', () => {
    const matches = source.match(/https?:\/\/[a-zA-Z0-9-]+\.vercel\.app/g);
    expect(matches).toBeNull();
  });

  it('uses window.location.origin for callback redirects', () => {
    const redirectLines = source.match(/redirectTo:\s*`/g);
    expect(redirectLines).not.toBeNull();
    const dynamicRefs = source.match(/\$\{window\.location\.origin\}\/auth\/callback/g);
    expect(dynamicRefs).not.toBeNull();
  });

  it('has no hardcoded sentinel-psi-nueve references', () => {
    expect(source).not.toContain('sentinel-psi-nueve');
  });
});
