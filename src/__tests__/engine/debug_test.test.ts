import { it } from 'vitest';
import { analyze } from '@/lib/scanner/python_inspector';
import * as fs from 'fs';

it('debug augmented', async () => {
  const code = 'url = "https://api.example.com"\nurl += "/users/" + user_id\nimport requests\nrequests.get(url)\n';
  const findings = await analyze(code, 'test.py');
  fs.writeFileSync('C:\\Users\\sleyt\\sentinel-cloud\\debug_aug.json', JSON.stringify(findings, null, 2));
});
