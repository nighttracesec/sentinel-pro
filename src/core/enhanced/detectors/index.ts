import * as secretPatterns from './secret_patterns';
import * as obfuscation from './obfuscation';
import * as workflow from './workflow';
import * as suspiciousImports from './suspicious_imports';
import * as filesystem from './filesystem';
import * as lifecycle from './lifecycle';

export const ALL_DETECTORS: Array<{
  id: string;
  label: string;
  category: string;
  detect: (filename: string, patch: string) => import('@/types').ForensicFinding[];
}> = [
  { id: 'secret_patterns', label: 'Secretos', category: 'secretos', detect: secretPatterns.detect },
  { id: 'obfuscation', label: 'Ofuscacion', category: 'ofuscacion', detect: obfuscation.detect },
  { id: 'workflow', label: 'Workflows CI/CD', category: 'workflow', detect: workflow.detect },
  { id: 'suspicious_imports', label: 'Imports Sospechosos', category: 'imports', detect: suspiciousImports.detect },
  { id: 'filesystem', label: 'Acceso a Filesystem', category: 'filesystem', detect: filesystem.detect },
  { id: 'lifecycle', label: 'Lifecycle Hooks', category: 'lifecycle', detect: lifecycle.detect },
];
