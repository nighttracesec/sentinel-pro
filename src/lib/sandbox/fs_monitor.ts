/**
 * Sentinel: Filesystem Monitor (mock)
 * Intercepts all fs operations from sandboxed code.
 */

export interface FileAccess {
  path: string;
  operation: 'read' | 'write' | 'delete';
  blocked: boolean;
}

export interface FSMonitorOptions {
  mockFS?: boolean;
}

export class FSMonitor {
  public accesses: FileAccess[] = [];
  public virtualFS: Map<string, string> = new Map();
  private options: FSMonitorOptions;

  constructor(options?: FSMonitorOptions) {
    this.options = { mockFS: true, ...options };
  }

  isWriteAllowed(path: string): boolean {
    const normalized = normalizePath(path);
    if (containsPathTraversal(normalized)) return false;
    return normalized.startsWith('/tmp/');
  }

  isReadAllowed(path: string): boolean {
    const normalized = normalizePath(path);
    if (containsPathTraversal(normalized)) return false;
    return true;
  }

  record(path: string, operation: FileAccess['operation'], blocked: boolean): void {
    this.accesses.push({ path, operation, blocked });
  }

  getAccesses(): FileAccess[] {
    return [...this.accesses];
  }

  clear(): void {
    this.accesses = [];
    this.virtualFS.clear();
  }
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/');
}

function containsPathTraversal(p: string): boolean {
  const normalized = normalizePath(p);
  const parts = normalized.split('/');
  let depth = 0;
  for (const part of parts) {
    if (part === '..') depth--;
    else if (part !== '.' && part !== '') depth++;
    if (depth < 0) return true;
  }
  return false;
}
