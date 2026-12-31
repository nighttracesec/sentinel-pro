const fs = require('fs');
const path = require('path');

interface FileInfo {
  name: string;
  size: number;
  isDirectory: boolean;
}

function listFiles(dirPath: string): FileInfo[] {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  return entries.map(entry => ({
    name: entry.name,
    size: entry.isFile() ? fs.statSync(path.join(dirPath, entry.name)).size : 0,
    isDirectory: entry.isDirectory(),
  }));
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function main() {
  const targetDir = process.argv[2] || '.';
  console.log(`Files in ${targetDir}:`);
  const files = listFiles(targetDir);
  for (const f of files) {
    const type = f.isDirectory ? 'DIR' : 'FILE';
    console.log(`  [${type}] ${f.name.padEnd(30)} ${formatSize(f.size)}`);
  }
}

if (require.main === module) {
  main();
}
