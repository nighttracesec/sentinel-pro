export interface EntropyAlert {
  line: number;
  type: 'ENTROPY_CRITICAL';
  message: string;
  severity: 'CRITICAL';
}

export function detectHighEntropy(content: string): EntropyAlert[] {
  const totalSize = content.length;
  const alerts: EntropyAlert[] = [];

  let chunksToAnalyze: string[] = [];
  if (totalSize > 1024 * 1024) {
    const mid = Math.floor(totalSize / 2);
    chunksToAnalyze = [
      content.substring(0, 8192),
      content.substring(mid, mid + 8192),
      content.substring(totalSize - 8192),
    ];
  } else {
    const lines = content.split('\n');
    chunksToAnalyze = lines
      .map((l, i) => ({ l, i }))
      .sort((a, b) => b.l.length - a.l.length)
      .slice(0, 5)
      .map(item => item.l);
  }

  for (const line of chunksToAnalyze) {
    const lineSize = line.length;
    if (lineSize < 128) continue;

    const charMap: Record<string, number> = {};
    for (const char of line) charMap[char] = (charMap[char] || 0) + 1;
    let entropy = 0;
    for (const char in charMap) {
      const p = charMap[char] / lineSize;
      entropy -= p * Math.log2(p);
    }

    if (entropy > 5.8) {
      alerts.push({
        line: 0,
        type: 'ENTROPY_CRITICAL',
        message: `High entropy detected (${entropy.toFixed(2)}). Possible base64 payload / shellcode.`,
        severity: 'CRITICAL',
      });
    }
  }

  return alerts;
}
