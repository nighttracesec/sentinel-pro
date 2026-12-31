const INVISIBLE_UNICODE_REGEX = /[\u200B-\u200D\uFEFF]/g;
const CONSECUTIVE_THRESHOLD = 5;

export interface UnicodeAlert {
  line: number;
  type: 'INVISIBLE_UNICODE_CRITICAL' | 'INVISIBLE_UNICODE_WARNING';
  message: string;
  severity: 'CRITICAL' | 'WARNING';
}

export function detectInvisibleChars(content: string): UnicodeAlert[] {
  const lines = content.split('\n');
  const alerts: UnicodeAlert[] = [];

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (line.length > 8192) continue;
    const matches = line.match(INVISIBLE_UNICODE_REGEX);
    if (matches) {
      const consecutivePattern = new RegExp(`[\\u200B-\\u200D\\uFEFF]{${CONSECUTIVE_THRESHOLD},}`, 'g');
      if (consecutivePattern.test(line)) {
        alerts.push({
          line: index + 1,
          type: 'INVISIBLE_UNICODE_CRITICAL',
          message: `Detected more than ${CONSECUTIVE_THRESHOLD} consecutive invisible characters.`,
          severity: 'CRITICAL',
        });
      } else {
        alerts.push({
          line: index + 1,
          type: 'INVISIBLE_UNICODE_WARNING',
          message: `Detected ${matches.length} invisible characters.`,
          severity: 'WARNING',
        });
      }
    }
  }

  return alerts;
}
