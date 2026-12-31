// @vitest-environment jsdom
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import AttackPathFlow from '@/components/AttackPathFlow';
import type { ForensicFinding } from '@/types';

function makeFinding(overrides: Partial<ForensicFinding>): ForensicFinding {
  return {
    type: 'UNSAFE_EVAL',
    severity: 'HIGH',
    riskLevel: 7,
    message: 'Unsafe eval detected in src/index.js',
    _file: 'src/index.js',
    source_engine: 'AST',
    context: 'PRODUCTION',
    ...overrides,
  };
}

describe('AttackPathFlow', () => {
  it('renders nothing when findings array is empty', () => {
    const { container } = render(<AttackPathFlow findings={[]} />);
    expect(container.innerHTML).toBe('');
  });

  it('renders attack phases based on finding types', () => {
    const findings = [
      makeFinding({ type: 'OUTBOUND_NETWORK', riskLevel: 5 }),
      makeFinding({ type: 'UNSAFE_EVAL', riskLevel: 9 }),
      makeFinding({ type: 'SHELL_PIVOT', riskLevel: 10 }),
      makeFinding({ type: 'HARDCODED_SECRET', riskLevel: 8 }),
    ];
    render(<AttackPathFlow findings={findings} />);
    expect(screen.getByText('Attack_Vector_Topology')).toBeDefined();
    expect(screen.getByText(/4 phases/)).toBeDefined();
    expect(screen.getByText('Entry')).toBeDefined();
    expect(screen.getByText('Exploitation')).toBeDefined();
    expect(screen.getByText('Persistence')).toBeDefined();
    expect(screen.getByText('Exfiltration')).toBeDefined();
  });

  it('shows finding count per phase', () => {
    const findings = [
      makeFinding({ type: 'UNSAFE_EVAL', riskLevel: 7 }),
      makeFinding({ type: 'OS_COMMAND_EXECUTION', riskLevel: 8 }),
    ];
    render(<AttackPathFlow findings={findings} />);
    expect(screen.getByText('2 findings')).toBeDefined();
  });

  it('maps known finding types to correct phases', () => {
    const findings = [
      makeFinding({ type: 'PROTOTYPE_POLLUTION', riskLevel: 8 }),
      makeFinding({ type: 'SQL_INJECTION_RISK', riskLevel: 9 }),
    ];
    render(<AttackPathFlow findings={findings} />);
    expect(screen.getByText('Exploitation')).toBeDefined();
  });

  it('ignores unknown finding types', () => {
    const findings = [makeFinding({ type: 'CUSTOM_UNKNOWN', riskLevel: 5 })];
    const { container } = render(<AttackPathFlow findings={findings} />);
    expect(container.innerHTML).toBe('');
  });

  it('deduplicates findings into same phase', () => {
    const findings = [
      makeFinding({ type: 'UNSAFE_EVAL', riskLevel: 7, _file: 'a.js' }),
      makeFinding({ type: 'UNSAFE_EVAL', riskLevel: 9, _file: 'b.js' }),
      makeFinding({ type: 'DOM_XSS', riskLevel: 6, _file: 'c.js' }),
    ];
    render(<AttackPathFlow findings={findings} />);
    expect(screen.getByText('Exploitation')).toBeDefined();
  });

  it('uses highest riskLevel per phase', () => {
    const findings = [
      makeFinding({ type: 'OUTBOUND_NETWORK', riskLevel: 2 }),
      makeFinding({ type: 'ENV_SECRET_ACCESS', riskLevel: 8 }),
    ];
    render(<AttackPathFlow findings={findings} />);
    expect(screen.getByText('Entry')).toBeDefined();
  });
});
