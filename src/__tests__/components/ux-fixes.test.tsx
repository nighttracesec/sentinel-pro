import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';

const DASHBOARD_PATH = path.resolve(__dirname, '../../components/Dashboard.tsx');
const REPO_DETAIL_PATH = path.resolve(__dirname, '../../components/RepoDetailView.tsx');
const LANDING_PATH = path.resolve(__dirname, '../../components/LandingPage.tsx');
const SHARE_MODAL_PATH = path.resolve(__dirname, '../../components/ShareAccessModal.tsx');
const ADMIN_PATH = path.resolve(__dirname, '../../app/admin/page.tsx');

describe('H-10: No Spanish strings in Dashboard alerts', () => {
  const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');

  it('does not contain RECURSO YA EXISTENTE', () => {
    expect(content).not.toContain('RECURSO YA EXISTENTE');
  });

  it('does not contain FALLO DE INFRAESTRUCTURA', () => {
    expect(content).not.toContain('FALLO DE INFRAESTRUCTURA');
  });

  it('does not contain ¿Deseas dejar de vigilar', () => {
    expect(content).not.toContain('¿Deseas dejar de vigilar');
  });

  it('does not contain ERROR AL ELIMINAR', () => {
    expect(content).not.toContain('ERROR AL ELIMINAR');
  });

  it('has English Already tracking string', () => {
    expect(content).toContain('Already tracking');
  });

  it('has English Infrastructure error string', () => {
    expect(content).toContain('Infrastructure error');
  });

  it('has English Stop monitoring string', () => {
    expect(content).toContain('Stop monitoring');
  });

  it('has English Delete error string', () => {
    expect(content).toContain('Delete error');
  });
});

describe('H-12: No hardcoded developer info in forensic modals', () => {
  const content = fs.readFileSync(REPO_DETAIL_PATH, 'utf-8');

  it('does not contain javier20dev25', () => {
    expect(content).not.toContain('javier20dev25');
  });
});

describe('Font size accessibility improvements', () => {
  it('Dashboard.tsx has no text-[8px] on body content', () => {
    const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');
    const lines = content.split('\n');
    const eightPxLines = lines.filter(l => l.includes('text-[8px]'));
    for (const line of eightPxLines) {
      expect(line).toMatch(/decorative|absolute|Metric_C3/);
    }
  });

  it('Dashboard.tsx has text-[11px] for key labels', () => {
    const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');
    expect(content).toContain('text-[11px]');
  });

  it('Admin page has text-[11px] for table body', () => {
    const content = fs.readFileSync(ADMIN_PATH, 'utf-8');
    expect(content).toContain('text-[11px] font-mono border-collapse');
  });
});

describe('ARIA attributes on key components', () => {
  it('Dashboard.tsx has aria-live on loading area', () => {
    const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');
    expect(content).toContain('aria-live="polite"');
  });

  it('Dashboard.tsx has role="grid" on repo grid', () => {
    const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');
    expect(content).toContain('role="grid"');
  });

  it('Dashboard.tsx has aria-label on close button', () => {
    const content = fs.readFileSync(DASHBOARD_PATH, 'utf-8');
    expect(content).toContain('aria-label="Close importer"');
  });

  it('RepoDetailView.tsx has scope="col" on PR table headers', () => {
    const content = fs.readFileSync(REPO_DETAIL_PATH, 'utf-8');
    const matches = content.match(/scope="col"/g);
    expect(matches).not.toBeNull();
    expect(matches!.length).toBeGreaterThanOrEqual(3);
  });

  it('ShareAccessModal.tsx has role="dialog" and aria-modal', () => {
    const content = fs.readFileSync(SHARE_MODAL_PATH, 'utf-8');
    expect(content).toContain('role="dialog"');
    expect(content).toContain('aria-modal="true"');
    expect(content).toContain('aria-labelledby="share-modal-title"');
  });

  it('LandingPage.tsx has aria-label on nav links', () => {
    const content = fs.readFileSync(LANDING_PATH, 'utf-8');
    expect(content).toContain('aria-label="CLI documentation"');
    expect(content).toContain('aria-label="Capabilities section"');
    expect(content).toContain('aria-label="Pricing section"');
  });
});
