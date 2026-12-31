import fs from 'fs';
import path from 'path';

interface Fixture {
  name: string;
  type: 'PR' | 'BASELINE';
  expected_severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  fileRisks: number[];
  findings_count: number;
}

const FIXTURES_DIR = path.join(__dirname, 'benchmark_fixtures');

function calculateScore(fileRisks: number[], lambda: number, gamma: number = 0.25) {
  if (fileRisks.length === 0) return 0;
  const max_risk = Math.max(...fileRisks);
  const avg_risk = fileRisks.reduce((sum, r) => sum + r, 0) / fileRisks.length;
  const raw_global = max_risk + gamma * avg_risk;
  const score_global = 1 - Math.exp(-lambda * raw_global);
  return Math.min(1.0, score_global);
}

function getExpectedRange(severity: string): [number, number] {
  switch (severity) {
    case 'LOW': return [0, 0.3];
    case 'MEDIUM': return [0.3, 0.6];
    case 'HIGH': return [0.6, 0.85];
    case 'CRITICAL': return [0.85, 1.0];
    default: return [0, 1.0];
  }
}

function calibrate() {
  const fixtures: Fixture[] = fs.readdirSync(FIXTURES_DIR)
    .filter(f => f.endsWith('.json'))
    .map(f => JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, f), 'utf8')));

  const lambdas = [1.0, 1.5, 2.0, 2.1, 2.3, 2.5, 3.0];
  
  console.log(`\n=== SENTINEL ENGINE CALIBRATION ===`);
  console.log(`Fixtures loaded: ${fixtures.length}\n`);

  lambdas.forEach(lambda => {
    let totalLoss = 0;
    console.log(`Testing λ = ${lambda.toFixed(2)}...`);
    
    fixtures.forEach(fix => {
      const score = calculateScore(fix.fileRisks, lambda);
      const [min, max] = getExpectedRange(fix.expected_severity);
      
      let loss = 0;
      if (score < min) loss = Math.pow(min - score, 2) * 2; // Penalize False Negatives harder
      if (score > max) loss = Math.pow(score - max, 2);     // Penalize False Positives
      
      totalLoss += loss;
      
      console.log(`  - ${fix.name.padEnd(25)} | Score: ${(score * 100).toFixed(1)}% | Expected: ${fix.expected_severity.padEnd(8)} | Loss: ${loss.toFixed(4)}`);
    });
    
    console.log(`TOTAL LOSS (λ=${lambda.toFixed(2)}): ${totalLoss.toFixed(4)}\n`);
  });
}

calibrate();
