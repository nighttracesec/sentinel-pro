'use strict';

function percentile(sorted, p) {
  if (sorted.length === 0) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function summarizeLatencies(msArr) {
  const sorted = msArr.slice().sort((a, b) => a - b);
  const n = sorted.length;
  const sum = sorted.reduce((x, y) => x + y, 0);
  return {
    n,
    meanMs: +(sum / n).toFixed(3),
    medianMs: +percentile(sorted, 50).toFixed(3),
    p95Ms: +percentile(sorted, 95).toFixed(3),
    p99Ms: +percentile(sorted, 99).toFixed(3),
    minMs: +sorted[0].toFixed(3),
    maxMs: +sorted[sorted.length - 1].toFixed(3),
  };
}

function confusionMetrics({ tp, fp, fn, tn }) {
  const precision = tp + fp > 0 ? tp / (tp + fp) : null;
  const recall = tp + fn > 0 ? tp / (tp + fn) : null;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : null;
  const tpr = recall;
  const accuracy = tp + tn + fp + fn > 0 ? (tp + tn) / (tp + tn + fp + fn) : null;
  const f1 =
    precision != null && recall != null && precision + recall > 0
      ? (2 * precision * recall) / (precision + recall)
      : null;
  const benchmarkScore = tpr != null && fpr != null ? Math.max(0, (tpr - fpr) * 100) : null;
  const round = (v, d = 3) => (v == null ? null : +(v * 100).toFixed(d));
  return {
    tp,
    fp,
    fn,
    tn,
    precision: round(precision),
    recall: round(recall),
    fpr: round(fpr),
    accuracy: round(accuracy),
    f1: round(f1),
    benchmarkScore: benchmarkScore == null ? null : +benchmarkScore.toFixed(1),
  };
}

module.exports = { summarizeLatencies, confusionMetrics, percentile };
