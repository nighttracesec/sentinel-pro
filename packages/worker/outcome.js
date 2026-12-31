/**
 * Check-run publication decision (G3-A/G3-B).
 *
 * Only a worker that WON the completion transition may publish a verdict for
 * the scanned tree. If the transition was lost (job cancelled / lease
 * reassigned), the worker must NOT publish the scan verdict — it closes the
 * check-run as `cancelled` (terminal) so the run does not dangle as active
 * evidence for the SHA.
 *
 * The authority decision itself is made atomically by
 * queue.complete()/queue.isProcessing() (conditional UPDATE ... WHERE status =
 * 'PROCESSING' AND metadata->>worker_lease = ours). These helpers only map that
 * boolean to the formatter to publish.
 */
import {
  formatCheckRunOutput,
  formatCheckRunFailed,
  formatCheckRunCancelled,
} from './check-run-formatter.js';

export function checkRunOutcomeForCompletion(won, scanResults) {
  return won
    ? { formatter: (job) => formatCheckRunOutput(job, scanResults), status: 'completed' }
    : { formatter: formatCheckRunCancelled, status: 'completed' };
}

export function checkRunOutcomeForError(ownsExecution, error) {
  return ownsExecution
    ? { formatter: (job) => formatCheckRunFailed(job, error.message), status: 'completed' }
    : { formatter: formatCheckRunCancelled, status: 'completed' };
}
