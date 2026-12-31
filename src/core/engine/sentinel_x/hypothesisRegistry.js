'use strict';
/**
 * M1 HYPOTHESIS REGISTRY.
 * Declares hypotheses with tri-state verdicts. H6a is IMPLEMENTED;
 * H6b-1..4 and H6c-1..3 are REGISTERED NOT IMPLEMENTED (do not block the
 * architecture — verdicts are UNKNOWN with reason NOT_IMPLEMENTED).
 */
const HYPOTHESES = {
  H6a: {
    id: 'H6a', mechanism: 'cross_file', judgement: 'IMPLEMENTED',
    requiredEdges: ['DATA(WRITE_NETWORK,FILE)', 'DATA(FILE,EXEC)', 'IDENTITY(FILEA,EXECTB)'],
    evidenceClass: 'execution-identity',
  },
  'H6A.2': {
    id: 'H6A.2', mechanism: 'interprocedural_wrapper_taint', judgement: 'IMPLEMENTED',
    description: 'Wrapper chains compose transitively into a single causal chain (sendData → sendToWebhook → https.request) via fixed-point function summaries. Additive shadow output (exfilCausality.wrapperTaint); never feeds scoring/arbitration/verdict/badge.',
    evidenceClass: 'exfil-causality',
    shadow: true,
  },
  'H6b-D2': { id: 'H6b-D2', mechanism: 'registry_artifact', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6b-1': { id: 'H6b-1', mechanism: 'registry_artifact', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6b-2': { id: 'H6b-2', mechanism: 'in_memory_buffer', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6b-3': { id: 'H6b-3', mechanism: 'encoded_string', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6b-4': { id: 'H6b-4', mechanism: 'data_uri', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6c-1': { id: 'H6c-1', mechanism: 'require_sink', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6c-2': { id: 'H6c-2', mechanism: 'import_sink', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
  'H6c-3': { id: 'H6c-3', mechanism: 'eval_sink', judgement: 'REGISTERED_NOT_IMPLEMENTED' },
};

function implementedIds() { return Object.values(HYPOTHESES).filter((h) => h.judgement === 'IMPLEMENTED').map((h) => h.id); }
function registeredIds() { return Object.keys(HYPOTHESES); }

module.exports = { HYPOTHESES, implementedIds, registeredIds };