type JsonRecord = Record<string, unknown>;

export interface SyntheticFixtureClassification {
  isSynthetic: boolean;
  reason: string | null;
}

/**
 * Only explicit fixture metadata or Cloud-authenticated ai_runner enrollment
 * marks a Runtime incident synthetic. A scenario label alone is user-supplied
 * data and must not suppress a real host investigation. Runtime actor
 * identifiers such as `exec:<opaque-id>` and `pid:<pid>` are valid production
 * formats and must never affect fixture classification.
 */
export function classifySyntheticFixture(envelopeValue: unknown, hostEnvironment?: unknown): SyntheticFixtureClassification {
  const envelope = envelopeValue && typeof envelopeValue === 'object' && !Array.isArray(envelopeValue)
    ? envelopeValue as JsonRecord
    : {};

  if (envelope.synthetic === true || envelope.is_synthetic === true) {
    return { isSynthetic: true, reason: 'synthetic === true explicit fixture marker' };
  }

  const cloudIngest = envelope.cloud_ingest && typeof envelope.cloud_ingest === 'object' && !Array.isArray(envelope.cloud_ingest)
    ? envelope.cloud_ingest as JsonRecord
    : {};
  const trustedEnvironment = hostEnvironment ?? cloudIngest.host_environment;
  if (trustedEnvironment === 'ai_runner') {
    return { isSynthetic: true, reason: 'Runtime host enrolled with ai_runner environment' };
  }

  return { isSynthetic: false, reason: null };
}
