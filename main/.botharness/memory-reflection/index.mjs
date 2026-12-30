/**
 * Public entrypoint for `memory-reflection` R1' + R2' + R4' core.
 */

export { name, apply, createReflectionController, normalizeConfig } from './plugin.mjs';
export { ERROR_CATEGORIES, extractFailureInfo, classifyFailure } from './classifier.mjs';
export {
  redactSecrets,
  sanitizeField,
  normalizeErrorText,
  canonicalizeArgs,
  computeExactCallKey,
  computeFailureFingerprint,
} from './fingerprint.mjs';
export {
  buildReflectionNotice,
  fitConstraintNotice,
  buildPreExecuteConstraintReason,
  buildPreExecuteConstraintGuard,
  buildPreExecuteHostNotice,
  buildPreExecuteHostPolicySnapshot,
  boundContextSummary,
  truncateCodePoints,
  truncateUtf8,
  hasDownstreamRepeatReminder,
  REFLECTION_SOURCE_KIND,
} from './notice.mjs';
export {
  DEFAULT_MATCH_MODE,
  DEFAULT_MIN_SCORE,
  DEFAULT_PREEXEC_RETRY_POLICY,
  DEFAULT_PREEXEC_MAX_DENIES,
  DEFAULT_PREEXEC_EMIT_HOST_NOTICE,
  DEFAULT_PREEXEC_EMIT_HOST_POLICY_SNAPSHOT,
  DEFAULT_PREEXEC_READ_SOURCE_TOOL_NAME,
  SUPPORTED_PREEXEC_RETRY_POLICIES,
  SUPPORTED_PREEXEC_EXHAUSTION_POLICIES,
  SUPPORTED_PREEXEC_INTERNAL_ERROR_POLICIES,
  TRUSTED_RECALL_SOURCE_KINDS,
  normalizeMemoryConfig,
  parseAppliesToHeader,
  matchesAppliesTo,
  buildConstraintQuery,
  extractMemoryIdsFromMessages,
  retrieveVerifiedConstraints,
  classifyRetrievalEpistemicState,
} from './retrieval.mjs';
export {
  TARGET_IDENTITY_KEYS,
  EVIDENCE_TIERS,
  isTargetIdentityKey,
  normalizeDistillationConfig,
  createRecoveryTracker,
  distillAndEnqueueLessons,
} from './distill.mjs';
