import { createHash } from 'node:crypto';
import { stableJson } from './plan.mjs';
import { RRF_K, queryTerms } from './rank.mjs';
import { DEFAULT_PROJECTION_CONFIG, uniqueQueryTerms } from './tokenize.mjs';

export const RETRIEVAL_PROVIDER = 'local-fts5';
export const RETRIEVAL_IMPLEMENTATION_VERSION = 'memory-recall-v1';
export const RETRIEVAL_TOKENIZER = ['tokenizer', 'v1'].join('-');
export const RETRIEVAL_V2_IMPLEMENTATION_VERSION = 'memory-recall-v2-projection';

export function tokenizerLabelFor(projOpts = DEFAULT_PROJECTION_CONFIG) {
  const mode = projOpts?.mode ?? DEFAULT_PROJECTION_CONFIG.mode;
  const stopwordProfile = projOpts?.stopwordProfile ?? DEFAULT_PROJECTION_CONFIG.stopwordProfile;
  return `${mode}-${stopwordProfile}-v2`;
}

export function retrievalEngineForPlan(plan, projection = null) {
  if (plan.recall_mode === 'v2-projection') {
    const icuVersion = process.versions.icu;
    const projOpts = projection
      ? { mode: projection.mode, stopwordProfile: projection.stopwordProfile }
      : DEFAULT_PROJECTION_CONFIG;
    const tokenizerLabel = tokenizerLabelFor(projOpts);
    const projectionMeta = projection
      ? {
        version: projection.version,
        mode: projection.mode,
        stopword_profile: projection.stopwordProfile,
        icu: projection.icu ?? null,
      }
      : null;
    const config = {
      recall_mode: 'v2-projection',
      channels: plan.channels,
      top_k: plan.top_k,
      budget_bytes: plan.budget_bytes,
      rrf_k: RRF_K,
      tokenizer: tokenizerLabel,
      icu_version: icuVersion,
      projection: projectionMeta,
      no_match: plan.no_match,
      query_term_count: uniqueQueryTerms(plan.query, projOpts).length,
    };
    return {
      provider: RETRIEVAL_PROVIDER,
      implementation_version: RETRIEVAL_V2_IMPLEMENTATION_VERSION,
      recall_mode: 'v2-projection',
      config_hash: `sha256:${createHash('sha256').update(stableJson(config)).digest('hex')}`,
      strategy: plan.strategy,
      top_k: plan.top_k,
      budget_bytes: plan.budget_bytes,
      rrf_k: RRF_K,
      tokenizer: tokenizerLabel,
      icu_version: icuVersion,
      projection: projectionMeta,
      no_match_policy: plan.no_match,
    };
  }
  const config = {
    channels: plan.channels,
    top_k: plan.top_k,
    budget_bytes: plan.budget_bytes,
    rrf_k: RRF_K,
    tokenizer: RETRIEVAL_TOKENIZER,
    no_match: plan.no_match,
    query_term_count: queryTerms(plan.query).length,
  };
  return {
    provider: RETRIEVAL_PROVIDER,
    implementation_version: RETRIEVAL_IMPLEMENTATION_VERSION,
    config_hash: `sha256:${createHash('sha256').update(stableJson(config)).digest('hex')}`,
    strategy: plan.strategy,
    top_k: plan.top_k,
    budget_bytes: plan.budget_bytes,
    rrf_k: RRF_K,
    tokenizer: RETRIEVAL_TOKENIZER,
    no_match_policy: plan.no_match,
  };
}
