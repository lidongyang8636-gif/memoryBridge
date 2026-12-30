function formatCitations(citations) {
  if (!Array.isArray(citations) || citations.length === 0) return [];
  return citations.map((c) => (
    `  - ${c.pointer_id} | asset=${c.asset_id} | locator=${c.locator} | commit=${c.repo_commit} | manifest=${c.manifest_path}`
  ));
}

export function renderMemorySearch(_args, value) {
  const lines = [
    `[memory_search] status=${value.status} mode=${value.recall_mode ?? 'none'} items=${value.returned_candidates}/${value.matched_pool_candidates} bytes=${value.bytes} truncated=${value.truncated_by_budget} index_stale=${value.index_stale}`,
  ];
  if (value.forest_revision !== null) {
    lines.push(`forest_revision=${value.forest_revision}`);
  }
  if (value.authorized_repo_ids.length > 0) {
    lines.push(`queried_authorized_repos=${value.authorized_repo_ids.join(',')}`);
  }
  if (value.degraded.length > 0) {
    lines.push(`degraded=${value.degraded.join(',')}`);
  }
  for (const item of value.items) {
    lines.push(
      `#${item.rank} ${item.memory_id} repo=${item.repo_id} scope=${item.scope} kind=${item.kind} source_status=${item.source_status} freshness=${item.freshness} score=${item.score} summary_bytes=${item.summary_bytes}/${item.body_bytes}${item.summary_truncated ? ' (truncated)' : ''}`,
    );
    lines.push(`  title: ${item.title}`);
    lines.push(`  summary: ${item.summary}`);
    if (item.source_status === 'verified') {
      lines.push(...formatCitations(item.citations));
    }
  }
  return [{ type: 'text', text: lines.join('\n') }];
}

export function renderMemoryExpandUnit(_args, value) {
  const lines = [
    `[memory_expand_unit] status=${value.status} memory_id=${value.memory_id} source_status=${value.source_status} freshness=${value.freshness} relation_status=${value.relation_status} index_stale=${value.index_stale}`,
  ];
  if (value.forest_revision !== null) {
    lines.push(`forest_revision=${value.forest_revision}`);
  }
  if (value.degraded.length > 0) {
    lines.push(`degraded=${value.degraded.join(',')}`);
  }
  if (value.status !== 'ok') {
    return [{ type: 'text', text: lines.join('\n') }];
  }
  lines.push(`repo=${value.repo_id} scope=${value.scope} kind=${value.kind} repo_commit=${value.repo_commit ?? 'none'}`);
  if (value.supersedes.length > 0) lines.push(`supersedes=${value.supersedes.join(',')}`);
  if (value.superseded_by.length > 0) lines.push(`superseded_by=${value.superseded_by.join(',')}`);
  if (value.superseded_outside_filter) lines.push('superseded_outside_filter=true');
  if (value.contradicts.length > 0) lines.push(`contradicts=${value.contradicts.join(',')}`);
  if (value.contradicted_outside_filter) lines.push('contradicted_outside_filter=true');
  lines.push(`bytes=${value.bytes}/${value.total_bytes} truncated=${value.truncated}`);
  if (value.title !== null) lines.push(`title: ${value.title}`);
  if (value.body !== null) lines.push(`body:\n${value.body}`);
  if (value.source_status === 'verified') {
    const citLines = formatCitations(value.citations);
    if (citLines.length > 0) {
      lines.push('citations:');
      lines.push(...citLines);
    }
  } else {
    lines.push('citations: none (source not verified)');
  }
  return [{ type: 'text', text: lines.join('\n') }];
}

export function renderMemoryReadSource(_args, value) {
  const lines = [
    `[memory_read_source] status=${value.status} pointer_id=${value.pointer_id} source_status=${value.source_status} index_stale=${value.index_stale}`,
  ];
  if (value.forest_revision !== null) {
    lines.push(`forest_revision=${value.forest_revision}`);
  }
  if (value.degraded.length > 0) {
    lines.push(`degraded=${value.degraded.join(',')}`);
  }
  if (value.referring_memory_ids.length > 0) {
    lines.push(`referring_memory_ids=${value.referring_memory_ids.join(',')}`);
  }
  if (value.status !== 'verified' || value.source_status !== 'verified') {
    return [{ type: 'text', text: lines.join('\n') }];
  }
  lines.push(`asset=${value.asset_id} locator=${value.locator} commit=${value.repo_commit} manifest=${value.manifest_path}`);
  lines.push(`object_hash=${value.object_hash} segment_hash=${value.segment_hash ?? 'none'}`);
  lines.push(`bytes=${value.bytes}/${value.total_bytes} truncated=${value.truncated}`);
  if (value.content !== null) {
    lines.push(`content:\n${value.content}`);
  }
  return [{ type: 'text', text: lines.join('\n') }];
}

export function presentMemorySearchMeta(_args, value) {
  return {
    tool: 'memory_search',
    status: value.status,
    recall_mode: value.recall_mode,
    returned_candidates: value.returned_candidates,
    matched_pool_candidates: value.matched_pool_candidates,
    bytes: value.bytes,
    truncated_by_budget: value.truncated_by_budget,
    index_stale: value.index_stale,
    degraded: value.degraded,
  };
}

export function presentMemoryExpandUnitMeta(_args, value) {
  return {
    tool: 'memory_expand_unit',
    status: value.status,
    memory_id: value.memory_id,
    repo_id: value.repo_id,
    source_status: value.source_status,
    freshness: value.freshness,
    relation_status: value.relation_status,
    bytes: value.bytes,
    total_bytes: value.total_bytes,
    truncated: value.truncated,
    citation_count: value.citations.length,
    index_stale: value.index_stale,
    degraded: value.degraded,
  };
}

export function presentMemoryReadSourceMeta(_args, value) {
  return {
    tool: 'memory_read_source',
    status: value.status,
    pointer_id: value.pointer_id,
    source_status: value.source_status,
    referring_count: value.referring_memory_ids.length,
    bytes: value.bytes,
    total_bytes: value.total_bytes,
    truncated: value.truncated,
    index_stale: value.index_stale,
    degraded: value.degraded,
  };
}

export function renderMemoryPropose(_args, value) {
  const lines = [
    `[memory_propose] status=${value.status} change_kind=${value.change_kind} replayed=${value.replayed} index_stale=${value.index_stale}`,
  ];
  if (value.proposal_id !== null) lines.push(`proposal_id=${value.proposal_id}`);
  if (value.repo_id !== null) lines.push(`target=${value.repo_id} scope=${value.scope ?? 'unknown'}`);
  if (value.evidence_mode !== null) lines.push(`evidence_mode=${value.evidence_mode}`);
  if (value.base_repo_commit !== null) lines.push(`base_repo_commit=${value.base_repo_commit}`);
  if (value.forest_revision !== null) lines.push(`forest_revision=${value.forest_revision}`);
  if (value.degraded.length > 0) lines.push(`degraded=${value.degraded.join(',')}`);
  if (value.status === 'pending') {
    lines.push('note=proposal queued for maintainer review and apply; canonical Git repository was NOT modified');
  } else if (['applied', 'rejected', 'blocked'].includes(value.status)) {
    lines.push(`note=replayed terminal proposal (status=${value.status}); not re-queued`);
  }
  return [{ type: 'text', text: lines.join('\n') }];
}

export function presentMemoryProposeMeta(_args, value) {
  return {
    tool: 'memory_propose',
    status: value.status,
    proposal_id: value.proposal_id,
    replayed: value.replayed,
    repo_id: value.repo_id,
    scope: value.scope,
    change_kind: value.change_kind,
    evidence_mode: value.evidence_mode,
    index_stale: value.index_stale,
    degraded: value.degraded,
  };
}
