export function withinTime(value, range) {
  if (!range) return true;
  if (range.from && Date.parse(value) < Date.parse(range.from)) return false;
  if (range.to && Date.parse(value) > Date.parse(range.to)) return false;
  return true;
}

export function normalizeScope(scope) {
  return {
    repo_ids: [...new Set(scope?.repo_ids ?? [])],
    scopes: Array.isArray(scope?.scopes) ? scope.scopes : [],
    kinds: Array.isArray(scope?.kinds) ? scope.kinds : [],
    session_ids: Array.isArray(scope?.session_ids) ? scope.session_ids : [],
    time_range: scope?.time_range ?? null,
  };
}

export function rowMatchesAuth(row, scope) {
  if (!row) return false;
  if (!scope.repo_ids.includes(row.repo_id)) return false;
  if (scope.scopes.length > 0 && !scope.scopes.includes(row.scope)) return false;
  if (scope.kinds.length > 0 && !scope.kinds.includes(row.kind)) return false;
  return true;
}

export function rowMatchesFilter(row, scope) {
  if (!rowMatchesAuth(row, scope)) return false;
  if (!withinTime(row.recorded_at, scope.time_range)) return false;
  if (scope.session_ids.length > 0) {
    const sessions = JSON.parse(row.session_ids || '[]');
    if (!sessions.some((session) => scope.session_ids.includes(session))) return false;
  }
  return true;
}

const EMPTY_RELATIONS = Object.freeze({
  supersedes: [],
  superseded_by: [],
  superseded_outside_filter: false,
  contradicts: [],
  contradicted_outside_filter: false,
  relation_status: 'unknown',
});

export function createScopedRelationLookup(db, scope) {
  const normScope = normalizeScope(scope);
  const hasRelationsTable = Boolean(
    db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_relations'").get(),
  );
  if (!hasRelationsTable) {
    return { lookup: () => ({ ...EMPTY_RELATIONS, supersedes: [], superseded_by: [], contradicts: [] }) };
  }
  const selectSupersedes = db.prepare(`
    SELECT m.memory_id, m.repo_id, m.scope, m.kind, m.session_ids, m.recorded_at
    FROM memory_relations r
    JOIN metadata m ON m.memory_id = r.to_memory_id
    WHERE r.from_memory_id = ? AND r.relation = 'supersedes'
    ORDER BY m.memory_id
  `);
  const selectSupersededBy = db.prepare(`
    SELECT m.memory_id, m.repo_id, m.scope, m.kind, m.session_ids, m.recorded_at
    FROM memory_relations r
    JOIN metadata m ON m.memory_id = r.from_memory_id
    WHERE r.to_memory_id = ? AND r.relation = 'supersedes'
    ORDER BY m.memory_id
  `);
  const selectContradictsOut = db.prepare(`
    SELECT m.memory_id, m.repo_id, m.scope, m.kind, m.session_ids, m.recorded_at
    FROM memory_relations r
    JOIN metadata m ON m.memory_id = r.to_memory_id
    WHERE r.from_memory_id = ? AND r.relation = 'contradicts'
    ORDER BY m.memory_id
  `);
  const selectContradictsIn = db.prepare(`
    SELECT m.memory_id, m.repo_id, m.scope, m.kind, m.session_ids, m.recorded_at
    FROM memory_relations r
    JOIN metadata m ON m.memory_id = r.from_memory_id
    WHERE r.to_memory_id = ? AND r.relation = 'contradicts'
    ORDER BY m.memory_id
  `);

  return {
    lookup(memoryId) {
      const supersedesRows = selectSupersedes.all(memoryId);
      const supersededByRows = selectSupersededBy.all(memoryId);
      const contradictsRowsRaw = [...selectContradictsOut.all(memoryId), ...selectContradictsIn.all(memoryId)];
      const seenContra = new Set();
      const contradictsRows = [];
      for (const row of contradictsRowsRaw) {
        if (row.memory_id === memoryId || seenContra.has(row.memory_id)) continue;
        seenContra.add(row.memory_id);
        contradictsRows.push(row);
      }

      const supersedes = supersedesRows
        .filter((m) => rowMatchesFilter(m, normScope))
        .map((m) => m.memory_id);
      const superseded_by = supersededByRows
        .filter((m) => rowMatchesFilter(m, normScope))
        .map((m) => m.memory_id);
      const superseded_outside_filter = supersededByRows.some(
        (m) => rowMatchesAuth(m, normScope) && !rowMatchesFilter(m, normScope),
      );
      const contradicts = contradictsRows
        .filter((m) => rowMatchesFilter(m, normScope))
        .map((m) => m.memory_id)
        .sort();
      const contradicted_outside_filter = contradictsRows.some(
        (m) => rowMatchesAuth(m, normScope) && !rowMatchesFilter(m, normScope),
      );
      const relation_status = (superseded_by.length > 0 || superseded_outside_filter)
        ? 'superseded'
        : supersedes.length > 0
          ? 'supersedes'
          : (contradicts.length > 0 || contradicted_outside_filter)
            ? 'contradicted'
            : 'unknown';
      return {
        supersedes,
        superseded_by,
        superseded_outside_filter,
        contradicts,
        contradicted_outside_filter,
        relation_status,
      };
    },
  };
}
