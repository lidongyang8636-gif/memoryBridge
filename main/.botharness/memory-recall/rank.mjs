import { computeCorpusIdf } from './tokenize.mjs';

export const RRF_K = 60;
const QUERY_OPERATOR_WORDS = new Set([
  'and', 'or', 'not', 'near', 'delete', 'drop', 'insert', 'update', 'select',
  'from', 'where', 'union', 'all', 'memory_fts',
]);

export function queryTerms(query) {
  const chunks = query.match(/[\p{Script=Han}]+|[A-Za-z0-9_.-]+/gu) ?? [];
  return [...new Set(chunks
    .map((chunk) => chunk.trim())
    .filter((chunk) => chunk && !QUERY_OPERATOR_WORDS.has(chunk.toLocaleLowerCase())))];
}

export function ftsExpression(query) {
  const terms = queryTerms(query);
  if (terms.length === 0) return null;
  return terms.map((term) => `"${term.replaceAll('"', '""')}"`).join(' OR ');
}

export function fuseRanks(ftsRows, keywordRows, limit) {
  const scores = new Map();
  for (const [channel, rows] of [['bm25', ftsRows], ['keyword', keywordRows]]) {
    rows.forEach((row, index) => {
      const current = scores.get(row.memory_id) ?? {
        memory_id: row.memory_id,
        score: 0,
        channels: [],
        channelRanks: {},
        why: [],
      };
      current.score += 1 / (RRF_K + index + 1);
      current.channels.push(channel);
      current.channelRanks[channel] = index + 1;
      current.why.push(`${channel}:rank=${index + 1}`);
      scores.set(row.memory_id, current);
    });
  }
  return [...scores.values()]
    .sort((a, b) => b.score - a.score || a.memory_id.localeCompare(b.memory_id))
    .slice(0, limit)
    .map((row, index) => ({ ...row, score: Number(row.score.toFixed(12)), rank: index + 1 }));
}

export function rankByTokenIdf(queryTokens, docsWithTokens) {
  const qTerms = [...new Set(queryTokens ?? [])].filter(Boolean);
  if (qTerms.length === 0 || !Array.isArray(docsWithTokens) || docsWithTokens.length === 0) {
    return [];
  }
  const { idf } = computeCorpusIdf(docsWithTokens.map((doc) => doc.tokenSet));
  const scored = [];
  for (const doc of docsWithTokens) {
    let idfScore = 0;
    const matchedTerms = [];
    for (const term of qTerms) {
      if (doc.tokenSet.has(term)) {
        idfScore += idf.get(term) ?? 0;
        matchedTerms.push(term);
      }
    }
    if (idfScore <= 0) continue;
    scored.push({
      memory_id: doc.memory_id,
      idfScore: Number(idfScore.toFixed(12)),
      matchedCount: matchedTerms.length,
      matchedTerms,
    });
  }
  return scored.sort(
    (a, b) => b.idfScore - a.idfScore
      || b.matchedCount - a.matchedCount
      || a.memory_id.localeCompare(b.memory_id),
  );
}
