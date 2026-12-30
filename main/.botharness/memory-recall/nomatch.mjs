// no-match 判定（召回层）：三条规则同时可配置、默认启用。
//   参数唯一定义处 = 本文件 NO_MATCH_POLICY（其它代码/文档只引用或记录，不重复字面量）。
//   R-a 绝对阈值：qualified top score < minScore ⟹ no-match
//   R-b 次名比：top/second < minRatio ⟹ no-match（qualified 只有一个候选时不适用）
//   R-c 主干词：命中的词必须包含问题主干词（去停用词后前 2 个名词性片段，脚本化提取）
// 主干词同时作为「候选过滤」：不含全部主干词的候选视为字面共现噪声，不计入 hits。

export const NO_MATCH_POLICY = Object.freeze({
  enabled: true,
  // RRF 尺度：单通道 rank1 = 1/61 ≈ 0.0164；双通道 rank1 ≈ 2/61 ≈ 0.0328。
  // minScore 取 0.02：要求 top 命中至少有双通道/接近双通道的 corroboration，单通道弱命中被拒。
  minScore: 0.02,
  minRatio: 1.2,
});

// 停用词/泛词：不作为主干词（单汉字与纯数字/日期另行过滤）。
const BACKBONE_STOP = new Set([
  'and', 'or', 'not', 'near', 'delete', 'drop', 'insert', 'update', 'select', 'from', 'where', 'union', 'all', 'memory_fts',
  '为什么', '是什么', '什么', '哪些', '怎么', '如何', '依据', '会', '对该', '产生', '影响',
  '的', '了', '在', '与', '和', '或', '这', '那', '里', '吗', '呢', '该', '时', '把', '一个', '一条', '最终',
]);

/** 脚本化提取问题主干词：分词后去掉 单汉字 / 纯数字日期 / 停用词，取前 2 个。 */
export function extractBackbone(query) {
  const chunks = String(query ?? '').match(/[\p{Script=Han}]+|[A-Za-z0-9_.-]+/gu) ?? [];
  const cand = chunks.map((s) => s.trim()).filter(Boolean)
    .filter((t) => !(t.length === 1 && /[\p{Script=Han}]/u.test(t)))
    .filter((t) => !/^[\d\-.:/]+$/.test(t))
    .filter((t) => !BACKBONE_STOP.has(t.toLowerCase()));
  return cand.slice(0, 2);
}

function covers(matchedTerms, backboneTerm) {
  const bt = backboneTerm.toLowerCase();
  return (matchedTerms ?? []).some((t) => {
    const lt = String(t).toLowerCase();
    return lt === bt || lt.includes(bt) || bt.includes(lt);
  });
}

/**
 * @param candidates [{ score:number, matchedTerms:string[] }]
 * @param backbone string[]
 * @returns { matched:boolean, reason:string|null, qualified: candidates[], topScore?:number, ratio?:number }
 */
export function evaluateNoMatch(candidates, backbone, policy = NO_MATCH_POLICY) {
  if (!policy.enabled) return { matched: true, reason: null, qualified: candidates ?? [] };
  const b = (backbone ?? []).map((x) => String(x).toLowerCase());
  if (b.length === 0) return { matched: false, reason: 'no-backbone-term', qualified: [] };
  if (!Array.isArray(candidates) || candidates.length === 0) return { matched: false, reason: 'no-candidates', qualified: [] };

  // R-c：主干词过滤
  const qualified = candidates
    .filter((c) => b.every((bt) => covers(c.matchedTerms, bt)))
    .sort((a, c) => c.score - a.score);
  if (qualified.length === 0) return { matched: false, reason: 'no-backbone-match', qualified: [] };

  // R-a：绝对阈值
  if (qualified[0].score < policy.minScore) {
    return { matched: false, reason: 'below-min-score', qualified: [], topScore: qualified[0].score };
  }
  // R-b：次名比（仅当有 ≥2 个 qualified 候选）
  if (qualified.length >= 2) {
    const ratio = qualified[0].score / qualified[1].score;
    if (ratio < policy.minRatio) {
      return { matched: false, reason: 'low-second-ratio', qualified: [], topScore: qualified[0].score, ratio };
    }
  }
  return { matched: true, reason: null, qualified, topScore: qualified[0].score, candidateCount: qualified.length };
}
