export const DEFAULT_PROJECTION_CONFIG = Object.freeze({
  mode: 'segmenter',
  stopwordProfile: 'keep_neg',
});

export const FTS_OPERATORS = Object.freeze(new Set([
  'and', 'or', 'not', 'near', 'delete', 'drop', 'insert', 'update', 'select',
  'from', 'where', 'union', 'all', 'memory_fts',
]));

export const EN_NEG_QUALIFIERS = Object.freeze(new Set([
  'not', 'no', 'only', 'some', 'must',
]));

export const EN_SAFE_STOPWORDS = Object.freeze(new Set([
  'a', 'an', 'the', 'of', 'to', 'in', 'on', 'at', 'for', 'with', 'by', 'as', 'from', 'into', 'about',
  'is', 'are', 'was', 'were', 'be', 'been', 'being', 'do', 'does', 'did', 'have', 'has', 'had',
  'can', 'could', 'would', 'should', 'will', 'shall', 'may', 'might',
  'when', 'what', 'which', 'who', 'whom', 'whose', 'where', 'why', 'how',
  'that', 'this', 'these', 'those', 'it', 'its', 'there', 'here', 'such', 'any',
  'if', 'then', 'than', 'or', 'and', 'but', 'so', 'very',
]));

export const ZH_NEG_QUALIFIERS = Object.freeze(new Set([
  '不', '没', '非', '无', '仅', '只', '若', '如果', '且', '或',
]));

export const ZH_SAFE_STOPWORDS = Object.freeze(new Set([
  '的', '了', '在', '是', '我', '有', '和', '就', '人', '都', '一', '个', '上', '也', '很', '到',
  '说', '要', '去', '你', '会', '着', '看', '好', '这', '那', '里', '吗', '呢', '吧', '啊', '呀',
  '与', '及', '对', '把', '被', '给', '从', '向', '按', '以', '由', '为', '因', '而', '但', '却',
  '并', '还是', '可以', '应该', '应当', '需要', '进行', '产生', '什么', '哪些',
  '哪', '怎么', '如何', '为何', '为什么', '哪里', '哪一', '哪个', '哪条', '几', '多少', '是否', '能否',
  '是不是', '怎样', '有着', '一个', '一条', '一份', '一段', '一种', '该', '此', '之', '其', '所', '等',
  '中', '时', '后', '前', '内', '下',
]));

const SUPPORTED_MODES = new Set(['segmenter', 'ngram2']);
const SUPPORTED_PROFILES = new Set(['keep_neg', 'fts_only', 'drop_neg']);
const HAN_RUN = /\p{Script=Han}+/u;
const RUN_RE = /[\p{Script=Han}]+|[A-Za-z0-9_.-]+/gu;
const zhSegmenter = new Intl.Segmenter('zh', { granularity: 'word' });

export function normalizeProjectionConfig(projection) {
  if (projection == null || projection === false) return null;
  if (projection === true) return { ...DEFAULT_PROJECTION_CONFIG };
  if (typeof projection !== 'object' || Array.isArray(projection)) {
    throw new TypeError('projection must be a boolean or configuration object');
  }
  const mode = projection.mode ?? DEFAULT_PROJECTION_CONFIG.mode;
  const stopwordProfile = projection.stopwordProfile ?? DEFAULT_PROJECTION_CONFIG.stopwordProfile;
  if (!SUPPORTED_MODES.has(mode)) {
    throw new TypeError(`unsupported projection mode: ${mode}`);
  }
  if (!SUPPORTED_PROFILES.has(stopwordProfile)) {
    throw new TypeError(`unsupported projection stopwordProfile: ${stopwordProfile}`);
  }
  return { mode, stopwordProfile };
}

function stopwordSets(stopwordProfile) {
  if (stopwordProfile === 'fts_only') {
    return { en: new Set(), zh: new Set(), ops: FTS_OPERATORS };
  }
  if (stopwordProfile === 'keep_neg') {
    const opsNoNot = new Set([...FTS_OPERATORS].filter((w) => w !== 'not'));
    return { en: EN_SAFE_STOPWORDS, zh: ZH_SAFE_STOPWORDS, ops: opsNoNot };
  }
  if (stopwordProfile === 'drop_neg') {
    return {
      en: new Set([...EN_SAFE_STOPWORDS, ...EN_NEG_QUALIFIERS]),
      zh: new Set([...ZH_SAFE_STOPWORDS, ...ZH_NEG_QUALIFIERS]),
      ops: FTS_OPERATORS,
    };
  }
  throw new TypeError(`unsupported projection stopwordProfile: ${stopwordProfile}`);
}

export function tokenizeText(text, { mode = 'segmenter', stopwordProfile = 'keep_neg' } = {}) {
  if (!SUPPORTED_MODES.has(mode)) {
    throw new TypeError(`unsupported projection mode: ${mode}`);
  }
  const { en, zh, ops } = stopwordSets(stopwordProfile);
  const input = String(text ?? '');
  const tokens = [];
  const matches = input.match(RUN_RE) ?? [];
  for (const run of matches) {
    if (HAN_RUN.test(run)) {
      if (mode === 'segmenter') {
        for (const part of zhSegmenter.segment(run)) {
          if (!part.isWordLike) continue;
          const seg = part.segment.trim();
          if (!seg || zh.has(seg)) continue;
          tokens.push(seg);
        }
      } else {
        if (run.length === 1) {
          if (!zh.has(run)) tokens.push(run);
        } else {
          for (let i = 0; i + 2 <= run.length; i += 1) {
            const g2 = run.slice(i, i + 2);
            if (!zh.has(g2)) tokens.push(g2);
          }
        }
      }
    } else {
      const lower = run.trim().replace(/^\.+|\.+$/g, '').toLocaleLowerCase();
      if (!lower || !/[a-z0-9]/.test(lower)) continue;
      if (ops.has(lower) || en.has(lower)) continue;
      tokens.push(lower);
    }
  }
  return tokens;
}

export function uniqueQueryTerms(query, options) {
  return [...new Set(tokenizeText(query, options))];
}

export function projectSearchText(text, options) {
  return tokenizeText(text, options).join(' ');
}

export function buildProjectionFtsQuery(query, options) {
  const terms = uniqueQueryTerms(query, options);
  if (terms.length === 0) return null;
  return terms.map((term) => `"${term.replaceAll('"', '""')}"`).join(' OR ');
}

export function computeCorpusIdf(docTokenSets) {
  const n = docTokenSets.length;
  const df = new Map();
  for (const set of docTokenSets) {
    for (const term of set) df.set(term, (df.get(term) ?? 0) + 1);
  }
  const idf = new Map();
  for (const [term, count] of df.entries()) {
    idf.set(term, Math.log(1 + (n - count + 0.5) / (count + 0.5)));
  }
  return { docCount: n, df, idf };
}

export function tokenizerRuntimeMeta() {
  return {
    node: process.version,
    icu: process.versions.icu,
    locale: 'zh',
    granularity: 'word',
  };
}
