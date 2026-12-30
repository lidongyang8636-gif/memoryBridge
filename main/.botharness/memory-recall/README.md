# Memory recall (P2)

`planRecall` performs no content reads. `fetchRecall` queries a SQLite FTS5 index and fuses FTS with keyword ranks. The DSH plugin lives in [memory-host-pilot](../memory-host-pilot/plugin.mjs).

```powershell
node --test --test-isolation=none test/*.test.mjs
```

## no-match 判定（默认启用）

召回层在 plan/fetch 实现无匹配判定：三条规则同时可配置、默认启用，任一不满足即整题判 `no-match`（`hits=0`、packet 仅头行、`degraded` 含 `no-match`）；evidence 通道同受约束。

参数（唯一可执行来源：`nomatch.mjs` 的 `NO_MATCH_POLICY`；本节与 `CONTRACT.p2.md § no-match 判定` 为同值记录）：
- `minScore = 0.02`（R-a：top score 低于此判 no-match；依据见 CONTRACT）
- `minRatio = 1.2`（R-b：候选 ≥2 时 top/second 低于此判 no-match；单候选不适用）
- R-c 主干词：`extractBackbone(query)` 取去停用词后前 2 个名词性片段，命中词须覆盖全部主干词。

配置：`planRecall({ ..., noMatch: { enabled, minScore, minRatio } })`（默认取 `NO_MATCH_POLICY`）。
