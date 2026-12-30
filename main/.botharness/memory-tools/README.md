# memory-tools（P8 只读记忆工具面）

将 `memory-recall/expand.mjs` 的确定性只读原语（`searchUnits`、`expandUnit`、`readSourceByPointer`）封装为符合 `@deepseek-ai/dsh-tools` 强约束子集与执行契约的 3 个只读工具与 Cordis/DSH 插件。

## 工具清单

| 工具名 | 职责 | 底层原语 |
| --- | --- | --- |
| `memory_search` | 授权范围内只读检索，返回摘要、排名、来源状态及可选强引用 | `searchUnits()` |
| `memory_expand_unit` | 按 `memory_id` 只读展开单条 Unit 正文、作用域化关系与强引用 | `expandUnit()` |
| `memory_read_source` | 按 `pointer_id`（可选 `memory_id` 消歧）只读回读封存原文片段 | `readSourceByPointer()` |
| `memory_propose`（**opt-in**，默认关闭） | 将受校验的 `create`/`supersede` 提案写入独立待审队列，供 Maintainer 审批应用 | `createProposalQueue()` |

默认关闭 `enableProposeTool` 时仅注册上述 3 个只读工具（与 P8-1/P8-2 完全兼容）。

所有只读工具均为：
- **纯只读**：`traceLogPath` 为 `null` 时全程零磁盘写入；所有 CAS/Git 校验强制 `readOnly: true`；待恢复分段仅返回 `segment-pending-recovery` 与 `source_status: "unknown"`。
- **并发安全**：3 个只读工具声明 `host: 'independent'`、`timeoutMs` 与 `isConcurrencySafe: () => true`；opt-in `memory_propose` 声明 `isConcurrencySafe: () => false`（独占执行）。
- **DSH 强约束 JSON Schema**：仅使用单字符串 `type`、`oneOf`（可空字段）、`properties`、`required`、`additionalProperties: false`、`items`、`enum`、`const`、`description`、`title`。
- **规范 JSON 返回值**：`execute()` 返回规范对象；人类/模型可读文本由纯函数 `output.render()` 生成；UI 轻量元数据由纯函数 `output.presentationMeta()` 生成（不含正文或原文内容）。

## 配置项（单仓 / Forest 二选一，字段严格互斥）

- **单仓模式**：`dbPath`, `sourceStore`, `repoId`, `repoPath`, `repoCommit`（40 hex）, 可选 `scope`（若传 `scope.repo_ids`，严格锁定为 `[repoId]`，传入其他 ID、漏掉 `repoId` 或空数组直接抛 `TypeError`）。禁止与 Forest 字段（`forestManifestPath`/`requestedRepoIds`/`requestedScopes`）混用。
- **Forest 模式**：`forestManifestPath`, `actor`, `dbPath`, 可选 `requestedRepoIds`, `requestedScopes`。禁止与单仓字段（`sourceStore`/`repoId`/`repoPath`/`repoCommit`/`scope`）混用。
- **硬上限与行为控制**：
  - `maxSearchTopK`（默认 `20`，平台硬顶 `50`）
  - `maxSearchSummaryBytes`（默认 `240`，平台硬顶 `1000`）
  - `maxSearchTotalBytes`（默认 `2400`，平台硬顶 `8000`）
  - `maxExpandBytes`（默认 `4000`，平台硬顶 `16000`）
  - `maxSourceBytes`（默认 `4000`，平台硬顶 `16000`）
  - `allowVerifyCitations`（默认 `true`）、`defaultVerifyCitations`（默认 `false`）
  - `recallMode`（`'auto' | 'v1' | 'v2-projection'`，默认 `'v2-projection'`）
  - `timeoutMs`（默认 `15000`）
  - `traceLogPath`（默认 `null`；启用时仅写结构化元数据 JSONL，**绝不写入正文或原文**；写入失败为 fail-loud，会抛错以防静默丢失审计记录）

## 安全边界与诚实版本声明

1. **存在性预言机收敛与单仓锚点锁定**：单仓模式 `scope.repo_ids` 强制锁定 `[repoId]`，共享索引下绝不能跨仓读取；`memory_expand_unit` 将 `not_found` 与 `denied` 合并为统一 `not_found_or_denied` + `["unit-not-found-or-denied"]`；`memory_search` 的 `repo_ids` / `scopes` 仅允许收窄授权集合，无权仓与不存在仓交集为空时均返回一致的 `denied`。
2. **Forest 版本诚实性（R1 / P3-1 对齐）**：Forest 模式下每次调用动态通过 `prepareForestRecallContext()` 计算授权仓的 `indexed_forest_revision` 与 `live_forest_revision`。索引过期或策略漂移时置 `index_stale: true` 并追加 `"forest-index-stale"`；缺失 `forest_repo_commits` 时返回 `forest_revision: null`，绝不泄露全库 revision。
3. **多仓 CAS 隔离**：`searchUnits()` 已补齐严格 `sourceStores` 按仓映射（映射非空且某仓缺失时绝不回退到单一 `sourceStore`）。
4. **验证与未验真隔离（P2-1 口径对齐）**：`source_status !== "verified"` 时，**`memory_read_source`** 强制将原始来源 `content` 置 `null` 且 `render()` 绝不输出未验真原文；**`memory_search` 与 `memory_expand_unit`** 沿用 P4/P5 降级语义，仍返回摘要/Unit 正文供参考，但强制清空 `citations` 并在输出与渲染头显式标注 `source_status: "unknown"` 与 `degraded` 原因（绝不伪造强引用）。
5. **输出字段口径**：工具层 `memory_search` 的 `returned_candidates` 等于预算截断后的实际 `items.length`（底层 `searchUnits()` 原语语义不变）；`authorized_repo_ids` 为本次查询收窄后的有效授权仓列表（渲染为 `queried_authorized_repos=...`）。
6. **opt-in `memory_propose` 写入提议面（P9-1 权限硬分离）**：
   - 必须显式配置 `enableProposeTool: true` 与独立的 `proposalDbPath`（禁止等于 `dbPath`，禁止落在任何 Git 仓或 `source-store` 内）；单仓模式还须显式 `writable: true`（与 Forest 模式互斥）；单仓未传 `scope` 且未配置 `config.scope.scopes` 时默认目标 `scope` 为 `'project'`，若实时 `HEAD` 偏离 `config.repoCommit` 则置 `index_stale: true` 并附 `'repo-head-drift'`。
   - `memory_propose` 宣告 `isConcurrencySafe: () => false`（独占执行），**永不持有** `principal`/`lease`/`allowedRoots`，**绝不写入** Git 仓、CAS `source-store` 或 SQLite 检索索引；仅支持 `source_pointer_id` 或 `(source_session_id, source_seq)` 两种经后端验真的证据引用，禁止模型自填哈希/资产 ID；在 `base_repo_commit` 未变时，幂等重放 `rejected` / `blocked` 等未推进 `HEAD` 的终结提案如实返回真实终态与 `replayed: true`；已 `applied` 提案因 apply 推进了 `HEAD`，相同参数会按新基线生成新 `pending` 提案（再次应用会被验证拦截，不会产生重复提交）。
   - 实际落盘仅经 `memory-maintenance/proposal.mjs` 的 `applyPendingProposal()` / `rejectPendingProposal()` 由持有 `principal` + `lease` 的 Maintainer 显式触发，并在仓头漂移时 fail-closed 转入 `blocked`。严格遵循 `commit.mjs` 两阶段提交不变量：`captured_event` 模式由 Maintainer 封存并生成新 `C1 -> C2`；`pointer` 模式仅当 `HEAD` 本身是尚未提交 `C2` 的新 `C1` 时可直接应用，若 `HEAD` 为既有 `C2` 则 fail-closed 返回 `blocked`（`c1-manifest-commit-required`）。
7. **验证范围与非目标**：当前已完成 P8-1 离线验证与 P8-2 真机 DSH 只读工具调用试点（`dsh-p8-tools-20261226-a1`）；`memory_propose` 的真机 DSH 多轮自主提议与热卸载/重载尚待后续试点验证。

## DSH Patch 接入示例

```yaml
- insert:
    - id: memory-bridge-tools
      name: "/abs/path/to/memory-tools/plugin.mjs"
      config:
        forestManifestPath: "/abs/path/to/forest-manifest.json"
        actor: "agent-project"
        dbPath: "/abs/path/to/index-v2.sqlite"
        maxSearchTopK: 10
        maxSearchTotalBytes: 2400
        maxExpandBytes: 4000
        maxSourceBytes: 4000
```
