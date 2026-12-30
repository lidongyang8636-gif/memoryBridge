# memory-reflection 0.2.0

DSH 工具失败分流、已知约束预检和经验提案。配合 [组合包](../dsh-memory-bridge/README.md) 使用，模型实验见 [Phase C 与 C2](../../docs/memoryBridge_模型实验与工程验证总览.md#phase-c)。

## 模块结构

| 文件 | 职责 | 依赖 |
| --- | --- | --- |
| [`classifier.mjs`](./classifier.mjs) | 双形态错误提取（live `error.info` + 持久化拍平 `ev.data.error`，后者仅供离线回放/`R4'`）、4 类分流 + `cancelled` / `precheck_guard` 静默忽略 | 无 |
| [`fingerprint.mjs`](./fingerprint.mjs) | `redactSecrets`（先脱敏再截断）、`sanitizeField`（白名单字符折叠+脱敏+长度截断）、`truncateCodePoints` 与 Superior 风格归一化指纹（`subtype` 与完整工具名哈希入键、排除 `reason` 原文） | `node:crypto` |
| [`notice.mjs`](./notice.mjs) | 确定性 ID（含 `agentTag` + `emitSeq`）、字段级净化、两段式截断保底唯一尾部 `Action:` 行的冻结 notice 构造器；支持 `R2'` `constraint_hint`、Class B `buildPreExecuteConstraintGuard`、宿主分轨 `buildPreExecuteHostNotice` 与首步策略快照 `buildPreExecuteHostPolicySnapshot` | 仅 `./fingerprint.mjs` |
| [`retrieval.mjs`](./retrieval.mjs) | `R2'` 只读 0-LLM `memoryBridge` 约束检索适配层（Forest 动态读授权 / 单仓严格隔离、临时只读快照 + `maxSnapshotBytes`、默认 `exact-key` 作用键合取 + `specificity` 排序 + `minScore=0` 跳过余弦 + `readAuthorizedBodies` scope 二次复核 + **独立提取 `verified_fix_json`、显式 ` …[truncated]` 标记、可送达感知 `A→B→C` 取代回退**、opt-in `idf-cosine` 默认 `minScore=0.09`、强引用硬过滤） | `../memory-forest/{manifest,service}.mjs`, `../memory-recall/{expand,index,relations,tokenize}.mjs`, `./fingerprint.mjs` |
| [`distill.mjs`](./distill.mjs) | `R4'` 外环 0-LLM 教训蒸馏器（三段闭环 `createRecoveryTracker`、安全标量差分、`Verified Fix JSON` 置顶、`applies_to:` 作用键合取 + `commitToolMap` OR 行、`supersede`-first、CAS 验真 `captured_event`、仅写隔离 P9 `proposals.sqlite`） | `node:crypto`, `node:fs`, `node:os`, `node:path`, `../memory-capture/{capture,proof}.mjs`, `../memory-forest/{index,manifest,policy}.mjs`, `../memory-maintenance/{proposal,verify}.mjs`, `../memory-recall/{index,relations}.mjs`, `./{classifier,fingerprint,retrieval}.mjs` |
| [`plugin.mjs`](./plugin.mjs) | `normalizeConfig`（fail-loud）、`createReflectionController`、`apply(ctx, config)`（`tools/post-execute`、`tools/result`、`agent/pre-step` 默认开；opt-in Class B `tools/pre-execute` 与 `R4'` `agent/turn-stopping` 默认关） | `node:crypto`, `node:fs`, `node:path`, `./{classifier,distill,fingerprint,notice,retrieval}.mjs` |
| [`index.mjs`](./index.mjs) | 统一公开导出入口 | 仅本地 `./*.mjs` |
| [`test/fixtures/r0-error-corpus.json`](./test/fixtures/r0-error-corpus.json) | 绑定 `dsh-r0-seam-20261227-a1` session 哈希及每条 `source_seq`（调用 ID 已替换为夹具别名） 的 **R0' 回归锁** | 数据文件 |
| [`test/reflection-core.test.mjs`](./test/reflection-core.test.mjs) | 12 组 `R1'` 离线单测与 7 模块静态零依赖检查 | `node:test`, `node:assert/strict` |
| [`test/reflection-r2.test.mjs`](./test/reflection-r2.test.mjs) | 9 组 `R2'` 真实 Git + CAS + Forest + v2 SQLite 夹具测试（覆盖 `CP-R2'` 全部硬指标及 `0.1.9` 宿主信任通道 / 防伪造关联） | `node:test`, `node:assert/strict` |
| [`test/reflection-r4.test.mjs`](./test/reflection-r4.test.mjs) | 7 组 `R4'` 真实 Git + CAS + Capture + Forest + P9 `proposals.sqlite` + `memory-cli` 闭环测试（含 `R4-9` 截断/长 JSON、`R4-10` `A→B→C` 可送达取代回退） | `node:test`, `node:assert/strict` |

---

## 分流、直递与 `repeat-tool-reminder` 避碰矩阵

优先级：`precheck_guard` / `cancelled` > `auth_expired` > `permanent` > `recoverable_constraint`。

| 类别 | 触发时机 | 动作与文案约束 | `repeat-tool-reminder` 避碰 |
| --- | --- | --- | --- |
| `precheck_guard` / `cancelled` | Class B 预检拦截或调用取消 | `cancelled` 0 token 静音；`precheck_guard` 仅在匹配本控制器 `issuedPreExecDenies` 且 `emitHostNotice: true` 时镜像为宿主 `form: 'notice'`（`emit_kind: 'precheck_host_notice'`），否则静音（`precheck-guard` / `precheck-guard-unissued`）；均不计入失败指纹链 | 无提醒 |
| `auth_expired` | 结构化 `401`/`AUTH_*`/`TOKEN_EXPIRED`，或 HTTP/状态语境 `401`、`unauthorized`、凭据过期 | **首错优先直发**（0 重试推力、不查记忆）；变参命中阈值发 `pattern_repeat` | 首错不让位；`pattern_repeat` 让位 |
| `permanent` | 结构化 `403`/`APPROVAL_REJECTED`/`UNKNOWN_TOOL`/`EACCES`/`EPERM`/`EROFS`，或 HTTP/状态语境 `403`、`unknown tool`/`tool not found` | **首错优先直发**（0 重试推力、不查记忆）；变参命中阈值发 `pattern_repeat` | 首错不让位；`pattern_repeat` 让位 |
| `recoverable_constraint` | 默认兜底（端口/管脚/极性/参数错、`ENOENT`/超时/普通 throw） | 若配置 `memory`：有未送达 `verified` 约束（带 `pointer_id`）→ **原位直递 `constraint_hint`**；无命中 → 首错 0 token 静音，命中 `patternRepeatThresholds` 回退发 `pattern_repeat` | `patternRepeatThresholds` 步对下游/上游 `repeat-tool-reminder` 让位 |

---

## 配置项（`normalizeConfig` fail-loud 校验）

| 键 | 默认值 | 约束 |
| --- | --- | --- |
| `patternRepeatThresholds` | `[2, 4]` | 非空整数数组，每项 `>= 2`，无重复，自动升序 |
| `upstreamRepeatThresholds` | `[3, 5, 8]` | 整数数组（允许 `[]`），每项 `>= 2`，无重复 |
| `include` / `exclude` | `[]` | 非空字符串 `*` 通配模式数组 |
| `maxNoticeBytes` | `768` | 整数，`128 <= v <= 4096`（`constraint_hint` 使用 `memory.maxTotalBytes <= 1200`） |
| `enablePreStepReset` | `true` | boolean；为 `true` 时注册 `agent/pre-step`（用户消息重置 + 被动记录 `mru_*` 去重） |
| `memory` | `null` | `null`（纯 `R1'`）或 Forest/单仓互斥配置（`matchMode` 默认 `'exact-key'` 精确匹配头部 `applies_to:`、可选 `'idf-cosine'`；`minScore`：`exact-key` 默认 `0`、`idf-cosine` 默认 `0.09`；`maxTotalBytes` `384..1200B`、`maxSummaryBytes` 默认 `220` 范围 `64..320B`、`searchTopK` 默认 `5` 范围 `1..10`、`maxConstraints` `1..3`、`maxSnapshotBytes` 默认 `32 MiB` 范围 `1024..512 MiB`、`trustedRecallSourceKinds` 默认 `['plugin:memory-bridge-pilot', 'memory-bridge-pilot']`、`classBPreExecute.enabled` 默认 `false`，启用后默认 `retryPolicy: 'block-same-args'`、`maxDeniesPerConstraint: 3`、`emitHostNotice: true`、`emitHostPolicySnapshot: true`、`readSourceToolName: null`） |
| `distillation` | `null` | `null`（关闭 `R4'`）或 `{ proposalDbPath, repoId, scope, actor, kind='reflection', certainty='certain', maxPendingProposals=100, maxProposalsPerTurn=3, evidenceWaitMs=1500, commitToolMap=null, classBToolPatterns=[], autoFlushOnTurnStopping=true }`（`proposalDbPath` 须独立于 `dbPath`/`repoPath`/`sourceStore`；默认 `autoFlushOnTurnStopping=true` 时注册 `agent/turn-stopping`） |
| `traceLogPath` | `null` | `null` 或非空字符串；仅写元数据/ID JSONL（不含约束正文或原始入参/错误正文） |
| `onObservation` | `null` | `null` 或函数；在 `tools/result` 中异常隔离回调 |

---

## 离线测试命令

```powershell
node --test test/*.test.mjs
```
