# memory-forest（P7 Git Forest 核心包）

按仓库和作用域授权，提供可重建索引、冲突排序和来源校验。

## 模块职责

- `manifest.mjs`：manifest 校验与归一化（`repo_id`/路径/`source_store` 唯一、Windows 大小写别名与嵌套/重叠路径拒收、非 `canonical` 禁写、只读仓禁声明 `writers`、`readers` 默认空列表 fail-closed）与绑定 `{ forest_id, repo_commits, repo_policies }` 的确定性 `computeForestRevision()`。
- `policy.mjs`：`authorizeForestRead()`（`requestedRepoIds: []` 与 `requestedScopes: []` 均语义为“不过滤”）、`authorizeForestWrite()`、`orderConflictingHits()`（`precedence` 仅调整冲突组内顺序，不丢弃或覆盖低优先级条目）。
- `index.mjs`：`rebuildForestV2Index()` 先构建到同目录临时 SQLite 文件（`PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;`），再原子 `rename` 替换正式索引；失败时清理临时文件并保留旧索引完好。
- `doctor.mjs`：纯只读 `runForestDoctor()`，支持目录与 worktree/submodule `.git` 文件；检测缺仓、坏指针、跨仓重复 `memory_id`、未解决 `contradicts`、commit 漂移及策略漂移（`forest-policy-drift`）。
- `service.mjs`：`prepareForestRecallContext()`（与 `plugin.mjs` 共享，消除口径漂移）、`forestRecall()` 与 `forestWrite()`。

## 关键契约与已修复红队项

- **诚实版本绑定（P1-1）**：`version_bound.forest_revision` 输出**索引侧按授权仓计算**的 revision（不含无权仓 commit），`live_forest_revision` 单独返回；当索引内 `forest_repo_commits` 或 `forest_repo_policies` 与实时仓/策略不一致时，强制置 `version_bound.bound = false` 并附加 `degraded: ["forest-index-stale"]`。
- **Conflict Policy fail-closed（P1-2）**：v1 Forest 运行时当前仅实现并强制执行 `conflict_policy: "preserve"`；manifest 中传入 `"supersede"` 或 `"require_review"` 直接抛 `TypeError` 拒收。Packet v2 冲突尾注按实际入包命中动态渲染 `both retained` / `partial` / `not in packet`。
- **冲突排序在 `top_k` 截断前执行（P2-3）**：提供 `repoPrecedence` 时先在扩大候选池内按冲突组排序再截断至 `top_k`，并严格保持 `sourceStores` 按仓隔离、绝不回退至单一 `sourceStore`（P2-6）。
- **写入身份绑定与容错重建（P2-4 / P2-7）**：`forestWrite()` 强制 `actor === principal.agent_id`（不一致直接返回 `actor-principal-mismatch`，不碰 `store`/`lease`/Git）；C2 提交后若全量重建失败，返回 `status: "applied"` + `index_state: "index.behind"` + `index_rebuild_error`，旧索引保持可用。
- **关系字段校验（P2-5）**：`validateUnit()` 与 `submitAndApplyMaintenance()` 校验 `supersedes` / `contradicts` 为合法 `mru_*` 数组、禁止自引用与交集。

## 显式边界与未生效字段披露

- **`visibility` / `retention`**：当前仅做 manifest 枚举校验并留存，尚未接入运行时 TTL 清理或可见性引擎。
- **非原子多仓快照**：`prepareForestRecallContext()` 与 `rebuildForestV2Index()` 逐仓读取 `HEAD`，在并发仓外提交场景下不保证跨仓瞬时原子快照。
- **`denied_repos` 元数据**：零权限读取被拒时仍会返回被拒仓的 `repo_id` 与 `scope`（仅容器元数据，零记忆正文与冲突 ID）。
- **`conflict_policy` 范围**：`"supersede"` / `"require_review"` 自动工作流尚未实现，现阶段 fail-closed 拒收。
- **不进入 `forest_revision` 的 manifest 字段（P3-2）**：`readers`、`writers`、`visibility`、`retention` 不计入 `forest_revision` 哈希（权限与保留策略变更即时按实时 manifest 生效，不触发索引重建）。
- **目录内冲突方提示文案（P3-3）**：Packet v2 正文证据的 `conflicts_with` 尾注仅检查已入包正文证据；若冲突方仅落入 `catalog[]` 而未进入正文，仍标注 `not in packet`（表示正文未随包送达）。
- **冲突拉回候选池上限（P3-4）**：`top_k` 前的冲突排序与高优先级拉回仅在扩大候选池 `min(max(top_k * 3, top_k + 10), 200)` 内生效，超出该池的冲突方不会被拉回。
- **Windows 原子替换 `EBUSY` 边界（P3-5）**：在 Windows 下若有外部进程长持目标 SQLite 文件句柄，`rebuildForestV2Index()` 的 `rename` 替换可能报 `EBUSY`；此时临时文件被清理、旧索引保持可读，`forestWrite()` 保留已提交的 `C2` 并返回 `index_state: "index.behind"`。
