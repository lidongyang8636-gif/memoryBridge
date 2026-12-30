# memory-cli（P9-2 最小统一 `memory` 维护 CLI）

收拢 `memory-capture`、`memory-forest`、`memory-maintenance` 与 `memory-recall` 的高频确定性运维入口，统一输出格式（支持 `--json`）与退出码（`0` 健康/成功、`1` 问题/业务失败、`2` 参数错误）。

## 子命令

| 命令 | 只读 | 职责 |
| --- | --- | --- |
| `memory doctor` | ✅ | Forest 模式调 `runForestDoctor()`（可选 `--capture-gaps` 附带 8 类 v5 capture 缺口）；单仓模式调 `memory-capture/doctor.mjs`（要求 `--source-store` 目录名为 `source-store`，否则退出码 `2`） |
| `memory rebuild-index` | 写索引 | Forest 模式原子重建 `rebuildForestV2Index()`；单仓模式经 `loadCanonicalUnitsFromRepo` + `buildIndex()` 重建 |
| `memory verify-pointers` | ✅ | 遍历 `HEAD` 全部规范 Unit，逐条 `verifySourceRef(..., { readOnly: true })` |
| `memory check-conflicts` | ✅ | 汇总 `contradicts` 无向冲突边、`supersedes` 取代边与悬空目标；支持 `--fail-on-conflicts` |
| `memory diff` | ✅ | 只读比较两个提交间的规范 Unit 差异（`added` / `removed` / `modified` / `unchanged_count`）与 `source-manifest/` 变更；支持 `--fail-on-diff` |
| `memory export` | ✅（源仓只读） | 导出包含 `git bundle`（保留完整 C1/C2 哈希）、对账 `source-manifest/*.jsonl`、去重 CAS 对象、有效 `sealed` 分段及 `export-manifest.json`（含逐文件 SHA-256 与 `bundle_sha256`）的自包含备份包；默认遇到未验真指针直接 fail-closed（`--allow-unverified` 显式放行） |
| `memory import` | 写目标目录 | 写入 `--dest` 前**先全量校验**所有文件大小、SHA-256 与 `bundle_sha256`（篡改/缺失返回 `tampered_export` 退出 `1` 且零写盘）；支持 `--dry-run` 预演、`--db` 自动重建索引；恢复后校验 C1/C2 `HEAD` 与全量强引用指针 |
| `memory rollback` | 写仓（追加提交） | 在隔离仓与授权检查通过后，创建**新的前向提交**仅将 `memories/**` 恢复到祖先目标版本（**保留 `source-manifest/**` 严格追加不重写历史**）；支持 `--dry-run`、`--db` 自动重建索引，遇非祖先/脏工作区/未授权/坏指针均 fail-closed |
| `memory recallplan` | 透传子命令 | 转发至 `memory-recallplan/cli.mjs`：`freeze` / `verify-lock` / `inspect` / `verify-host-frame` 及 `obs <init|record|report|trace|extract-candidate|verify-candidate>` |
| `memory proposals list` | ✅ | 严格只读：将 `--proposal-db`（及存在的 `-wal`）复制到私有临时目录后再以 `DatabaseSync(..., { readOnly: true })` 打开，**不在目标目录创建或修改任何文件（含 `-shm`/`-wal`）**。边界：若外部并发 writer 正在 checkpoint，拷贝为非原子时间点快照。库不存在时返回 `status: "not_found", db_exists: false` 并退出 `1`；文件存在但无 `proposals` 表或非合法 SQLite 库时返回 `status: "invalid_proposal_db", db_exists: true` 并退出 `1`。默认不含正文，传 `--include-content` 时包含；每条摘要均输出 `target_memory_ids`、`supersedes` 与 `base_memory_revision`（`create` 为 `'none'`） |
| `memory proposals reject` | 写队列 | 先经临时快照只读确认 DB、`proposals` 表结构与 `--id` 存在（缺失或非法库时分别返回 `not_found` / `invalid_proposal_db`，退出 `1` 且不修改目标目录），再由审阅者将 `pending` 提案标为 `rejected` |
| `memory proposals apply` | Maintainer | 先经临时快照只读确认 DB、`proposals` 表结构与 `--id` 存在且处于 `pending`（缺失、非法库或已是终态时直接退出 `1`，不创建 `requests.sqlite` / `leases.sqlite` 且不修改目标目录），再由运维者显式携带 `--actor`、`--requests-db`、`--lease-db`、`--allowed-root` 应用提案（可选 `--auto-seal` 与 `--db` 重建索引） |

## 边界说明

- `proposals apply` 与 `rollback` 仅作显式 Maintainer 运维命令，不暴露给任何 LLM 工具。
- `memory import` 仅支持导入到不存在或空目录，避免覆盖已有数据。
- `memory rollback` 默认要求目标提交为 `HEAD` 祖先且 `memories/` 工作区干净；不改写历史，从而兼容 `source-manifest/` 的 append-only 不变量。
