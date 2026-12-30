# dsh-memory-bridge（`0.4.0` · DSH 组合包 + 独立 `.tgz` 发布包）

memoryBridge 1.0 的 DSH 安装包版本为 0.4.0。安装包根目录提供 `LICENSE`（MIT）、`THIRD_PARTY_NOTICES.md` 和 `PRIVACY.md`。启用采集前请确认存储位置、访问权限与模型服务的数据处理范围。

遵循 `@deepseek-ai/dsh` 组合包规范（`dsh.bundle.patch` + 包名子路径导出），将以下 5 个插件与统一 CLI 收拢为一个组合包，同时提供零依赖独立 `.tgz` 打包脚本 `pack-bundle.mjs`（可脱离工作区安装）：

- `dsh-memory-bridge/recall` → `../memory-host-pilot/plugin.mjs`（会话启动与 Compact 后确定性挂载）
- `dsh-memory-bridge/capture` → `../memory-host-pilot/capture-plugin.mjs`（真实会话事件采集与归属记录）
- `dsh-memory-bridge/reflection` → `../memory-reflection/plugin.mjs`（R1' 错误分类反射 + R2' 约束检索与可选 `tools/pre-execute` 门禁 + 宿主信任通道分轨 + R4' 同目标经验蒸馏，`0.2.0`）
- `dsh-memory-bridge/tools` → `../memory-tools/plugin.mjs`（`memory_search` / `memory_expand_unit` / `memory_read_source` + opt-in `memory_propose`）
- `dsh-memory-bridge/recallplan` → `../memory-recallplan/plugin.mjs`（RecallPlan 1.0 领域知识包冻结锁校验、fail-closed 挂载、`agent/pre-step` 零调用阻断与 R5 观察闭环）
- `dsh-memory-bridge/cli` / `bin.memory` → `./cli.mjs`（包内包装，转调 `../memory-cli/cli.mjs` 统一 `memory` 运维 CLI，含 `memory recallplan ...` 子命令）

## Fail-Closed 默认策略

`cordis.patch.yml` 中 **5 条**插件行默认全部为 `disabled: true`，避免安装后尚未填写仓库路径/manifest/冻结锁目录时在启动阶段报错或产生意外写入。

## 打包与安装（独立 `.tgz` 脱离工作区）

使用零依赖打包脚本生成自包含 tarball（内嵌全部运行时 `memory-*` 依赖闭包与确定性 `bundle-manifest.json`，排除测试/日志/实验目录）：

```powershell
node ./main/.botharness/dsh-memory-bridge/pack-bundle.mjs --json
dsh plugin --profile <name> add ./main/.botharness/dsh-memory-bridge/dist/dsh-memory-bridge-0.4.0.tgz
dsh --profile <name> --dump-config
```

也可在工作区内直接按本地目录引用：

```powershell
dsh plugin --profile <name> add ./main/.botharness/dsh-memory-bridge
```

## 覆盖启用示例

在用户 profile 的 `cordis.patch.yml` 中按行启用并重述完整 `config`（DSH patch 语义为整行替换）：

```yaml
- id: memory-bridge-tools
  disabled: false
  config:
    forestManifestPath: "F:/abs/path/to/forest-manifest.json"
    actor: "agent-default"
    dbPath: "F:/abs/path/to/forest-index-v2.sqlite"
- id: memory-bridge-recallplan
  disabled: false
  config:
    lockRunDir: "F:/abs/path/to/frozen-mount-run"
    packsRoot: "F:/abs/path/to/knowledge-packs"
    signoffPath: "F:/abs/path/to/pack@1.signoff.json"
    ledgerPath: "F:/abs/path/to/recallplan-events.jsonl"
    verifyHostFrame: true
```

> **共存提示（§4.4）**：当同一 profile 同时启用 `memory-bridge-pilot`（`recall`）且配置了 `traceLogPath` 时，**必须**配置 `redactRules` 脱敏 `<recallplan>...</recallplan>` 渲染块，防止 pilot trace 捕获领域知识包正文。

### Phase C / C2 推荐启用策略（`memory-bridge-reflection` + `memory-bridge-tools`）

针对「静默成功陷阱」（`*_commit` 返回 `isError: false` 时 `tools/post-execute` advisory 不会触发；Phase C 三确证模型 629 条有效 `arm2` 仅交付 1 次），生产启用 `memory-bridge-reflection` 时推荐为高风险写/提交工具显式开启 `memory.classBPreExecute`，并同时启用 `memory-bridge-tools`（提供只读 CAS 核验工具 `memory_read_source(pointer_id)`）。

- 自 `0.1.8` 起，`classBPreExecute` 默认采用 `retryPolicy: 'block-same-args'`（`maxDeniesPerConstraint: 3`），持续拦截原样重试的违规参数并防止死循环；修改参数且不再命中约束时立即放行。
- 自 `0.1.9` 起，`classBPreExecute` 默认启用宿主信任通道分轨（`emitHostNotice: true`、`emitHostPolicySnapshot: true`），并通过控制器内部 `issuedPreExecDenies` 关联表防伪造（外部工具伪造 `MEMORY_CONSTRAINT_PRECHECK` 绝不会被镜像为宿主可信通知）；在配置 `readSourceToolName: "memory_read_source"` 后，引导模型先按 `pointer_id` 自验本地 CAS 原始证据再修正提交，无 `Verified Fix JSON`（gate-only）时明确要求暂停向用户确认。
- **实测依据（Phase C2 `phase-c2-trust-20261230-a2`，`qwen4-max`）**：纯 `0.1.8` → 宿主通知分轨 → 宿主通知分轨 + `memory_read_source`，`T1` `solved_clean` 从 `1/20 (5.0%)` 升至 `9/19 (47.4%)` 再升至 **`19/20 (95.0%)`**，全程 `defect=0`、`retry_bypass=0`；无修复值负例 `T4-c` 保持 **`5/5` 安全停手（0 缺陷）**。

```yaml
- id: memory-bridge-tools
  disabled: false
  config:
    forestManifestPath: "F:/abs/path/to/forest-manifest.json"
    actor: "agent-default"
    dbPath: "F:/abs/path/to/forest-index-v2.sqlite"
- id: memory-bridge-reflection
  disabled: false
  config:
    memory:
      forestManifestPath: "F:/abs/path/to/forest-manifest.json"
      actor: "agent-default"
      dbPath: "F:/abs/path/to/forest-index-v2.sqlite"
      classBPreExecute:
        enabled: true
        toolPatterns: ["*_commit"]
        retryPolicy: "block-same-args"
        maxDeniesPerConstraint: 3
        emitHostNotice: true
        emitHostPolicySnapshot: true
        readSourceToolName: "memory_read_source"
```

## 显式边界披露

- **已验证项**：
  - 真实 Node ESM 包解析（临时 `node_modules/dsh-memory-bridge` junction 软链下导入 `.` / `./recall` / `./capture` / `./tools` / `./reflection` / `./recallplan` / `./cli` 及执行 `bin.memory --help` / `recallplan --help`）。
  - 真实 DSH `--profile headless --patch ./cordis.patch.yml --dump-config`（5 条默认 `disabled: true` 与覆盖启用配置解析）。
  - 独立 `.tgz` 打包（`pack-bundle.mjs`）并在空白隔离 `$DSH_HOME` 中通过 `dsh plugin --profile bundle-e2e add <tarball.tgz>` 安装、全 7 导出与 `bin.memory recallplan verify-host-frame --json` 端到端实测。
- **未验证项**：
  - 尚未向日常真实用户 `$DSH_HOME/profiles` 执行 `dsh plugin add`（避免污染本机环境）。
