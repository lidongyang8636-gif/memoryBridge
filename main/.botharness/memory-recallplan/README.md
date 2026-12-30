# memory-recallplan（RecallPlan 1.0 核心运行时）

领域知识包冻结、挂载、运行时校验与 R5 观察模块。使用 Node.js 内置模块，运行时动态加载本机 DSH。

## 模块构成

| 文件 | 职责 |
| --- | --- |
| `canonical.mjs` | RFC 8785 规范 JSON 序列化与 SHA-256 |
| `pack.mjs` | 安全路径防穿越/防 symlink、严格 UTF-8 无 BOM、渲染前拒空与开标签、闭合标签转义、宿主边界句、`verifyHostFrameAgainstDsh` |
| `ledger.mjs` | 单写者 `fsyncSync` 耐久追加式 JSONL 账本与严格读（识别末行 `tail_truncated`） |
| `lock.mjs` | 计划校验、外部签核授权、内容寻址冻结锁 `freezeMountPlan`、动态可见字节预算投影 |
| `inspector.mjs` | 严格只读锁校验、源漂移检测、surface 冲突分类（`intra_snapshot_conflict` / `cross_snapshot_drift`）与运行检查器 |
| `dsh-loader.mjs` | 可移植、按 `dshRoot` 缓存的本机 `@deepseek-ai/dsh` 模块加载器与 `engines.node` 检查 |
| `dsh-adapter.mjs` | DSH 运行时挂载适配层：`agent/pre-step` `{ kind: 'reject' }` 零调用阻断、实测宿主外框字节、预测/实际对账、`memory-host-pilot` 共存与 `mount.run_linked` 链 |
| `dsh-plugin.mjs` / `plugin.mjs` | Cordis DSH 插件包装（`name: 'recallplan-mount'`），启动校验失败保持激活并在 `agent/created` 抛错实现 fail-closed（0 请求退出） |
| `r5/window.mjs` | R5 耐久追加式观察窗口（6 类事件、秘密令牌拒写） |
| `r5/report.mjs` | 全分母 O/T 分轨汇总、人工裁定与内部审批分离、`traceDelegation` 委托链路追溯 |
| `r5/candidate.mjs` | 脱敏回归候选提取（`cand_<sha12>`）与 3 门晋升检查（`source_provenance` / `authorization` / `criteria`） |
| `cli.mjs` | 统一 CLI（可独立运行，亦通过 `memory recallplan ...` 透传），无 `process.exit()` |
| `index.mjs` | 包统一导出入口 |

## Cordis 插件配置（`dsh-memory-bridge/recallplan`）

默认在 `dsh-memory-bridge/cordis.patch.yml` 中为 `disabled: true`。启用时在用户 profile 覆盖配置中显式传入冻结锁运行目录：

```yaml
- id: memory-bridge-recallplan
  disabled: false
  config:
    lockRunDir: "F:/abs/path/to/frozen-mount-run"
    packsRoot: "F:/abs/path/to/knowledge-packs"
    signoffPath: "F:/abs/path/to/pack@1.signoff.json"
    ledgerPath: "F:/abs/path/to/recallplan-events.jsonl"
    verifyHostFrame: true
```

## 与 `memory-bridge-pilot` 共存要求（§4.4）

当同一 profile 同时启用 `memory-bridge-pilot`（`recall`）并配置了 `traceLogPath` 时，**必须**配置 `redactRules` 对 `<recallplan>...</recallplan>` 渲染块做脱敏，避免 pilot trace 捕获领域包正文。

## CLI 用法

```powershell
# 冻结、验锁与检查（必须显式传 --packs-root 与 --signoff）
memory recallplan verify-host-frame --json
memory recallplan freeze --plan plan.json --out ./run-lock --packs-root ./packs --signoff ./pack.signoff.json --json
memory recallplan verify-lock --run-dir ./run-lock --packs-root ./packs --signoff ./pack.signoff.json --json
memory recallplan inspect --run-dir ./run-lock --packs-root ./packs --signoff ./pack.signoff.json --json

# R5 观察窗口与回归候选 3 门晋升检查
memory recallplan obs init --window ./obs-win --window-id win-01 --pack-id my-pack --revision 1 --lock-sha256 <64-hex> --json
memory recallplan obs record --window ./obs-win --event ./event.json --json
memory recallplan obs report --window ./obs-win --json
memory recallplan obs trace --window ./obs-win --request-id req-01 --json
memory recallplan obs extract-candidate --window ./obs-win --request-id req-01 --out ./cand.json --json
memory recallplan obs verify-candidate --candidate ./cand.json --json
```
