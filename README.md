# memoryBridge 1.0

**给 AI Agent 一份能查原文、能跨会话更新、能在提交前纠错的本地记忆。**

memoryBridge 把会话证据保存在本地，按项目和权限检索，在任务开始时挂载适用的领域知识，在工具执行前检查已知约束。检索、验源和规则匹配都可以在本地完成，额外模型调用为零。Agent 负责理解材料，维护者决定哪些经验值得长期保留。

[快速开始](#quickstart) · [工作原理](#how-it-works) · [接入 DSH](#install) · [实验结果](#evidence) · [开发与运维](#reference)

**开源许可**　memoryBridge 采用 [MIT 许可证](LICENSE)。DSH 模板来源及版权见[第三方声明](THIRD_PARTY_NOTICES.md)。

> 在一次模拟提交里，工具接受了旧参数 `ramp_ms=10`，还返回了成功。直到第三次调用撞上提交上限，Agent 才收到提醒。前两次错误已经落地。要让记忆在这里起作用，Agent 得在提交前看到约束，还得能查清楚当前值为什么是 `45`。[Phase C 记录摘要](main/docs/memoryBridge_模型实验与工程验证总览.md#phase-c)

**脱敏源码快照**　此仓收录五插件组合包的运行时依赖、运维 CLI、本地回归测试与汇总结果。开发仓历史、原始会话、运行账本和本机配置保存在离线归档中。下文标签与提交号对应开发仓。

**版本**　`v1.0.0-memory-core` 是最初的核心基线。本文覆盖两臂集成后的 `v1.2.0-memory-core`（`29ed69a4`）。对应的本地安装包为 [dsh-memory-bridge@0.4.0](main/.botharness/dsh-memory-bridge/package.json)，内含 [Reflection 0.2.0](main/.botharness/memory-reflection/package.json) 和 [RecallPlan 1.0](main/.botharness/memory-recallplan/README.md)。

<a id="quickstart"></a>
## 快速开始

在仓库根目录打开 PowerShell。以下两组测试都使用本地样例数据，无需模型 API Key。复验环境为 Windows、Node.js 24.24.0 和 Git。

### 1. 从一条记忆查回原文

只需 Node.js 和 Git。测试会创建临时记忆仓、封存会话、建立 SQLite 索引，再沿引用指针读回原始片段。

```powershell
node main/.botharness/dsh-memory-bridge/cli.mjs --help
node --test --test-reporter=spec main/.botharness/memory-recall/test/packet-v2-expand.test.mjs
```

预期 **6 项通过**。第 5 项走完检索、组包、展开、回读全过程。第 4 项检查同一来源被多条记忆共享、权限不足、版本歧义和原文被改动时的行为。[召回测试](main/.botharness/memory-recall/test/packet-v2-expand.test.mjs)

### 2. 在 DSH 里跑一次跨会话交接

使用本地已安装的 `@deepseek-ai/dsh@0.3.0-rc.5`。该版本要求 Node.js `^24.22.3 || >=26.13.1`。若通过 npm 全局安装且自动定位失败，可先执行 `$env:DSH_ROOT = Join-Path (npm root -g) '@deepseek-ai/dsh'`，指向含 `package.json` 的 DSH 包目录。

```powershell
node main/.botharness/dsh-memory-bridge/cli.mjs recallplan verify-host-frame --json
node --test --test-reporter=spec main/.botharness/dsh-memory-bridge/test/ic-phase2.test.mjs
```

第一条应返回 `ok: true`，表示宿主版本和上下文模板匹配。第二条预期 **5 项通过**。其中 `IC-10` 用真实 DSH 运行时和脚本模型串起五个插件，模拟两次委托、一次独立验收和两名审查人。报表应保留两个委托分母，只有一份计入独立验收。[跨会话测试](main/.botharness/dsh-memory-bridge/test/ic-phase2.test.mjs)

<a id="how-it-works"></a>
## 一次委托里，记忆何时介入

```mermaid
flowchart TD
    Plan["RecallPlan · 按角色和阶段选包，或不挂载"] --> Agent["Agent 处理委托"]
    Store["Core · Git 记忆仓与封存原文"] -->|授权检索、原文回读| Agent
    Agent -->|拟执行的工具和参数| Check{"Reflection · 命中已配置的提交约束？"}
    Check -->|命中，返回依据| Agent
    Check -->|放行| Tool["执行工具"]
    Tool -->|会话事件| Capture["采集与封存"]
    Capture -->|原始证据| Store
    Capture -->|经 Reflection 核验的修复经验| Proposal["待审提案"]
    Proposal -->|维护者批准并应用| Store
    Agent -->|运行记录| Obs["R5 · 按原始委托对账"]
    Human["独立验收与后续反馈"] --> Obs
```

### Core · 这条记忆从哪里来

会话原文进入按内容寻址的对象库（CAS），Git 保存来源清单和带版本的记忆单元，SQLite 提供可重建的检索索引。多仓模式由 Git Forest 按调用身份、仓库和作用域限定查询范围。新事实可以通过 `supersedes` 取代旧记录，历史依据仍可回查。

Agent 可以通过 `memory_search` 找候选，按 `memory_id` 调用 `memory_expand_unit` 看正文，再用 `memory_read_source(pointer_id)` 核对原文。来源验证失败时，查源工具返回空正文，检索和展开结果会标明降级原因并清空强引用。[只读工具与证据契约](main/.botharness/memory-tools/README.md)

### RecallPlan · 这次需要哪一段知识

右臂负责前馈。任务开始时，宿主根据委托、角色和阶段判断是否挂载签核过的知识包。冻结锁记录包版本、内容摘要和预算。例如，验收审查员需要知道如何区分“证据明确不匹配”和“证据不足”，具体交付物的状态仍要现场查证。

**不挂载也是有原因可查的决定。**

| 准入记录 | 含义 |
| --- | --- |
| `none.no_pack` | 当前没有可用的可选包 |
| `none.not_needed` | 计划明确指定 `activation: none`，这次任务用不上知识包 |
| `none.out_of_scope` | 当前角色或阶段与包的适用范围不符，策略允许跳过 |
| `blocked.*` | 必需包缺失、强制身份绑定不完整，或策略要求阻断 |

启用 `expectMemoryBridgePacket` 和 `enforceReleaseGate` 后，若预期的动态证据包缺失，宿主会在调用模型前阻断该步。跨会话测试还会检查压缩后的下一轮请求是否同时带有领域知识、动态证据和 Reflection 策略。[准入判定](main/.botharness/memory-recallplan/binding.mjs) · [运行时检查](main/.botharness/memory-recallplan/dsh-adapter.mjs)

### Reflection · 出错前能否拦住，修好后如何复用

左臂负责反馈。工具明确报错时，Reflection 对失败分流并检索相关经验。对于会把错误参数当作成功的写入工具，可以按工具名启用提交前检查。命中约束时，宿主拦截调用，向 Agent 说明依据，并提供查源入口。Agent 核验后可以修改参数重试，缺少可信修复值时交由人确认。

启用经验提炼后，只有同一目标上的失败、策略变化和已验证成功能串起来，且证据通过校验，才会生成待审提案。维护者用 `memory proposals list` 审阅，再选择 `apply` 或 `reject`。模型侧可选的 `memory_propose` 只写待审队列。[Reflection](main/.botharness/memory-reflection/README.md) · [审批与回滚](main/.botharness/memory-cli/README.md)

### R5 · 最后谁验收了这份委托

R5 以原始 `request_id` 为单位，把多轮运行记录关联到同一份委托。机器侧（O）记录挂载、检索、恢复和 Token 用量。人侧（T）记录重复追问、裁决、改判和返工，用来追踪哪些环节占用了人的注意力。一次委托重试五次，分母仍为一。Agent 内部审批与独立人工验收分别计数。通过来源、授权和判据检查的案例，可以进入后续回归候选集。[委托报表](main/.botharness/memory-recallplan/r5/report.mjs) · [候选晋升](main/.botharness/memory-recallplan/r5/candidate.mjs)

<a id="install"></a>
## 接入 DSH

五个插件默认关闭。启用采集后，用户和助手的消息正文可写入本机。使用远程模型时，挂载的知识与召回的证据可随请求发送至推理服务。[数据保存、传输与清理](PRIVACY.md)

使用 GitHub Release 的预构建包时，在下载目录执行以下两条命令。第一条输出的 SHA-256 应与发布页一致，确认后执行第二条。

```powershell
Get-FileHash ./dsh-memory-bridge-0.4.0.tgz -Algorithm SHA256
dsh plugin --profile memory-demo add ./dsh-memory-bridge-0.4.0.tgz
```

从源码生成自包含的 `.tgz`，用单独的 `memory-demo` profile 试装。打包脚本使用随 Node.js 安装的 npm。直接读取打包结果中的路径，可以跟随实际包版本。

```powershell
$bundle = node main/.botharness/dsh-memory-bridge/pack-bundle.mjs --json | ConvertFrom-Json
if (-not $bundle.ok) { throw 'memoryBridge 打包失败' }
dsh plugin --profile memory-demo add $bundle.tarball_path
dsh --profile memory-demo --dump-config
```

安装后应看到以下五个插件，**默认全部关闭**。在该 profile 的 `cordis.patch.yml` 中按 ID 覆盖需要的行，设置 `disabled: false` 并给出该行的完整 `config`。[默认配置](main/.botharness/dsh-memory-bridge/cordis.patch.yml) · [配置示例](main/.botharness/dsh-memory-bridge/README.md)

| 插件 ID | 用途 | 接入前准备 |
| --- | --- | --- |
| `memory-bridge-tools` | 只读搜索、展开和查源 | 单仓配置或 Forest 清单、调用身份和索引 |
| `memory-bridge-pilot` | 会话启动与压缩后回补 | 记忆仓、来源库、索引和上下文预算 |
| `memory-bridge-capture` | 采集会话事件并记录引用归属 | 采集状态目录 `stateDir` 和要记录的事件类型 |
| `memory-bridge-recallplan` | 挂载领域知识 | 冻结锁目录、包根目录、签核文件与事件账本 |
| `memory-bridge-reflection` | 失败反馈与提交前检查 | 检索配置、需检查的工具范围和查源工具名 |

已有 Forest 时，可以先只启用工具插件。以下示例中的路径和 `actor` 需与自己的清单、索引及读权限相符。

```yaml
- id: memory-bridge-tools
  disabled: false
  config:
    forestManifestPath: "F:/memory/forest.json"
    dbPath: "F:/memory/forest-index-v2.sqlite"
    actor: "reviewer"
```

重新查看 `--dump-config` 确认配置已合并，再在新会话中用一条已知事实完成搜索、展开、查源，核对 `source_status` 为 `verified`。同时启用 RecallPlan 和 pilot 的 `traceLogPath` 时，需配置 `redactRules` 脱敏 `<recallplan>…</recallplan>` 正文。提交前检查由 `memory.classBPreExecute.enabled` 单独开启，`toolPatterns` 限定拦截范围。

<a id="evidence"></a>
## 实验里发生了什么

**提交前检查减少了错误落地，也增加了弃答。** Phase C 使用 Reflection `0.1.7`，每个模型 14 个变体 × 4 组 × 15 次，共 840 条。三模型合计 2,520 条，2,512 条有效。下表只取 13 个可解变体，按模型比较无插件和提交前检查两组。只要一次错误提交落地，就记为缺陷。[Phase C 四组结果](main/docs/memoryBridge_模型实验与工程验证总览.md#phase-c)

| 模型 | 错误落地（无插件 → 提交前检查） | 干净完成 | 弃答 |
| --- | ---: | ---: | ---: |
| DeepSeek Flash | 103/194 → 1/194 | 73 → 159 | 18 → 34 |
| Qwen4-Max | 100/193 → 12/194 | 71 → 110 | 22 → 72 |
| GPT-6.2-sol | 121/194 → 0/194 | 38 → 101 | 35 → 93 |

**拦住之后，Agent 还需要核验依据。** Phase C2 用 Reflection `0.1.8` 和 Qwen4-Max 复测。可解题中，仅持续拦截时干净完成 1/20，加宿主通知后为 9/19，再开放原文核验后为 19/20。三组平均用量分别为 2,980、4,313、5,956 Token。[Phase C2 对照](main/docs/memoryBridge_模型实验与工程验证总览.md#phase-c2)

**多挂的材料也有成本。** RecallPlan 的 FSFT V2-B 审查实验中，无挂载组通过 3/9，短规则包和完整包均为 9/9，完整包比短包多用 5,719 Token。该轮只有一个模型、三道题，每题重复三次。真实项目是否节省人的时间，还要沿委托记录看验收与返工。[六组对照与判分](main/docs/memoryBridge_模型实验与工程验证总览.md#rp)

<a id="reference"></a>
## 开发与运维

### 复验脱敏快照

本快照在上述 Windows 环境下通过 20 个文件、134 项测试，覆盖组合包、宿主集成、召回、CLI 和多仓权限。测试使用合成数据与本地脚本模型。打包测试还需随 Node.js 安装的 npm。

```powershell
Push-Location main/.botharness
node --test --test-reporter=spec dsh-memory-bridge/test/*.test.mjs memory-recallplan/test/*.test.mjs memory-reflection/test/*.test.mjs memory-host-pilot/*.test.mjs memory-tools/test/*.test.mjs memory-recall/test/*.test.mjs memory-cli/test/*.test.mjs memory-forest/test/*.test.mjs
Pop-Location
```

### 资料索引

[模型实验与工程验证总览](main/docs/memoryBridge_模型实验与工程验证总览.md) 收录了各轮使用的模型与插件版本、作废原因、账本统计口径、用量和复跑命令。

| 要做的事 | 入口 |
| --- | --- |
| 了解上下文包和证据字段 | [Packet v2 Schema](main/.botharness/memory-service/schemas/context-packet-v2.schema.json) |
| 排查漏召回、权限或索引漂移 | [召回模块](main/.botharness/memory-recall/README.md) · [Git Forest](main/.botharness/memory-forest/README.md) |
| 检查指针、重建索引、导出、恢复和回滚 | [统一 CLI](main/.botharness/memory-cli/README.md) |
| 冻结知识包、验锁、追踪委托 | [RecallPlan CLI](main/.botharness/memory-recallplan/README.md) |
| 回看模型实验和宿主冒烟 | [实验汇总](main/docs/memoryBridge_模型实验与工程验证总览.md#smoke) |
| 复验组合包 | [回归命令](main/docs/memoryBridge_模型实验与工程验证总览.md#rerun) · [五插件集成测试](main/.botharness/dsh-memory-bridge/test/ic-phase2.test.mjs) |
