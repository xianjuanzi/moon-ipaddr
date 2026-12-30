# Changelog

## [0.10.0] - 2026-12-30

### 修复

- **整份规则文件作为单个参数传入时，行尾标签中的分号被误判为规则分隔符**。
  `rule_set_args` 对任何非 `allow` / `deny` 的参数一律按 `;` 切分，而规则文件
  正是以单个多行参数的形式传入的，因此
  `allow 10.0.0.0/8 # corp; internal` 会把 `internal` 解析成一个非法 CIDR 并
  报 `invalid CIDR internal`。现改为：多行参数绕过 `;` 切分、直接交给
  `parse_rules`（它本就按行处理）；单行的两种既有形式（`;` 分隔、
  action/CIDR 成对）行为不变。新增两个常驻测试。

  这一修复使「读取规则文件」在不引入文件系统依赖的前提下成为可用能力：

  ```bash
  moon run cmd -- policy v4 "$(cat examples/rules.txt)"
  ```

  CLI 本身仍不打开文件：`moonbitlang/core/async/fs` 只支持 native 与 wasm，
  在 wasm-gc 与 js 上不可用，若在 CLI 内读文件会使同一子命令在四个后端上
  行为分叉，与「四后端输出逐字节一致」的核心声称冲突。

### 新增

- `examples/rules.txt`：一份可直接审计的示例规则文件（含 `#` 标签）。
- CLI `help` 增加规则文件用法说明。
- 测试数 34 → 36。

### CI

- `cross-backend-agreement` 增加规则文件场景的四后端逐字节比对。
- `build-and-test` 在 ubuntu / macOS / windows 上验证 LF 与 CRLF 规则文件
  输出相同，并断言分号标签被正确保留。

## [0.9.0] - 2026-12-29

### 变更

- **工具链迁移至 moonc 1.0.0-rc3**。验收要求 `moonc ≥ 1.0.0-rc3`，而本项目此前
  一直在 `moonc v0.10.21`（2026-11-16）上开发与验证，属于硬性不达标项。
  现已在 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`（core `1.0.0-rc3`）上
  全量重跑：`moon fmt --check`、`moon check --deny-warn`、
  `moon check --target all --deny-warn`、wasm / wasm-gc / js 的 build 与 test、
  以及 `tools/` 三套对拍脚本，全部通过。
  **迁移无行为变化**：同一组 35 条 CLI 用例（`ci-cases.txt`）在新旧工具链上的
  229 行输出逐字节相同。

### 新增

- **可运行示例包 `examples/audit`**：一个只依赖公开 API 的下游程序，覆盖有序策略
  审计、集合代数、规范化渲染与 trait 可组合性（`sort` / `Map` 键 / `==`）。
  输出固化在 `examples/audit.expected.txt`，由 CI 逐字节比对，示例不会与实际行为脱节。
  它同时把 0.7.0 临时探针包做的「下游可用性」检查变成常驻验证。
- **CI 加固**：
  - `build-and-test` 由单一 ubuntu 扩展为 **ubuntu / macOS / windows 三平台矩阵**，
    新增 `moon test --release` 与示例黄金输出比对；Windows 通过同时背书
    「CRLF 规则文本可解析」这一声称。
  - 新增 **moonc 版本下限断言**：解析 `moon version --all`，低于 1.0.0-rc3 直接失败，
    工具链回退不再静默通过。
  - `backends` 矩阵增加 `--release` 测试。
  - 新增 `differential` job：每次提交重跑 `tools/` 三个对拍脚本，
    使文档中的「零分歧」成为被持续验证的事实而非一次性结论。
- **NOTICE**：声明运行时唯一依赖为 `moonbitlang/core`（Apache-2.0），
  对拍用的 CPython `ipaddress` 仅作测试期参考实现，仓库内无第三方源码拷贝。

### 验证

- `moon test` **34/34**，`moon test --release` **34/34**；wasm / wasm-gc / js 各自 34/34
  （native 本机无系统 C 编译器，由 CI 的 ubuntu runner 覆盖）。
- 三后端 `ci-cases.txt` 输出 229 行逐字节一致，且与旧工具链输出逐字节一致。
- 回归对拍：解析 400、代数交/差 600、策略 150×5 维，零分歧。
- README 中的库用法片段以临时包形式实际编译并运行验证（`moon check --deny-warn` 通过），
  验证后删除，不进入发布内容。

## [0.8.0] - 2026-12-09

### 修复

- **js 后端上 CLI 完全失效**（实质缺陷）。`@env.args()` 的形状随后端而变：
  wasm / wasm-gc / native 返回 `[program, args...]`，而 js 后端由解释器启动，
  返回 `[node.exe, cmd.js, args...]`，**多出一个元素**。CLI 原按 `argv[1]`
  分派子命令，于是在 js 后端上 `argv[1]` 是脚本路径，**13 个子命令全部静默落入
  `help()`**——程序能构建、能启动、不报错，但什么都不做。此前 CI 只跑默认目标
  （wasm），因此该缺陷从未被发现，而文档已声称四后端可用。
  新增 `cli_args` 做 argv 归一化：丢弃首个元素与紧随其后、以
  `.js` / `.mjs` / `.cjs` 结尾的脚本路径，使子命令在所有后端都落在索引 0。
  归一化仅在输出为空时生效，真正的参数即使以 `.js` 结尾也不会被误删。

### 新增

- **跨后端一致性验证**。新增 `ci-cases.txt`（35 组输入，覆盖 13 个子命令、
  合法与非法输入、空集、IPv4/IPv6、跨 family 拒绝、CRLF 与标签、
  `--help` / `--version`），四后端分别执行后要求输出**逐字节相同**。
  本机实测 wasm / wasm-gc / js 共 229 行输出完全一致。
- **CI 扩展为三个 job**：`build-and-test`（原有默认目标）、`backends`
  （矩阵 wasm / wasm-gc / js / native，各自 build **并 test**）、
  `cross-backend-agreement`（四后端输出逐字节比对）。
  把「声称支持四后端」变成每次提交都被验证的事实。
- **CLI 约定补齐**：新增 `version` / `--version`；`--help` / `-h` 在参数向量
  任意位置被识别，因此 `parse --help` 打印帮助，而不再报
  `--help` 不是合法地址。

### 验证

- `moon test` **34/34**（新增 `cli_args` 的 argv 形状归一化测试）。
- 三后端（wasm / wasm-gc / js）各自 34/34；native 本机缺 C 编译器，由 CI 覆盖。
- CLI 参数分派已变更，而 `tools/` 三个对拍脚本驱动的正是 CLI，故全部重跑：
  解析 400、代数交/差 600、策略 150×5 维，零分歧。
- 实测 64 位整数语义跨后端一致：`UInt64` 的移位、位运算与
  `reinterpret_as_uint64` 在 wasm 与 js 上结果相同。
- 性能与 0.7.0 一致（0.8.0 未改动算法）：800 条规则审计 0.720s。

## [0.7.0] - 2026-12-08

### 新增

- **核心类型的标准 trait 实现**：`U128` / `IPAddr` / `Network` / `AddrInterval` /
  `PolicyAction` / `Relation` / `IPVersion` 全部实现 `Eq` / `Compare` / `Hash` / `Show`
  （`Relation` 无 `Compare` / `Hash`）。此前这些类型只导出自由函数
  （`u128_cmp` / `ip_eq` / `interval_cmp`），下游无法把网段放进 `Map` / `Set`、
  无法 `sort`、无法用 `==` 比较。`Network` 的 `Eq` 定义在地址区间上而不含
  `prefix`，以保证与集合代数（会重新切分区间）一致。
- **`IPVersion` 改为 `pub(all)`**：此前外部包无法构造 `V4` / `V6`，
  `network_complement(nets, V4)` 编译失败，只能绕道 `parse_ip_version("v4")`。
  `IPAddr` / `Network` / `AddrInterval` 的字段仍为只读，外部只能经 `parse_*`
  获得合法值。

### 性能

- **`policy_conflicts` 由 O(n²) 规则对比较改为按动作分组**。一个地址属于冲突区
  当且仅当它同时被某条 allow 与某条 deny 规则覆盖，因此结果等于
  「allow 并集 ∩ deny 并集」，一次线性合并即可，无需枚举所有规则对。
- **`policy_audit` 的 impact 改用后缀 first-match 标注**（新增 `suffix_first_match` /
  `tagged_difference` / `tagged_merge` / `tagged_impact`，均为 `priv`）。
  从末尾向前递推构造 `suffix[i]`，使"若删除规则 i，哪些地址动作会改变"
  只需对 `suffix[i+1]` 做一次线性扫描，不再逐条扫描后续规则。
- 800 条规则审计 0.925s → 0.764s，输出与逐规则实现逐字一致。

### 验证

- `moon test` **33/33**（新增 7 个：五组 trait 实现测试、
  `policy_conflicts` 与成对参照实现一致性、后缀 impact 与逐规则扫描一致性）。
- 策略层算法已变更，`tools/` 下三个对拍脚本在 0.7.0 上全部重跑：
  解析 400、代数交/差 600、策略 150×5 维，零分歧。
- `moon fmt --check`、`moon check --deny-warn`、四后端构建、13 个 CLI 冒烟通过。

## [0.6.0] - 2026-12-08

### 修复

- **规则文件解析（Windows 兼容性）**：`parse_rules` 原先只按空格切分 token，导致以 CRLF 换行保存的规则文件（Windows 默认）整体解析失败，报出令人困惑的 `prefix length contains a non-digit`；制表符缩进或分隔的规则行同样被拒绝。现改为按空格、制表符、回车统一切分。新增常驻回归测试。
- **规则标签此前是死字段**：`Rule.label` 一直为空串，`#` 注释被直接丢弃。现在行尾注释会成为规则标签并在审计报告中回显，操作者可把检出的死规则对回原始配置行。

### 性能

- **核心集合代数 O(|a|·|b|) → O(|a|+|b|)**：`network_intersection` / `network_difference` 原为两两比较 / 逐区间反复相减。新增 `intervals_intersection` / `intervals_difference`，在已规范化的区间数组上做双指针合并。
- **策略审计消除重复重建**：`prior_set` 对每条规则重算全部前序规则的并集。新增 `prefix_intervals` 增量构建前缀并集，以及 `policy_audit` 一次性产出全部规则的 shadow / owns / dead / impact；CLI 与 `policy_diagnose` 改用批量 API。
- 实测（CLI 端到端，含约 0.23s 进程启动）：**1000 条有序规则审计 33.3s → 1.513s（约 22 倍）**，输出逐字一致；100 条规则 0.315s → 0.258s。聚合类负载持平。
- 删除已无引用的 `intersect_intervals` / `subtract_interval` / `prior_set`，消除死代码。

### 验证

- `moon test` **26/26**（新增 3 个回归测试：CRLF/制表符解析、规则标签、`policy_audit` 与逐规则 API 一致性）。
- 因核心算法变更，历史对拍结论不可直接沿用，故重跑并**将脚本入库于 `tools/`**（此前 3329 组对拍脚本未入库，无法复现）：地址解析 400 组、集合代数交/差 600 组、有序策略 150 组 × 5 维度，全部零分歧。
- `moon fmt --check`、`moon check --deny-warn` 通过；native / wasm / wasm-gc / js 四后端构建通过；13 个 CLI 子命令冒烟通过。

### 诚实边界新增

- `intervals_intersection` / `intervals_difference` 要求输入已规范化（排序且互不相交），这是换取线性复杂度的代价；公开的 `network_*` API 内部会先规范化。
- CLI 不读取规则文件：MoonBit 核心库当前无可用的文件系统包，`policy` 子命令只接受命令行参数。

## [0.5.0] - 2026-12-08

- 修复（安全审计正确性）：`parse_rules` 对空格分隔的多 CIDR 输入（如 `allow 10.0.0.0/8 192.168.0.0/16`）原先静默丢弃第二个网段。审计工具静默丢规则会导致漏报，现改为明确报错并提示使用逗号分隔。新增常驻回归测试。
- 修复（family 严谨性）：`policy v4` 原先接受 IPv6 规则并标记为 active，产生语义矛盾的审计报告。新增 `policy_family_mismatch` API，CLI 现在拒绝跨 family 的规则集，与 AWS NACL「IPv4/IPv6 分别评估」的语义一致。新增常驻回归测试。
- 验证：23/23 单元测试；300 组策略差分（按单 family 生成）复跑零分歧；四后端构建通过。
- 差分脚本相应调整：策略对拍按单 family 生成并动态选择 `v4`/`v6` 参数。

## [0.4.0] - 2026-12-08

- 报名初审已通过（2026-12-08），进入终审准备。
- 补齐 `DEVELOPMENT_LOG.md`：新增 0.3.0 差异化改造与 0.3.1 外部背书两个阶段的完整开发记录（此前日志停在 0.2.0）。
- 更新包元数据：`moon.mod` 描述改为体现「CIDR 集合代数 + 有序策略审计」双重定位，关键词补充 `firewall` / `policy`。
- 验证：21/21 测试、3329 组差分、四后端构建保持不变；源文件版权头、Apache-2.0 许可证、CI 全流程审查通过。

## [0.3.1] - 2026-12-07

- 强化初审复审材料：`DIFFERENTIATION.md` 增补 Microsoft Azure NSG 与 AWS NACL 官方文档原文引用，证明 first-match 语义与「拒绝规则被宽泛 allow 遮蔽」是两大云平台确认的真实生产缺陷，而非本项目自造需求。
- 新增案例 3：ipset 行协议规则文件直接读入的可复现演示，作为复用关系的可执行证明。
- 新增 `TECHNICAL.md`：闭区间 + U128 的设计决策、不变量与守护测试对照表、3329 组差分策略、四后端实测、性能数据与 5 项诚实边界披露。
- 实测补齐：native / wasm / wasm-gc / js 四后端构建全部通过；1000 CIDR 聚合约 0.255s，100 条规则审计约 0.315s。
- 能力对照表将「多后端未逐一验证」更新为四后端实测通过。
- 验证：21/21 单元测试与 3329 组差分保持不变。

## [0.3.0] - 2026-12-07

- 新增（`ipaddr/policy.mbt`）：有序规则集 first-match 策略审计——`Rule` / `PolicyAction` / `parse_rules` / `shadow_of` / `is_dead_rule` / `owned_by` / `policy_effective` / `policy_allowed` / `policy_denied` / `policy_conflicts` / `rule_impact` / `policy_diagnose`。这是现有同类库（ipset / moonip / bobzhang ipaddr）均未提供的一层能力。
- 新增：规则文件解析兼容 ipset CLI 行协议（每行一个 CIDR、逗号分隔、`#` 注释），现有 ipset 规则清单可直接读入并升级为有序策略，建立复用与扩展关系。
- 新增 CLI：`policy <v4|v6> <rule;rule;..>` 与 `cases`（两个可复现的安全组审计案例）。
- 新增：`DIFFERENTIATION.md`，逐项能力对照、真实案例、生态价值与复用关系说明，回应初审驳回意见。
- 验证：21/21 单元测试；新增 300 组有序规则策略差分（含 IPv6、混合族、遮蔽与冲突）与独立 Python first-match 引擎对拍，零分歧；累计 3329 组差分一致。
- 定位调整：从「CIDR 集合代数库」扩展为「CIDR 集合代数与有序网络策略分析库」。

## [0.2.0] - 2026-12-05

- 修复：IPv4-mapped IPv6 地址改为混合记法输出（`::ffff:192.0.2.1`），与 CPython `ipaddress` 及 RFC 4291 一致。
- 修复：`parse_prefix` 接受任意前导零，与 CPython 对 `::/00128` 的解析一致；长数字有溢出保护。
- 修复：CIDR 切分遇到以 `U128::max()` 结尾的区间时不再回绕成零导致死循环；IPv6 补集现在可正常输出。
- 修复：`u128_shl` / `u128_shr` 对移位量做 0..127 钳制，避免动态移位的未定义行为。
- 修复：空集关系判定（`[]` vs `[]` 为 Equal，空集是任意集合的 Subset）。
- 改进：CLI 新增 `size` / `complement` 子命令；非法 CIDR 集合改为友好报错，不再抛栈回溯。
- 验证：17/17 单元测试；累计 3029 组与 Python `ipaddress` 差分全部一致。
- CLI：`-` 可作为空集记号，用于集合关系与空集运算验证。

## [0.1.0] - 2026-12-05

- 初始版本：IPv4/IPv6 严格解析、U128 统一表示、RFC 5952 规范化渲染。
- CIDR 严格解析（主机位校验）、包含/重叠/子集判定、地址数统计。
- CIDR 集合代数：并/交/差/补、规范化聚合、可满足性判定。
- CLI：parse / cidr / check / union / inter / diff / summary / diagnose / demo。
- 验证：15/15 单元测试；与 Python `ipaddress` 差分 1573 组全部一致。
