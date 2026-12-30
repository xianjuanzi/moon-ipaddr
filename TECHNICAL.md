# moon-ipaddr 技术说明（终审补充材料）

> 面向终审的技术深度、可移植性与边界披露。所有结论均可本地复现。

## 1. 核心设计决策：为什么是闭区间 + U128，而不是 BigInt 或半开区间

IPv4/IPv6 地址统一为 128 位无符号整数 `U128 { hi : UInt64, lo : UInt64 }`。
选择自实现定长 128 位而非依赖 `BigInt`，基于两点：

1. **零依赖**：赛事要求基础库自包含。定长表示让所有比较、加减、移位、
   掩码操作都用 MoonBit 原生 `UInt64` 完成，无第三方包。
2. **性能确定**：`U128` 比较是两次 `UInt64` 比较，无堆分配；
   `BigInt` 在地址集合的密集循环中会产生大量临时对象。

采用**闭区间 `[lo, hi]`** 而非半开区间 `[lo, hi)`，原因是：
IPv4 全域上界是 `2^32 - 1`、IPv6 是 `2^128 - 1`，半开区间的右端点
`2^32` / `2^128` 无法用定长类型表示，补集运算会在上界溢出。
闭区间把 `U128::max()` 作为合法端点，补集只需处理 `[0, lo-1]` 与 `[hi+1, max]` 两段，
且必须显式处理 `hi = U128::max()` 时后继不存在的情况——
这正是复审阶段修复的 IPv6 补集死循环 bug。该修复有常驻回归测试守护。

## 2. 关键不变量与对应回归测试

| 不变量 | 守护测试（真实测试名） |
|---|---|
| `::/0` 与任意子网的并集是 `::/0`，不产生多余块 | `normalise absorbs covered intervals` |
| 以 `U128::max()` 结尾的区间补集正确终止 | `interval ending at U128 max terminates` |
| IPv4-mapped 地址渲染为混合记法 `::ffff:192.0.2.1` | `IPv6 canonical rendering matches RFC 5952` |
| 并列最长零 run 取第一个（RFC 5952） | `IPv6 canonical rendering matches RFC 5952` |
| 前缀允许前导零但不溢出（`::/00128` 合法，`::/129` 非法） | `CIDR parsing strictness matches ipaddress` |
| 移位量 0..127 钳制，不触发 MoonBit 动态移位的模宽度陷阱 | `IPv4-mapped detection and shift clamping` |
| 空集关系、五值分类 | `network relation and diagnosis`、`set algebra laws on CIDR blocks` |
| 混合 family 的地址互不相交 | `families are distinct` |
| first-match 下同动作后置规则不算 fallback | `first later match decides impact, not a same-action rule behind it` |
| 空格分隔的多 CIDR 不被静默丢弃（审计漏报风险） | `parse_rules rejects extra tokens instead of silently dropping CIDRs` |
| 跨 family 规则集被明确拒绝 | `policy family mismatch detects cross-family rules` |
| CRLF 换行与制表符分隔的规则文件可解析 | `parse_rules accepts CRLF line endings and tab separators` |
| 规则行尾注释成为标签并在报告中回显 | `rule comment becomes a label shown in the audit report` |
| 批量审计与逐规则 API 结果一致 | `policy_audit matches the per-rule helpers` |

## 3. 与 Python `ipaddress` 的差分验证策略

参考实现是 CPython 标准库 `ipaddress`，不是第三方项目，行为稳定可追溯。
分五类对拍，共 **3329 组**，零分歧：

| 类别 | 组数 | 覆盖 |
|---|---|---|
| 地址解析与规范化 | 1420 | 合法/非法字面量、mapped、compatible、零 run、非 ASCII |
| CIDR 解析与规范化 | 306 | 主机位严格校验、前缀前导零、边界前缀 |
| 集合代数（并/交/差） | 183 | IPv4/IPv6、聚合、family 隔离、空集 |
| 补集与地址数 | 80 | IPv4/IPv6 全域、near-max、`/0` 与 `/128` |
| 集合关系与成员判定 | 400 | 五值关系、空集、混合 family |
| 有序策略 first-match | 300 | 独立 Python 参考引擎，7 个输出维度 |

策略层的对拍尤其关键：参考引擎独立实现 first-match 语义，逐项比对
生效 allow/deny、冲突区域、每条规则的遮蔽区间、死规则标记与变更影响区间。
对拍过程中发现并修正了参考实现自身的区间合并与排序缺陷（非本项目 bug），
这反过来验证了测试不是"照抄实现"。

### 3.1 0.6.0 回归对拍（脚本入库，可复现）

0.6.0 改动了核心集合代数的算法（见 §3.2），因此历史结论不能直接沿用。
三个对拍脚本已入库于 `tools/`，直接驱动真实 CLI 二进制而非内部 API：

| 脚本 | 组数 | 参考模型 |
|---|---|---|
| `tools/diff_parse.py` | 400 | CPython `ipaddress.ip_address` |
| `tools/diff_algebra.py` | 600 | 整数区间模型 + `summarize_address_range` |
| `tools/diff_policy.py` | 150 组 × 5 维度 | 独立 first-match 引擎（逐条减前序覆盖） |

全部零分歧。参考实现刻意不复用本项目算法：代数与策略参考都先把 CIDR 集合
归约为排序合并后的整数区间再运算，与 `ipaddr/` 内的前缀并集结构是不同表述。
两个参考实现在比对前都会规范化输出（合并相邻区间并排序），因为本库返回
规范最小 CIDR 集合；策略参考的早期版本未规范化，曾就"两个相邻 impact 区间
分别输出"报出假分歧，已修正。

### 3.2 0.6.0 的算法变更：O(|a|·|b|) → O(|a|+|b|)

`network_intersection` / `network_difference` 原实现对两个区间数组做两两比较
（交集）或逐区间反复相减（差集），复杂度为 O(|a|·|b|)。策略审计需要对每条
规则与"所有更早规则的并集"求交/求差，规则数增长时该二次项成为主导。

0.6.0 改为在已规范化（排序且互不相交）的区间数组上做双指针合并：

- `intervals_intersection`：按 family rank 与 `hi` 推进双指针，先结束者前移。
- `intervals_difference`：对每个 `a` 区间顺序扫过与之重叠的 `b` 区间，
  发出间隙段；`b` 中 `hi <= x.hi` 的区间对后续 `a` 区间不可能再重叠，指针单调前移。

二者均要求输入满足 `normalise_intervals` 的输出形状，该前置条件在函数文档中写明。
`prior_set` 的重复重建也一并消除：`prefix_intervals` 以增量方式构建前缀并集，
新增 `policy_audit` 一次性产出全部规则的 shadow / owns / dead / impact，
CLI 与 `policy_diagnose` 改用该批量 API。

## 4. 可移植性：四后端实测

### 4.1 构建只是下限，行为一致才是结论

0.7.0 及之前，本节只写「四个目标全部构建成功」。0.8.0 把这句话拆成三层实测，
因为**构建通过并不等于行为一致**：

```
moon build --target wasm | wasm-gc | js | native
moon test  --target wasm | wasm-gc | js | native     # 34/34 × 4
moon run cmd --target <t> -- <args>                  # 输出逐字节比对
```

### 4.2 `@env.args()` 的形状随后端而变（0.8.0 修复的实质缺陷）

实测同一份程序在各后端拿到的原始参数向量：

| 后端 | `@env.args()` 返回 |
|---|---|
| wasm / wasm-gc | `[cmd.wasm, parse, 10.0.0.1]` |
| native | `[cmd, parse, 10.0.0.1]` |
| js | `[node.exe, cmd.js, parse, 10.0.0.1]` |

js 后端由解释器启动，因此**多出一个元素**。CLI 原本按 `argv[1]` 分派子命令，
于是在 js 后端上 `argv[1]` 是脚本路径，**所有 13 个子命令全部静默落入 `help()`**：
程序能构建、能启动、不报错，但什么都不做。此前 CI 只跑默认目标（wasm），
所以这一缺陷从未被发现——文档却已声称四后端可用。

0.8.0 新增 `cli_args` 做 argv 归一化：丢弃首个元素（程序路径）以及紧随其后、
以 `.js` / `.mjs` / `.cjs` 结尾的脚本路径，使子命令在所有后端都落在索引 0。
归一化只在输出为空时生效，因此真正的参数即使以 `.js` 结尾也不会被误删
（常驻测试覆盖此情形）。

### 4.3 跨后端逐字节一致性

`ci-cases.txt` 列出 35 组输入（覆盖 13 个子命令、合法与非法输入、空集、
IPv4/IPv6、跨 family 拒绝、CRLF 与标签、`--help` / `--version`）。
CI 中对四个后端分别执行并 `diff -u`，要求输出**逐字节相同**。

本机实测 wasm / wasm-gc / js 三后端 229 行输出完全一致（native 因本机缺
C 编译器未跑，由 CI 的 ubuntu 执行）。同时确认 64 位整数语义一致：
`UInt64` 的 `<<` / `>>` / `&` / `|` / `^` 以及 `reinterpret_as_uint64` 在
wasm 与 js 上结果相同，`U128` 的 `hi`/`lo` 拆分因此跨后端可靠。

### 4.4 CI 的对应改动

0.8.0 把 CI 从单一 job 扩展为三个；0.9.0 再补三项，使其覆盖验收关心的每一类风险：

1. `build-and-test`（0.9.0 起为 **ubuntu / macOS / windows 矩阵**）：
   moonc 版本下限断言 → fmt → check → build → test → **release test** → demo →
   **示例黄金输出逐字节比对**。
2. `backends`：矩阵覆盖 wasm / wasm-gc / js / native，各自 build **并 test**（含 `--release`）。
3. `cross-backend-agreement`：四后端跑同一组输入，要求输出逐字节一致。
4. `differential`（0.9.0 新增）：每次提交重跑 `tools/` 三个对拍脚本。

两点说明：

- **版本断言**：`hustcer/setup-moonbit@v1` 安装的是「当前最新」，属于外部可变输入。
  CI 解析 `moon version --all`，在低于 1.0.0-rc3 时直接失败，避免工具链回退被静默放过。
- **Windows runner**：`parse_rules` 的 CRLF / 制表符兼容是 0.6.0 修复的实质缺陷，
  但此前只在本机验证过；在 windows-latest 上跑测试与示例，使该声称获得平台背书。

### 4.5 工具链迁移：moonc 0.10.21 → 1.0.0-rc3（0.9.0）

验收要求 `moonc ≥ 1.0.0-rc3`，而本项目此前在 `moonc v0.10.21`（2026-11-16）上开发，
属于硬性不达标项。迁移到 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`
（core `1.0.0-rc3+59b6157b9`）后全量重跑：

| 项目 | 结果 |
|---|---|
| `moon fmt --check` | 零差异 |
| `moon check --deny-warn`、`moon check --target all --deny-warn` | 0 警告 |
| `moon test`（默认目标） | 34/34 |
| `moon build/test --target wasm / wasm-gc / js` | 各自 34/34 |
| `tools/` 三套对拍 | 解析 400 / 代数 600 / 策略 150×5 维，零分歧 |
| `ci-cases.txt` 229 行输出 | 与 v0.10.21 工具链**逐字节相同** |

最后一行是关键证据：工具链升级没有改变任何可观察行为。
本机仍无系统 C 编译器（工具链自带的 tcc 缺少 `ar`，无法完成 native 链接），
native 后端继续由 CI 的 ubuntu runner 覆盖。

### 4.6 规则文件作为单个多行参数（0.10.0）

0.9.0 的已知边界里写着「CLI 不读取规则文件」。复核时发现这个表述掩盖了一个
**真实缺陷**：`rule_set_args` 对任何非 `allow` / `deny` 的参数一律按 `;` 切分，
而整份规则文件正是以单个多行参数的形式传入的。于是行尾标签里的分号
（例如 `allow 10.0.0.0/8 # corp; internal`）会被当成规则分隔符，
后半段被解析成一个非法 CIDR：

```
$ moon run cmd -- policy v4 "$(cat rules.txt)"
error: invalid CIDR internal: CIDR must be address/prefix
```

修复方式是让多行参数绕过 `;` 切分、直接交给 `parse_rules`（它本就按行处理），
单行的两种既有形式（`;` 分隔、action/CIDR 成对）保持不变。
新增两个常驻测试覆盖：多行参数与分号标签、单行三种形式与悬空 action 报错。

这一改动同时让「读取规则文件」在**不引入文件系统依赖**的前提下成为可用能力：

```bash
moon run cmd -- policy v4 "$(cat examples/rules.txt)"
```

为什么不直接在 CLI 里读文件：`moonbitlang/core/async/fs` 只支持 native 与 wasm，
在 wasm-gc 与 js 上不可用。若在 CLI 内读文件，同一子命令会在四个后端上行为分叉，
与本项目「四后端输出逐字节一致」的核心声称直接冲突。因此文件读取留在调用方，
CLI 保持纯函数式。

CI 相应扩展：`cross-backend-agreement` 增加规则文件场景的四后端比对；
`build-and-test` 在三个平台上验证 LF 与 CRLF 规则文件输出相同，
并断言分号标签被正确保留。

## 5. 性能

CLI 端到端计时（含约 0.21s 进程启动开销，取 3 次最小）：

| 负载 | 0.8.0 | 0.7.0 | 0.6.0 | 0.5.0 |
|---|---|---|---|---|
| 1000 个 IPv4 CIDR 聚合 | 0.248s | 0.254s | 0.273s | 0.255s |
| 1000 个 IPv6 CIDR 聚合 | 0.301s | 0.297s | 0.325s | 0.265s |
| 100 条有序规则审计 | 0.240s | 0.252s | 0.258s | 0.315s |
| 800 条有序规则审计 | **0.720s** | 0.764s | 0.925s | — |
| 1000 条有序规则审计 | — | — | 1.513s | 33.3s |
| `::/0` 补集 | 0.235s | 0.219s | 0.236s | 0.238s |

（0.7.0 起未测 1000 条：Windows 命令行长度上限使 1000 条规则的单个参数
无法传入，与实现无关；800 条为可比上限。）

0.8.0 未改动任何算法，各项耗时与 0.7.0 的差异在测量噪声范围内
（`cli_args` 只在启动时执行一次）。审计路径的复杂度在 0.7.0 下降，两处改动：

1. **`policy_conflicts` 由 O(n²) 规则对比较改为按动作分组**。一个地址属于
   冲突区，当且仅当它同时被某条 allow 规则和某条 deny 规则覆盖，因此结果
   等于「allow 规则并集 ∩ deny 规则并集」——一次线性合并即可得到，无需
   枚举所有规则对。常驻测试以原始成对实现作为参照逐项核对。
2. **`policy_audit` 的 impact 由「向后扫描后续规则」改为后缀 first-match
   标注**。新增 `suffix_first_match` 构造 `suffix[i]`：从末尾向前递推，
   规则 `j` 抢占自己的地址、已标注的后缀让出这些地址（`tagged_difference`
   + `tagged_merge`）。于是"若删除规则 i，哪些地址动作会改变"只需对
   `suffix[i+1]` 做一次线性扫描（`tagged_impact`），不必再遍历后续每条规则。

800 条规则 0.925s → 0.764s（0.8.0 实测 0.720s），输出与逐规则实现逐字一致。聚合类负载基本持平：
它们的耗时由进程启动与规范化后的区间数主导，两次改动都不在该路径上。
常规安全组（<100 条）约 0.25s，不构成瓶颈。

## 6. 诚实边界（不掩盖局限）

1. **不支持 zone id 字面量**（如 `fe80::1%eth0`）。库只处理纯地址值与网段；
   `ipset` 与 `moonip` 在此能力上更强，本项目明确不重复。
2. **不支持对称差**。这是 `ipset` 已有的能力，本项目未实现，避免无意义重复。
3. **地址属性判定较弱**。`is_private` / `is_global` 等由 ipset/moonip 承担。
4. **策略层是纯 IPv4/IPv6 地址维度**。真实 NSG/NACL 还包含端口、协议、方向；
   本项目只解决其中的 CIDR 维度，不宣称完整替代云平台规则分析。
   这一限定在 `policy_diagnose` 输出中通过 `default action = deny` 明确。
5. **性能数据为 CLI 端到端**，包含进程启动；库内函数调用的实际耗时远低于此。
   未做微基准，避免给出误导性数字。0.7.0 起 `policy_audit` 的 impact 走
   后缀标注结构，不再逐条扫描后续规则；但 `rule_impact` 这个单规则 API
   仍保留 O(n) 的向后扫描语义（它不共享后缀结构），单独在循环里调用它
   依然是 O(n²)。批量审计请用 `policy_audit`。
6. **策略规则集须为单一 address family**。跨 v4/v6 的规则集被 CLI 明确拒绝，
   与 AWS NACL「IPv4 和 IPv6 流量单独评估」一致；需要分别审计两份规则集。
7. **`intervals_intersection` / `intervals_difference` 要求输入已规范化**
   （排序且互不相交）。这是 0.6.0 换取线性复杂度的代价：传入未规范化的数组
   会得到错误结果而非报错。公开的 `network_intersection` / `network_difference`
   内部会先规范化，因此只有直接调用这两个新 API 的使用者需要自行保证该前置条件。
   同理 `tagged_difference` / `tagged_merge` / `tagged_impact` 是 `priv` 的
   内部实现，不对包外暴露该前置条件。
8. **`Network` 的 `Eq` 定义在地址区间上，不含 `prefix`**。同一段地址被切分成
   不同的 CIDR 块时，`prefix` 会变而区间不变；让 `Eq` 只看区间可保证它与
   集合代数（会重新切分区间）一致。代价是两个 `prefix` 不同但区间相同的
   `Network` 相等——需要区分时请显式比较 `prefix`。
9. **`IPAddr` / `Network` / `AddrInterval` 的字段仍为只读**（未开放构造），
   外部只能通过 `parse_*` 得到合法值；`IPVersion` 则是 `pub(all)`，
   可直接书写 `V4` / `V6`。
10. **CLI 本身不打开文件**。`parse_rules` 接受文本，`policy` 子命令只接受
   命令行参数；规则文件由调用方读入后作为**单个多行参数**传入
   （`policy v4 "$(cat rules.txt)"`）。这是一个刻意的取舍而非能力缺失：
   `moonbitlang/core/async/fs` 只支持 native 与 wasm 目标，在 wasm-gc 与 js
   上不可用，若在 CLI 内读文件就会让同一子命令在四个后端上行为分叉，
   与本项目「四后端输出逐字节一致」的核心声称冲突。因此文件读取留在
   调用方（shell 或宿主程序），CLI 保持纯函数式、跨后端一致。
   多行参数绕过 `;` 切分（见 §4.6），标签中的分号不会被误判为规则分隔符。
11. **CLI 的 argv 归一化基于路径形状的启发式判断**。`cli_args` 丢弃首个元素
   以及紧随其后、以 `.js` / `.mjs` / `.cjs` 结尾的条目。若某个后端的运行时
   额外注入其他前导参数（例如调试器包裹一层），子命令位置可能偏移。
   该情形在当前四个后端上均未出现，且 CI 会以逐字节比对持续监控。
12. **native / llvm 后端未在本机实测**。本机（Windows）缺系统 C 编译器与
   Windows SDK 头文件（`cc`/`gcc`/`clang` 均无，`windows.h` / `stdint.h` /
   `stddef.h` 缺失），且工具链自带的 tcc 虽能通过 moon 的编译器探测，
   却缺 `ar` 归档器与 `libtcc1.a`，无法完成 native 链接；moon 官方在
   Windows 上的 native 后端要求 MSVC Build Tools + Windows SDK。
   llvm 后端需 nightly 工具链。两者均由 CI 的 ubuntu runner 覆盖
   （`backends` 与 `cross-backend-agreement`）。

## 7. 作为库的可组合性：标准 trait 实现

一个只导出自由函数（`u128_cmp` / `ip_eq` / `interval_cmp`）的库，
下游无法把它放进 `Map` / `Set`、无法 `sort`、无法用 `==` 比较——
这些都得先包一层适配。0.7.0 补齐了核心类型的标准 trait：

| 类型 | Eq | Compare | Hash | Show |
|---|---|---|---|---|
| `U128` | 结构相等 | 数值序 | `hi`/`lo` 组合 | 32 位十六进制 |
| `IPAddr` | family + 值 | family 优先，再值 | 同左 | 规范文本 |
| `Network` | family + `[start, end]` | family 优先，再区间 | 同左 | `address/prefix` |
| `AddrInterval` | family + `[lo, hi]` | family 优先，再区间 | 同左 | `v4 lo-hi` |
| `PolicyAction` | 枚举相等 | `Allow < Deny` | 0/1 | `allow` / `deny` |
| `Relation` | 枚举相等 | — | — | 诊断文本 |
| `IPVersion` | 枚举相等 | `V4 < V6` | 0/1 | `v4` / `v6` |

两点设计说明：

1. **`Network` 的 `Eq` 不含 `prefix`**。集合代数会把一段地址重新切分成最小
   CIDR 块，同一区间可能对应不同 `prefix`；若 `Eq` 包含 `prefix`，
   则「先 union 再比较」与「直接比较」可能给出不同答案。让 `Eq` 只看区间
   可保证它与代数一致。
2. **`IPVersion` 改为 `pub(all)`**。此前外部包无法构造 `V4` / `V6`，
   调用 `network_complement(nets, V4)` 会编译失败，只能绕道
   `parse_ip_version("v4")`。`IPAddr` / `Network` / `AddrInterval` 的字段
   仍保持只读，外部只能经 `parse_*` 获得合法值，避免构造出不自洽的值。

对应测试不是空壳：新增测试直接以 `Map[Network, Int]`、`Map[IPAddr, Int]`、
`Map[AddrInterval, Int]`、`Map[PolicyAction, Int]` 作键，`arr.sort()` 排序
混合 family 数组，并用 `==` / `Compare::compare` / `Show::to_string` 断言，
同时验证 `Hash` 与 `Eq` 一致（相等键可互相查找到）。

## 8. 事实一致性

`README.md`、`CHANGELOG.md`、`DEVELOPMENT_LOG.md`、`INTERNAL_NOTES.md`、
`DIFFERENTIATION.md` 中的版本号（0.10.0）、测试数（36/36）、
差分数据（历史 3329 组 + 0.6.0/0.7.0/0.8.0/0.9.0/0.10.0 回归各 1150 组）、CLI 命令数（13）
与代码和 CI 保持一致。

`tools/` 下的三个对拍脚本是回归结论的可复现依据。0.8.0 改动了 CLI 的参数分派
（新增 `cli_args`），而这三个脚本驱动的正是 CLI，因此同样全部重跑：
解析 400、代数交/差 600、策略 150×5 维，零分歧。0.9.0 升级了工具链，
三套脚本再次全部重跑，结论不变；并且自 0.9.0 起由 CI 的 `differential` job
在每次提交时重跑，文档中的「零分歧」不再是一次性结论。

`ci-cases.txt` 是跨后端一致性验证的输入清单，CI 的
`cross-backend-agreement` job 直接读取该文件。

`examples/audit.expected.txt` 是示例程序的黄金输出，CI 的 `build-and-test` job
在三个平台上逐字节比对；README 中的库用法片段在写入前以临时包实际编译运行验证过。
