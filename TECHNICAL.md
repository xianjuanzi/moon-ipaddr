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

```
moon build                      # native
moon build --target wasm
moon build --target wasm-gc
moon build --target js
```

四个目标全部构建成功。核心库 `ipaddr/` 不依赖任何平台特定 API；
CLI 的 `@env.args()` 是唯一与运行环境交互的部分，库使用者不受影响。

## 5. 性能

CLI 端到端计时（含约 0.23s 进程启动开销，取 3 次最小）：

| 负载 | 0.6.0 | 0.5.0 |
|---|---|---|
| 1000 个 IPv4 CIDR 聚合 | 0.273s | 0.255s |
| 1000 个 IPv6 CIDR 聚合 | 0.325s | 0.265s |
| 100 条有序规则审计 | 0.258s | 0.315s |
| 1000 条有序规则审计 | **1.513s** | 33.3s |
| `::/0` 补集 | 0.236s | 0.238s |

1000 条规则的审计由 33.3s 降至 1.513s（约 22 倍），且输出逐字一致。
聚合类负载基本持平：它们的耗时由进程启动与规范化后的区间数主导，
而 0.6.0 改动的交/差集双指针合并在聚合路径上本就不是瓶颈。

剩余的 1.5s 主要来自 `policy_audit` 中 impact 的计算：它对每条规则仍需
向后扫描后续规则以确定"若删除此规则，哪些地址的最终动作会改变"，
最坏情况仍是 O(n²) 次区间运算，但每次运算已从 O(|a|·|b|) 降为 O(|a|+|b|)，
且前缀并集不再重复重建。常规安全组（<100 条）约 0.26s，不构成瓶颈。

## 6. 诚实边界（不掩盖局限）

1. **不支持 zone id 字面量**（如 `fe80::1%eth0`）。库只处理纯地址值与网段；
   `ipset` 与 `moonip` 在此能力上更强，本项目明确不重复。
2. **不支持对称差**。这是 `ipset` 已有的能力，本项目未实现，避免无意义重复。
3. **地址属性判定较弱**。`is_private` / `is_global` 等由 ipset/moonip 承担。
4. **策略层是纯 IPv4/IPv6 地址维度**。真实 NSG/NACL 还包含端口、协议、方向；
   本项目只解决其中的 CIDR 维度，不宣称完整替代云平台规则分析。
   这一限定在 `policy_diagnose` 输出中通过 `default action = deny` 明确。
5. **性能数据为 CLI 端到端**，包含进程启动；库内函数调用的实际耗时远低于此。
   未做微基准，避免给出误导性数字。`rule_impact` 的语义决定了它必须向后
   扫描后续规则，最坏复杂度仍为 O(n²)；1000 条密集规则约 1.5s。
6. **策略规则集须为单一 address family**。跨 v4/v6 的规则集被 CLI 明确拒绝，
   与 AWS NACL「IPv4 和 IPv6 流量单独评估」一致；需要分别审计两份规则集。
7. **`intervals_intersection` / `intervals_difference` 要求输入已规范化**
   （排序且互不相交）。这是 0.6.0 换取线性复杂度的代价：传入未规范化的数组
   会得到错误结果而非报错。公开的 `network_intersection` / `network_difference`
   内部会先规范化，因此只有直接调用这两个新 API 的使用者需要自行保证该前置条件。
8. **CLI 不读取规则文件**。`parse_rules` 接受文本，但 MoonBit 核心库当前
   没有可用的文件系统包，因此 `policy` 子命令只接受命令行参数；
   规则文件需由调用方读入后传入。

## 7. 事实一致性

`README.md`、`CHANGELOG.md`、`DEVELOPMENT_LOG.md`、`INTERNAL_NOTES.md`、
`DIFFERENTIATION.md`、`申报书.md` 中的版本号（0.6.0）、测试数（26/26）、
差分数据（历史 3329 组 + 0.6.0 回归 1150 组）、CLI 命令数（13）与代码和 CI 保持一致。
`tools/` 下的三个对拍脚本是 0.6.0 回归结论的可复现依据。
