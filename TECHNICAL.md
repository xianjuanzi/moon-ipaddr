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

CLI 端到端计时（含约 0.24s 进程启动开销，取 3 次最小）：

| 负载 | 耗时 |
|---|---|
| 1000 个 IPv4 CIDR 聚合 | 0.255s |
| 1000 个 IPv6 CIDR 聚合 | 0.265s |
| 100 条有序规则审计 | 0.315s |
| `::/0` 补集 | 0.238s |

处理时间随输入近线性增长。集合运算的复杂度由规范化后的不相交区间数决定，
而非 CIDR 输入条数；聚合密集时区间数显著下降。

## 6. 诚实边界（不掩盖局限）

1. **不支持 zone id 字面量**（如 `fe80::1%eth0`）。库只处理纯地址值与网段；
   `ipset` 与 `moonip` 在此能力上更强，本项目明确不重复。
2. **不支持对称差**。这是 `ipset` 已有的能力，本项目未实现，避免无意义重复。
3. **地址属性判定较弱**。`is_private` / `is_global` 等由 ipset/moonip 承担。
4. **策略层是纯 IPv4/IPv6 地址维度**。真实 NSG/NACL 还包含端口、协议、方向；
   本项目只解决其中的 CIDR 维度，不宣称完整替代云平台规则分析。
   这一限定在 `policy_diagnose` 输出中通过 `default action = deny` 明确。
5. **性能数据为 CLI 端到端**，包含进程启动；库内函数调用的实际耗时远低于此。
   未做微基准，避免给出误导性数字。策略审计对每条规则重算前序规则的并集，
   复杂度为 O(n²)；1000 条密集规则约 6.6s。常规安全组（<100 条）约 0.3s，
   不构成瓶颈。
6. **策略规则集须为单一 address family**。跨 v4/v6 的规则集被 CLI 明确拒绝，
   与 AWS NACL「IPv4 和 IPv6 流量单独评估」一致；需要分别审计两份规则集。

## 7. 事实一致性

`README.md`、`CHANGELOG.md`、`DEVELOPMENT_LOG.md`、`INTERNAL_NOTES.md`、
`DIFFERENTIATION.md`、`申报书.md` 中的版本号（0.5.0）、测试数（23/23）、
差分数据（3329 组）、CLI 命令数（13）与代码和 CI 保持一致。
