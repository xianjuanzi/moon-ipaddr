# moon-ipaddr 与同类 MoonBit 库的能力对照与生态价值

> 针对 2026-12-07 初审驳回意见的补充材料（v0.3.1 / 强化版）。
> 驳回意见：主要能力已由近期维护的同类 MoonBit 库提供，未建立实质差异或复用、扩展关系；
> 要求补充能力对照、实际使用案例与新增生态价值。

## 1. 结论先行

初审意见成立：如果本项目只做「地址解析 + CIDR 基础集合运算」，确实与现有库重复。

复审的处理不是修改措辞，而是**补上一整层现有库都没有的能力**：
**有序规则集的 first-match 策略语义**（`ipaddr/policy.mbt`，v0.3.0 新增）。

这层能力不是人为构造的演示功能：Microsoft Azure 的网络安全组（NSG）与 Amazon Web Services
的网络 ACL（NACL）都把 first-match 作为核心规则语义，并且两家官方文档都明确警告
「拒绝规则写在宽泛允许规则之后会永久失效」这一真实生产缺陷。本项目能在 CIDR 层面
精确检出这类缺陷，无需逐地址枚举（IPv6 全域同样可处理）。

同时**建立复用关系**：策略层的规则文件解析采用与 `tc-adventureking/ipset` CLI 完全相同的行协议，
现有 ipset 规则文件无需转换即可读入，并在其上叠加 allow/deny 顺序语义。
即本项目不替换、不贬低现有库，而是作为它们的**上层策略分析扩展**存在。

## 2. 同类库调研（2026-12-07 mooncakes.io 实测）

| 库 | 版本 | 最近更新 | 定位 | 与本项目关系 |
|---|---|---|---|---|
| `bobzhang/ipaddr` | 0.1.2 | 2 个月前 | OCaml ipaddr 移植；地址/MAC 表示、解析、格式化、比较 | 只做单地址表示，无 CIDR 集合运算 |
| `lzh123411/mooncidr` | 0.1.0 | 3 个月前 | 地址解析、CIDR 匹配、网段工具 | 单个 CIDR 匹配，无集合代数 |
| `tc-adventureking/ipset` | 0.3.3 | 20 天前 | 地址/网络/接口/集合；并交差对称差、成员与子集、最小 CIDR 覆盖；四后端 | **最接近**；覆盖无序集合代数 |
| `moonbitstack/moonip` | 0.2.2 | 2 天前 | Addr/Prefix/AddrPort；summarize/collapse/exclude、关系判定、地址分类 | 覆盖单前缀与块汇总，无有序规则语义 |

## 3. 逐项能力对照

图例：✓ 提供；— 未见公开 API；`*` 部分提供。

| 能力 | moon-ipaddr 0.3.0 | ipset 0.3.3 | moonip 0.2.2 | bobzhang/ipaddr |
|---|---|---|---|---|
| IPv4/IPv6 严格解析 | ✓ | ✓ | ✓ | ✓ |
| RFC 5952 规范化输出 | ✓ | ✓ | ✓ | ✓ |
| IPv4-mapped 混合记法 | ✓ | ✓ | ✓ | — |
| CIDR 主机位严格校验 | ✓ | ✓ | ✓ | * |
| 并 / 交 / 差 | ✓ | ✓ | * | — |
| 最小 CIDR 覆盖 / 聚合 | ✓ | ✓ | ✓（summarize/collapse） | — |
| 对称差 | — | ✓ | — | — |
| 整族补集 complement（IPv4 / IPv6 全域） | ✓ | — | — | — |
| 两集合五值关系分类（Disjoint/Subset/Superset/Equal/Partial） | ✓ | — | — | — |
| 关系文本诊断报告 | ✓ | — | — | — |
| **有序规则 first-match 语义** | **✓** | — | — | — |
| **死规则 / 完全遮蔽检测** | **✓** | — | — | — |
| **部分遮蔽区间计算** | **✓** | — | — | — |
| **allow/deny 冲突区域定位** | **✓** | — | — | — |
| **最终生效 allow / deny 集合** | **✓** | — | — | — |
| **单条规则的变更影响区间** | **✓** | — | — | — |
| **ipset 行协议规则文件读入** | **✓** | 自身输出 | — | — |
| 地址属性（is_private 等） | — | ✓ | ✓ | — |
| zone id / 6to4 / Teredo | — | ✓ | ✓ | — |
| BigInt 地址数 | ✓（文本值） | ✓ | * | — |
| 多后端 wasm/wasm-gc/js/native | ✓（四后端 build + test + 输出逐字节比对，CI 强制） | ✓ | 未声明 | 未声明 |

**判定**：解析与基础集合运算确实重叠，已如实标注。
差异集中在两个现有库均未提供的能力簇：**整族补集 + 集合关系诊断**，以及**有序策略语义**。

## 4. 为什么"有序策略语义"是实质差异，而不是换名词

### 4.1 集合运算与规则语义是两个不同的数学对象

`union/intersection/difference` 的输入是无序集合，结果只由成员关系决定。
first-match 规则是有序序列，同一组规则换序会得到不同的生效集合。
现有库的数据模型里没有"顺序"和"动作"这两个维度，无法通过参数调节获得。

### 4.2 现有实现明确划清了这条边界

`tc-adventureking/ipset` 文档原文：

> 「该 CLI 比较地址集合，**不解释防火墙规则顺序**。文件与 JSONL 协议。」

`moonbitstack/moonip` 的 `Prefix::exclude` 是单块差集，`summarize/collapse` 是块汇总，
均无规则顺序与动作概念。

### 4.3 需求真实性：两大云平台的官方文档一致确认这是核心语义与真实缺陷

这不是本项目自行定义的需求。Microsoft 与 Amazon 的官方文档都把 first-match 作为
网络规则的基础语义，并明确警告规则顺序错误会导致拒绝规则永久失效：

- **Microsoft Azure 网络安全组概述**（<https://learn.microsoft.com/zh-cn/azure/virtual-network/network-security-groups-overview>）：
  > 「规则按优先级顺序处理，优先处理较小的数字，因为较小的数字具有较高的优先级。
  > **一旦流量与某个规则匹配，处理即会停止。** 因此，不会处理具有与优先级较高的规则
  > 具有相同属性的任何优先级较低（较高数字）的规则。」

  Azure 官方培训文档（<https://learn.microsoft.com/zh-cn/training/modules/segment-isolate-workloads-network-security-controls/3-control-traffic-network-security-groups>）进一步指出：
  > 「优先级很重要，因为 Azure 按从最低到最高优先级数字的顺序评估规则。
  > **优先级为 100 的拒绝规则会在 Azure 评估优先级为 200 的允许规则之前阻止流量。**
  > 这意味着您应保留 100–200 的优先级范围用于执行强制性安全边界的关键拒绝规则。」
  > 「验证规则优先级顺序：**确保在冲突允许规则之前执行拒绝规则**。」

- **Amazon Web Services 网络 ACL 规则**（<https://docs.aws.amazon.com/zh_cn/vpc/latest/userguide/nacl-rules.html>）：
  > 「规则编号。规则评估从编号最低的规则起开始进行。**只要有一条规则与流量匹配，
  > 即应用该规则，并忽略与之冲突的任意更大编号的规则。**」
  > 「在您必须开放一系列端口、同时在此部分端口内您想拒绝部分端口，您可能希望添加一项拒绝规则。
  > **请务必确保拒绝规则的给定数量要小于允许更大范围端口流量的规则的数量。**」

两家文档的警告与本项目 `cases` 检出的缺陷完全对应：一条写在宽泛 allow 之后的 deny 规则
**永远不会命中**。本项目把这条运维经验变成了 CIDR 层面的可计算结论。

### 4.4 它是库能力，不是 CLI 演示脚本

`ipaddr/policy.mbt` 提供 3 个公开类型（`PolicyAction`、`Rule`、`EffectiveRule`）和 13 个公开函数
（`parse_rules`、`shadow_of`、`is_dead_rule`、`owned_by`、`policy_effective`、`policy_allowed`、
`policy_denied`、`policy_conflicts`、`rule_impact`、`policy_diagnose` 等）。
调用方可在 MoonBit 程序中直接组合这些 API 构建自己的审计工具；`policy`/`cases` CLI 只是示例前端。

## 5. 实际使用案例（可复现）

命令：`moon run cmd -- cases`

### 案例 1：安全组中的遮蔽 deny 规则

输入规则（自上而下）：

```
allow 10.0.0.0/8
deny  10.1.0.0/16          # 意图封禁该子网，但永远不会命中
allow 192.168.0.0/24
deny  192.168.0.128/25     # 同样被前一条 allow 遮蔽
deny  172.16.0.0/12        # 有效
```

实际输出：

```
[1] deny 10.1.0.0/16          -> DEAD (fully shadowed)
[3] deny 192.168.0.128/25     -> DEAD (fully shadowed)
effective allow = 10.0.0.0/8, 192.168.0.0/24
effective deny  = 172.16.0.0/12
conflict zones = 10.1.0.0/16, 192.168.0.128/25
rule[1] shadowed = 10.1.0.0/16
rule[3] shadowed = 192.168.0.128/25
rule[0] impact   = 10.0.0.0/8
```

结论：两条 deny 规则是死规则；删除首条 allow 会使 `10.0.0.0/8` 的判定改变。
这类结论无法通过无序集合运算得出，因为规则集合中没有任何元素被"删除"——
改变的是**顺序决定的优先级**。

### 案例 2：冲突区域与死 allow

```
allow 203.0.113.0/24
deny  203.0.113.128/25
allow 203.0.113.128/26
```

输出显示 rule[1]、rule[2] 均为 DEAD，冲突区域为 `203.0.113.128/25`，
最终 allow 仅为 `203.0.113.0/24`。

### 案例 3：ipset 规则文件直接读入（复用关系的可执行证明）

ipset CLI 的行协议是「每行一个 IP/CIDR，支持空行、`#` 注释和标准输入 `-`」。
本项目的 `parse_rules` 接受完全相同的格式，无 action 前缀的行默认 allow。
因此现有 ipset 规则清单可直接作为输入，再叠加 allow/deny 前缀升级为有序策略：

```
moon run cmd -- policy v4 \
  "10.0.0.0/8; # ipset bare line, default allow
   deny 10.1.0.0/16"
```

无需格式转换。这条路径由单元测试
`parse_rules accepts ipset line protocol and allow/deny prefixes` 常驻守护。

## 6. 复用与扩展关系

- **数据互通**：`parse_rules` 接受 ipset CLI 的行协议——每行一个 IP/CIDR、
  `#` 注释、空行忽略。ipset 用户导出的规则清单可直接作为本库的输入。
- **能力互补**：解析、地址属性、zone id、6to4/Teredo 等由 ipset/moonip 承担更强；
  本项目不重复造这些能力，而是聚焦它们明确不做的有序策略层。
  文档与 README 均给出分工说明，避免生态内重复投入。
- **不捆绑、不侵入**：本项目零第三方依赖，不强制用户替换现有库；
  通过公共文本协议互通，用户可只在需要策略审计时引入。
- **可叠加**：策略层建立在自身的集合代数之上，但这些集合运算与 ipset 的 `IpSet`
  在语义上等价（均为 CIDR 并/交/差与规范化），因此未来可直接替换为 ipset 实现，
  本项目只保留策略语义层——这是设计上的明确分层，而非封闭自造。

## 7. 新增生态价值

1. 补齐 MoonBit 生态中**有序网络策略分析**的空白，使 MoonBit 能完成安全组/防火墙/NACL 规则审计这类任务。
2. 提供**精确区间级**结论（死规则、遮蔽区间、冲突区域、变更影响），而非布尔判定，可用于自动化整改。
3. 与最大同类库 ipset 形成**分层互补**关系而非重复竞争：ipset 做集合，本项目做集合之上的策略。
4. 需求由 Azure NSG 与 AWS NACL 官方文档背书，不是人造场景。
5. 全部结论有可复现差分验证：300 组有序规则集与独立 Python first-match 引擎对拍，零分歧。

## 8. 验证数据（复审新增）

- `moon fmt --check`、`moon check --deny-warn`、`moon build` 通过。
- `moon test` **34/34**（策略层测试含 11 个，覆盖 ipset 行协议、first-match、冲突区域、变更影响、多余 token 拒绝、跨 family 拒绝、CRLF/制表符解析、规则标签、批量审计一致性、冲突区分组实现等价性、后缀 impact 等价性；另有 5 组标准 trait 实现测试与 1 组 CLI argv 归一化测试）。
- 策略层差分：300 组随机有序规则集（含 IPv6、混合地址族、allow/deny 交叉、遮蔽与冲突），
  对拍维度为生效 allow/deny、冲突区域、每条规则的遮蔽区间、死规则标记、变更影响区间，
  **300/300 一致**。
- 原有集合代数差分 3029 组保持不变，累计 **3329 组**零分歧。
- 0.6.0 因改动核心集合代数算法，重跑对拍并**将脚本入库于 `tools/`**（可复现）：
  地址解析 400 组、集合代数交/差 600 组、有序策略 150 组 × 5 维度，零分歧。
- 0.7.0 因改动策略层算法（`policy_conflicts` 分组求交、`policy_audit` 后缀标注），
  再次重跑上述三个脚本，同样零分歧。
- 0.8.0 因改动 CLI 参数分派（新增 `cli_args`），而这三个脚本驱动的正是 CLI，
  第三次全部重跑，同样零分歧。
- 0.9.0 因升级工具链至 `moonc v1.0.0-rc3`（验收要求 `moonc ≥ 1.0.0-rc3`），
  第四次全部重跑，同样零分歧；且 `ci-cases.txt` 的 229 行输出在新旧工具链上
  **逐字节相同**，说明迁移未改变任何可观察行为。自 0.9.0 起这三个脚本由 CI 的
  `differential` job 在每次提交时重跑。
- **常驻下游示例**：`examples/audit` 是只依赖公开 API 的可执行包，
  覆盖策略审计、集合代数、规范化渲染与 trait 可组合性，
  输出由 `examples/audit.expected.txt` 固化并由 CI 在三个平台上逐字节比对。
- **下游可用性探针**：写一个只依赖公开 API 的外部包，实测发现核心类型此前
  完全没有标准 trait 实现（`net1 == net2` 编译失败、无法作 `Map` 键、无法 `sort`），
  且 `IPVersion` 非 `pub(all)` 导致 `network_complement(nets, V4)` 不可用。
  两项均已修复，并新增测试直接以 `Map[Network, Int]` / `Map[IPAddr, Int]` 作键、
  `arr.sort()` 排序混合 family 数组，确保 trait 实现不是空壳。
- **四后端行为一致性（0.8.0）**：wasm / wasm-gc / js / native 各自 build **并 test**（34/34），并对 `ci-cases.txt` 的 35 组输入做逐字节输出比对，由 CI 的 `cross-backend-agreement` job 强制。此前只验证「构建通过」，实测因此发现 js 后端 CLI 完全失效（`@env.args()` 多返回一个元素，13 个子命令全部静默落入 `help()`）。同时实测确认 `UInt64` 移位与位运算在 wasm 与 js 上一致。
- 性能（CLI 端到端，含约 0.21s 进程启动开销）：1000 个 IPv4 CIDR 聚合 0.254s，
  1000 个 IPv6 CIDR 聚合 0.297s，100 条有序规则审计 0.252s，
  800 条有序规则审计 0.764s（0.6.0 为 0.925s，0.5.0 的 1000 条为 33.3s）。无指数退化。
