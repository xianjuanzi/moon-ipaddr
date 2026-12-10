# moon-ipaddr

> 2026 MoonBit 国产基础软件生态开源大赛 · 12 月赛季 · 新项目申报 · **报名初审已通过（2026-12-08）**

用 MoonBit 编写、零第三方依赖的 **IP 地址、CIDR 集合代数与有序网络策略分析库**。IPv4/IPv6 统一表示，提供严格解析、规范化渲染、并/交/差/补与聚合，以及现有同类库均未提供的一层能力：**有序 allow/deny 规则集的 first-match 审计**（死规则、遮蔽区间、冲突区域、生效集合、变更影响）。

## 与同类库的分工

MoonBit 生态已有 `tc-adventureking/ipset`、`moonbitstack/moonip`、`bobzhang/ipaddr` 等库，解析与基础集合运算确实重叠，本项目不重复造这部分。差异在两层：

1. **整族补集 + 集合关系诊断**：IPv4/IPv6 全域补集、五值关系分类、文本诊断报告，现有库未提供。
2. **有序策略语义**：现有库是**无序集合代数**（ipset 文档明确写「不解释防火墙规则顺序」）。本项目把规则顺序与动作纳入模型，能算出被遮蔽的死规则及其精确区间——这是云安全组/防火墙误配置审计的核心能力。

规则文件读取兼容 ipset 的行协议（每行一个 CIDR、`#` 注释、逗号分隔），现有 ipset 规则清单可直接读入并升级为有序策略，形成复用与扩展关系。完整逐项对照见 [DIFFERENTIATION.md](DIFFERENTIATION.md)；设计决策、四后端实测、性能与诚实边界见 [TECHNICAL.md](TECHNICAL.md)。

first-match 不是本项目自造的需求：Microsoft Azure NSG 与 AWS NACL 官方文档均明确「首个匹配规则生效、后续规则不再评估」，并警告拒绝规则写在宽泛允许规则之后会永久失效。本项目把这一运维经验变成 CIDR 层面可计算的结论。

## 核心能力

- **地址解析**：IPv4 严格点分十进制（拒绝前导零、越界、段数错误）；IPv6 支持 `::` 压缩、1–4 位十六进制组、尾部内嵌 IPv4。
- **统一表示**：128 位值 `U128`（两个 UInt64），IPv4 使用低 32 位，family 字段保证 IPv4 与 IPv4-mapped IPv6 不相等。
- **CIDR 严格解析**：主机位非零被拒绝（与 Python `ipaddress` 默认 `strict=True` 一致），前缀范围按 family 校验。
- **集合代数**：`network_union` / `network_intersection` / `network_difference` / `network_complement`，结果规范化为最小 CIDR 块集合。
- **规范化**：RFC 5952 IPv6 输出（最长零 run 压缩，并列取第一个）；IPv4-mapped 地址用混合记法 `::ffff:192.0.2.1`；CIDR 集合自动聚合。
- **判定**：`network_contains` / `network_overlaps` / `network_subset` / `network_satisfiable` / `network_relation`。
- **有序策略审计**（`ipaddr/policy.mbt`）：`parse_rules` / `shadow_of` / `is_dead_rule` / `owned_by` / `policy_effective` / `policy_allowed` / `policy_denied` / `policy_conflicts` / `rule_impact` / `policy_audit` / `policy_family_mismatch` / `policy_diagnose`。规则集须为单一 address family（IPv4 与 IPv6 分别审计，与 AWS NACL 语义一致）。规则行尾的 `#` 注释会成为规则标签并在报告中回显，便于把检出的死规则对回原始配置行；CRLF 换行与制表符缩进均可解析。
- **标准 trait 实现**：`U128` / `IPAddr` / `Network` / `AddrInterval` / `PolicyAction` / `Relation` 均实现 `Eq` / `Compare` / `Hash` / `Show`，下游可直接用 `==`、`sort()`、以及把网段当作 `Map` / `Set` 的键；`IPVersion` 为 `pub(all)`，调用方可直接写 `network_complement(nets, V4)`。
- **可运行 CLI**：`parse` / `cidr` / `check` / `union` / `inter` / `diff` / `summary` / `complement` / `size` / `diagnose` / `policy` / `cases` / `demo`，另有 `help` / `--help` / `-h` 与 `version` / `--version`；CIDR 集合用逗号分隔，`-` 表示空集。`--help` 在任意位置都被识别（`parse --help` 打印帮助而非报错）。

## 验证

- `moon fmt --check`、`moon check --deny-warn` 通过；`moon test` **34/34**。
- 与 Python `ipaddress` 标准库差分对拍，累计 **3329** 组、零分歧：
  - 首轮：地址解析 1027、CIDR 规范化与成员判定 306、交并差 240。
  - 复审：地址解析与规范化 393、严格集合代数 183、IPv6/IPv4 补集 40、地址数 40。
  - 终审前复测：IPv6 渲染 400、空集/混合 family 关系分类 160、成员判定 240。
  - 策略层 300 组：随机有序规则集与独立 Python first-match 引擎逐维度对拍。
- **0.6.0 / 0.7.0 / 0.8.0 回归对拍**（脚本已入库于 `tools/`，可复现）：地址解析 400 组、集合代数交/差 600 组、有序策略 150 组×5 维度，全部零分歧。0.6.0 将核心集合代数由 O(|a|·|b|) 改为 O(|a|+|b|) 双指针合并；0.7.0 改动策略层算法（`policy_conflicts` 与 `policy_audit` 的 impact 计算）；0.8.0 改动 CLI 参数分派。三次都重跑了全部对拍——这些脚本驱动的正是 CLI，历史结论不沿用。
- **四后端行为一致性**（0.8.0 起由 CI 强制）：`moon build --target` 与 `moon test --target` 覆盖 wasm / wasm-gc / js / native，各自 34/34；并对四后端执行 `ci-cases.txt` 的 35 组输入，要求输出逐字节相同。0.8.0 修复了此前 js 后端 CLI 完全失效的缺陷——`@env.args()` 在 js 后端多返回一个元素（`[node, cmd.js, args...]`），原按 `argv[1]` 分派导致 13 个子命令全部静默落入 `help()`。
- 64 位整数语义经实测跨后端一致：`UInt64` 的移位、位运算与 `reinterpret_as_uint64` 在 wasm 与 js 上结果相同，`U128` 的 `hi`/`lo` 拆分因此可靠。
- 下游可用性：新增测试直接以 `Map[Network, Int]`、`Map[IPAddr, Int]`、`arr.sort()`、`==`、`Show::to_string` 等方式使用公开类型，确保 trait 实现不是空壳。
- 穷举与回归：IPv6 全域 `::/0`、以 `U128::max()` 结尾的区间、`/15` 大块切分、主机位严格校验、family 隔离、CIDR 聚合、死规则与变更影响均有常驻回归测试。
- 已知边界：不支持带 zone id 的 IPv6 字面量（如 `fe80::1%eth0`）；不支持对称差；库只处理纯地址值与网段；策略层默认动作固定为 deny，不解析防火墙规则中的端口与协议字段。完整边界披露见 [TECHNICAL.md](TECHNICAL.md)。

## 快速开始

```bash
export PATH="/d/workbuddywork/.tools/moon/bin:$PATH"
moon check --deny-warn
moon test
moon run cmd -- parse ::ffff:192.0.2.1
moon run cmd -- cidr 192.168.0.0/24
moon run cmd -- check 192.168.0.5 192.168.0.0/24
moon run cmd -- union "10.0.0.0/9,10.128.0.0/9" "10.0.0.0/8"
moon run cmd -- complement 10.1.0.0/16 v4
moon run cmd -- size ::/0
moon run cmd -- diagnose "10.0.0.0/8,192.168.0.0/16" "10.1.0.0/16"
moon run cmd -- policy v4 "allow 10.0.0.0/8;deny 10.1.0.0/16;allow 192.168.0.0/24"
moon run cmd -- cases
moon run cmd -- demo

# 复现差分对拍（脚本见 tools/README.md）
python tools/diff_parse.py
python tools/diff_algebra.py
python tools/diff_policy.py
```

## 项目信息

- 仓库：`https://github.com/xianjuanzi/moon-ipaddr`
- GitHub ID：`xianjuanzi`
- 许可证：Apache-2.0
- 版本：0.8.0
