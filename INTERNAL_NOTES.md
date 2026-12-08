# 项目事实素材（供申报书复述时核对，不要照抄）

- 项目名称：moon-ipaddr
- 类型：通用基础工具库，零第三方依赖，MoonBit 编写
- 许可证：Apache-2.0
- 仓库：https://github.com/xianjuanzi/moon-ipaddr
- GitHub ID：xianjuanzi
- 版本：0.5.0
- 核心差异（复审后）：现有同类库只做无序集合代数，本项目在其上补两层——① 整族补集 + 集合关系诊断；② 有序 allow/deny 规则的 first-match 策略审计（死规则/遮蔽区间/冲突区域/生效集合/变更影响）。
- 复用关系：规则文件解析兼容 ipset CLI 行协议，现有 ipset 规则清单可直接读入升级；与 ipset/moonip 是分层互补而非重复竞争。
- 使用场景：安全组/防火墙规则审计（找出永远不会生效的 deny 规则）、规则合并、路由聚合、IP 白名单差集。
- 可复现案例：`moon run cmd -- cases`，案例 1 显示两条 deny 规则被前面的 allow 完全遮蔽。
- 测试：23 个单元测试；与 Python 差分累计 3329 组（集合代数 3029 + 有序策略 300）全部一致。
- 终审修复（0.5.0）：parse_rules 拒绝空格分隔多 CIDR（此前静默丢弃，审计漏报风险）；policy 拒绝跨 family 规则集（新增 policy_family_mismatch），与 AWS NACL 分族评估语义一致。
- CLI：parse / cidr / check / union / inter / diff / summary / complement / size / diagnose / policy / cases / demo；CIDR 集合逗号分隔，`-` 表示空集。
- 复审修复（0.2.0）：IPv4-mapped 混合记法、前导零前缀、IPv6 补集死循环、移位钳制、空集关系、CLI 友好报错。
- 差异化外部背书（0.3.1）：Azure NSG 与 AWS NACL 官方文档均明确「首个匹配生效、后续忽略」，并警告拒绝规则须写在宽泛允许之前；本项目 cases 检出的正是这类缺陷。逐字引用在 DIFFERENTIATION.md 第 4.3 节。
- 四后端实测：native / wasm / wasm-gc / js 构建全部通过。性能：1000 CIDR 聚合约 0.255s（含启动开销）。
- 已知边界：不支持带 zone id 的 IPv6 字面量（如 fe80::1%eth0）；不支持对称差；策略层默认动作固定 deny，不解析端口与协议；完整披露见 TECHNICAL.md。
- 原创性：全部实现与测试均为 MoonBit 独立编写，非移植项目。
