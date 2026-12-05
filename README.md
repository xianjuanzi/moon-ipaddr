# moon-ipaddr

> 2026 MoonBit 国产基础软件生态开源大赛 · 12 月赛季 · 新项目申报

用 MoonBit 编写、零第三方依赖的 **IP 地址与 CIDR 集合代数库**。IPv4/IPv6 统一表示，提供严格解析、规范化渲染、CIDR 包含判定，以及并/交/差/补、聚合（summarise）、可满足性判定等集合运算。

## 为什么不是重复实现

现有 MoonBit 生态中的地址库多停留在「解析单个地址 / 判断一个地址属于一个网段」。本项目的差异化在于把**网段本身当作集合元素**：任意CIDR集合可做集合运算并规范化为最小块集合，用于防火墙规则合并、安全组冲突检测、路由聚合、IP 白名单差集等场景。

## 核心能力

- **地址解析**：IPv4 严格点分十进制（拒绝前导零、越界、段数错误）；IPv6 支持 `::` 压缩、1–4 位十六进制组、尾部内嵌 IPv4。
- **统一表示**：128 位值 `U128`（两个 UInt64），IPv4 使用低 32 位，family 字段保证 IPv4 与 IPv4-mapped IPv6 不相等。
- **CIDR 严格解析**：主机位非零被拒绝（与 Python `ipaddress` 默认 `strict=True` 一致），前缀范围按 family 校验。
- **集合代数**：`network_union` / `network_intersection` / `network_difference` / `network_complement`，结果规范化为最小 CIDR 块集合。
- **规范化**：RFC 5952 IPv6 输出（最长零 run 压缩，并列取第一个）；IPv4-mapped 地址用混合记法 `::ffff:192.0.2.1`；CIDR 集合自动聚合。
- **判定**：`network_contains` / `network_overlaps` / `network_subset` / `network_satisfiable` / `network_relation`。
- **可运行 CLI**：`parse` / `cidr` / `check` / `union` / `inter` / `diff` / `summary` / `complement` / `size` / `diagnose` / `demo`；CIDR 集合用逗号分隔，`-` 表示空集。

## 验证

- `moon fmt --check`、`moon check --deny-warn` 通过；`moon test` **17/17**。
- 与 Python `ipaddress` 标准库差分对拍，累计 **3029** 组、零分歧：
  - 首轮：地址解析 1027、CIDR 规范化与成员判定 306、交并差 240。
  - 复审：地址解析与规范化 393、严格集合代数 183、IPv6/IPv4 补集 40、地址数 40。
  - 终审前复测：IPv6 渲染 400、空集/混合 family 关系分类 160、成员判定 240。
- 穷举与回归：IPv6 全域 `::/0`、以 `U128::max()` 结尾的区间、`/15` 大块切分、主机位严格校验、family 隔离、CIDR 聚合均有常驻回归测试。
- 已知边界：不支持带 zone id 的 IPv6 字面量（如 `fe80::1%eth0`）；库只处理纯地址值与网段。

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
moon run cmd -- demo
```

## 项目信息

- 仓库：`https://github.com/xianjuanzi/moon-ipaddr`
- GitHub ID：`xianjuanzi`
- 许可证：Apache-2.0
- 版本：0.2.0
