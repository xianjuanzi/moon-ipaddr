# Changelog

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
