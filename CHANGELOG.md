# Changelog

## [0.1.0] - 2026-12-05

- 初始版本：IPv4/IPv6 严格解析、U128 统一表示、RFC 5952 规范化渲染。
- CIDR 严格解析（主机位校验）、包含/重叠/子集判定、地址数统计。
- CIDR 集合代数：并/交/差/补、规范化聚合、可满足性判定。
- CLI：parse / cidr / check / union / inter / diff / summary / diagnose / demo。
- 验证：15/15 单元测试；与 Python `ipaddress` 差分 1573 组全部一致。
