# 项目事实素材（供申报书复述时核对，不要照抄）

- 项目名称：moon-ipaddr
- 类型：通用基础工具库，零第三方依赖，MoonBit 编写
- 许可证：Apache-2.0
- 仓库：https://github.com/xianjuanzi/moon-ipaddr
- GitHub ID：xianjuanzi
- 版本：0.2.0
- 核心差异：把 CIDR 网段当作集合元素，提供并/交/差/补与规范化聚合；不只是解析单个地址。
- 使用场景：防火墙规则合并、安全组冲突检测、路由聚合、IP 白名单差集。
- 测试：17 个单元测试；与 Python ipaddress 差分 3029 组（首轮 1573 + 复审 656 + 终审前复测 800）全部一致。
- CLI：parse / cidr / check / union / inter / diff / summary / complement / size / diagnose / demo；CIDR 集合逗号分隔，`-` 表示空集。
- 复审修复：IPv4-mapped 混合记法、前导零前缀、IPv6 补集死循环、移位钳制、空集关系、CLI 友好报错。
- 已知边界：不支持带 zone id 的 IPv6 字面量（如 fe80::1%eth0）。
- 原创性：全部实现与测试均为 MoonBit 独立编写，非移植项目。
