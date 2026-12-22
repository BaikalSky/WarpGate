# WarpGate

单文件、零外部依赖、工业生产级 **Cloudflare WARP + VPN Gate 一体化两跳订阅引擎**（mihomo / FlClash / concord 适用），融合前台 **WarpGate · 星际跃迁门** 街机小游戏与隐藏后台控制中心。

> **链路**：`client ──► 🛟 WARP载体 (AWG/MASQUE) ──► ⚡ OpenGate (OpenVPN) ──► target`  
> 同时在 `🚀 节点选择` 内置 `🛟 仅用WARP高速直出`，一条订阅全场景通吃。

## 核心特性

- **一体化两跳直连**：同一份 YAML 内直接输出 WARP 载体节点与挂载 `dialer-proxy: "🛟 WARP载体"` 的 VPN Gate OpenVPN 节点，彻底告别跨订阅 `proxy-providers` 兼容问题
- **无缝迁移**：后台支持直接导入你现有的 `ZeroWARP` / `ZeroGate` 备份 JSON（自动转换 SEC1 私钥）
- **WARP 引擎**：全端口分层保底抽样、`awgMode`（`balanced` / `strong` / `off`）、Web Crypto 原生 `PKCS#8 → SEC1` 转换
- **OpenGate 引擎**：`cloudflare:sockets` TCP 预拨测、证书字典单次哈希 + Memo 去重、`.opengw.net` → 纯 IPv4、`Uptime` + `seenCount` 存活加权、防毒化 + `lastGood` 双快照、`banList` 前置过滤
- **零 DNS 泄漏 & 去广告**：`fake-ip` + `respect-rules: true` + 纯 IP DoH (`1.1.1.1` / `8.8.8.8`) + `nameserver-policy` + 默认开启 `🛡️ 广告拦截`
- **统一内核游戏**：前台 `/` 为只读脱敏快照的两跳跃迁小游戏，共享 14 个核心纯函数，零敏感信息泄露
- **安全与运维**：≥ 8 位强密码、SHA-256 恒定时间比对、Cookie + Bearer 防爆破（IPv6 `/64`）、CSRF、`ADMIN_PATH` 服务端隔离、Cron 巡检 + 7 天邮件备份 + 入站指令（`status` / `refresh` / `rotate` / `backup`）

## 快速部署

1. 创建 **KV Namespace**，绑定变量名 **`KV`**。
2. 设置 Secret **`ADMIN`**（≥ 8 位强密码），`compatibility_date` ≥ **`2024-09-01`**。
3. （可选）配置 `ADMIN_PATH`、`VPNGATE_MIRROR_URL`、`EMAIL` + `ALERT_FROM` + `ALERT_TO`、Cron `0 */3 * * *` 及 WAF `/api/*` 限流规则。
4. 登录 `/admin`（或你的 `ADMIN_PATH`）：
   - 点 **「一键注册全部」**（或在第 7 步直接粘贴导入你的 `ZeroWARP` 备份 JSON！）
   - 点 **「立即抓取并拨测节点池」**
   - 复制主订阅链接导入 FlClash / mihomo，测速超时建议设为 `10000ms`！