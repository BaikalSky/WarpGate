# WarpGate

![WarpGate CI](https://github.com/BaikalSky/WarpGate/actions/workflows/ci.yml/badge.svg)

单文件、零外部依赖、工业生产级 **Cloudflare WARP + VPN Gate 一体化两跳订阅引擎**（兼容 Go `mihomo` 与 Rust `concord` / FlClash），融合前台 **WarpGate · 光纤跃迁** 单模式街机小游戏与隐藏后台控制中心。

> **主链路**：`client ──► WARP直连 (AWG/MASQUE) ──► 落地选择 (OpenVPN) ──► target`  
> 同时在 `节点选择` 内手动切换 **`落地选择`** / **`WARP直连`**，并在 OpenGate 临时空池时**自动优雅降级为 `WARP-only`**，一条订阅永不断网。

## 架构与路由

| 路径 | 职责 | 特点 |
| :--- | :--- | :--- |
| `/` | 前台 **WarpGate · 光纤跃迁** | 单模式 3 跑道街机、与后端共享 17 个纯函数、只读脱敏统计（5 分钟内存缓存）、零敏感泄露 |
| `/admin`（或 `env.ADMIN_PATH`） | 隐藏管理控制台 | 全节点健康看板、置顶/拉黑、订阅结构预览、实时参数链接生成器、联合体检与备份 |
| `/sub?token=...` | mihomo / concord YAML 订阅 | `profile-title: WarpGate`、支持 `ETag`/`304`、`HEAD`、`X-WarpGate-Nodes` 与 `X-WarpGate-Degraded` |
| `/health` / `/health?strict=1` | 存活与健康探针 | `?strict=1` 在无凭证、节点 `< 4` 或超 12h 未更新时返回 `503`（适合 Uptime Kuma 监控） |

## 核心特性

- **一体化两跳直连**：同一份 YAML 内直接输出 `WARP直连` 与挂载 `dialer-proxy: "WARP直连"` 的 OpenVPN 节点（汇总在 `落地选择`），彻底告别跨订阅 `proxy-providers` 兼容问题；支持无缝导入 `ZeroWARP` / `ZeroGate` 备份 JSON。
- **WARP 载体引擎**：
  - 2026 验证的 5 条黄金注册端点（`api.cloudflareclient.com/v0a5641` → `api.devices.cloudflare.com/v0a5641` → `v0a4471` → `v0a4005` → `v0a2158`），尊重 `Retry-After`、同源 `429` 熔断、`PATCH` 自动重试、拦截误返回的 WG 公钥，支持 `WARP_REG_EXTRA` 扩展
  - `MASQUE H2` 前 2 槽保底官方基准入口（`162.159.198/199/197/192.1–2`），其余放开 `162.159.198/199/197/192.1–254` 随机去重；开启 IPv6 双栈时自动附带 1 个 AWG 与 1 个 MASQUE QUIC 官方 IPv6 入口（`2606:4700:100::` / `102::`）；`wgCount` / `masqueCount` 均支持设为 `0`（可切纯 MASQUE 或纯 AWG）
  - `awgMode`（`balanced` / `strong` / `off`）、Web Crypto 原生 `PKCS#8 → SEC1` 转换
- **OpenGate 落地引擎**：
  - `cloudflare:sockets` 出站探测（对无 `tls-auth`/`tls-crypt` 的 TCP 节点发送 16B `P_CONTROL_HARD_RESET_CLIENT_V2` 真 OpenVPN 握手包验真）
  - `scoreNode()` 结合 `Score`、带宽、`Ping`、`Uptime`、`seenCount`、握手 RTT 与 `TCP +6` 加权（防双层 UDP 分片）
  - 8 MB CSV 防爆、证书字典单次哈希 + Memo 去重、`.opengw.net` → 纯 IPv4、防私网 IP 注入、`yamlPem` 防换行逃逸、防毒化 + `lastGood` 双快照、15 分钟退避
  - **节点健康全表**：支持后台展开全部 48 节点，一键 **`📌 置顶`** 与 **`× 拉黑`**（均纳入备份）
- **双内核兼容与零泄漏**：
  - `compatMode` 支持 **`standard`**（含双层 `BBR` / `arc` / `skip-dst-address`）与 **`strict`**（`&compat=strict`，适配 `concord` / 旧内核）
  - `fake-ip` + `respect-rules: true` + 纯 IP DoH (`1.1.1.1` / `8.8.8.8`) + `nameserver-policy` + 默认开启 `🛡️ 广告拦截`
- **安全与无人值守运维**：
  - ≥ 8 位强密码、SHA-256 恒定时间比对、Cookie + Bearer 双通道防爆破（IPv6 `/64` 归并）、`sessionVersion` 一键全部踢下线、CSRF、64 KB 限制、`ADMIN_PATH` 服务端隔离
  - Cron 守护 WARP 补注册与每 3 小时刷新 OpenVPN 池、原生邮件安全告警与**每 7 天健康周报 + 全量 JSON 备份附件**、入站邮件指令（`status` / `refresh` / `rotate` / `backup`）
  - GitHub Actions CI 自动执行语法检查、安全/零泄露断言、真 `openssl` 证书 + **`mihomo -t`** 与 **`concord -t -c`** 双内核校验

## 订阅可选 URL 参数（不传即使用后台已保存的默认值）

| 参数 | 说明 |
| :--- | :--- |
| `&chain=1\|0` | 开关两跳（`0` 为直连 OpenVPN） |
| `&compat=standard\|strict` | 切换标准优化 / `concord` 严格兼容模式 |
| `&cc=JP,KR,US` | 严格筛选并优先指定国家 |
| `&max=16` | 输出 OpenGate 落地节点数量上限（1–32） |
| `&proto=all\|tcp\|udp` | OpenVPN 协议筛选 |
| `&awg=balanced\|strong\|off` | 切换 WARP 混淆档位 |
| `&wgc=8` / `&mqc=4` | 分别覆盖 WARP AWG 数量（0–24）与 MASQUE 每协议数量（0–16） |
| `&mqh3=1\|0` / `&mqh2=1\|0` | 独立开关 MASQUE QUIC (HTTP/3) 与 H2 (TCP/HTTP/2) |
| `&sni=a.com,b.com` | 覆盖 MASQUE SNI 列表（优先于后台设置与 `MASQUE_SNI_LIST`） |
| `&rules=cn\|minimal` | 切换完整分流 / 极简离线规则 |
| `&split=1\|0` | 开关双轨智能分流（仅 `cn` 规则生效：大流量走 WARP 直出，AI/其余走两跳） |
| `&auto=1\|0` | 可选在 `WARP直连` / `落地选择` 末尾附带 `WARP自动` / `落地自动`（`url-test`），默认关闭 |
| `&ads=1\|0` | 开关 `🛡️ 广告拦截` 策略组 |
| `&ipv6=1\|0` | 开关 IPv6 双栈 |
| `&probe=http://...` | 覆盖测速地址（自动拦截本域名与内网 IP） |
| `&refresh=1` | 跳过 6h 确定性批次，临时真随机刷新 WARP IP |

## 环境变量与绑定

| 类型 | 名称 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| KV Namespace | `KV` | 是 | 存储凭证、节点池、置顶/黑名单、设置与审计 |
| Secret / Env | `ADMIN` | 是 | 后台强密码（至少 8 位且非常见弱口令） |
| Env | `ADMIN_PATH` | 否 | 自定义后台路径（如 `/my-ops-9f2a`），默认 `/admin` |
| Env | `WARP_REG_EXTRA` | 否 | 自定义 WARP 注册端点或反代（逗号分隔） |
| Env | `MASQUE_SNI_LIST` | 否 | 自定义 MASQUE SNI 域名列表（逗号分隔，覆盖内置多元预设） |
| Env | `VPNGATE_MIRROR_URL` | 否 | 备用 VPN Gate CSV 镜像地址（逗号分隔） |
| Send Email | `EMAIL` | 否 | 绑定后配合 `ALERT_FROM` / `ALERT_TO` 启用告警与周报备份 |
| Env | `ALERT_FROM` / `ALERT_TO` | 否 | 发件地址与已验证的个人收件邮箱 |

## 快速部署

1. 创建 **KV Namespace**，绑定变量名 **`KV`**；设置 Secret **`ADMIN`**（≥ 8 位强密码）；`compatibility_date` ≥ **`2024-09-01`**。
2. （可选）配置 `ADMIN_PATH`、`EMAIL` + `ALERT_FROM` + `ALERT_TO`、Cron `0 */3 * * *`、入站邮件规则，并在域名 **WAF → Rate limiting rules** 对 `/api/*` 设置 `10 秒 > 10 次` 拦截。
3. 登录 `/admin`（或你的 `ADMIN_PATH`）：
   - 点 **「一键注册全部」**（或在第 7 步直接导入 `ZeroWARP` 备份 JSON）；
   - 点 **「立即抓取并拨测」**；
   - 复制第 3 步主订阅链接导入 FlClash / mihomo（测速超时建议设为 `10000ms`）。

> **安全提醒**：VPN Gate 为世界各地志愿者提供的公共中继，切勿用于敏感账号、网银或高隐私流量；切勿将 `ADMIN`、`ADMIN_PATH`、`ALERT_TO` 或 `warpgate-backup-*.json` 提交到 GitHub。