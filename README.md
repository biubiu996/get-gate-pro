# get-gate-pro · VPN Gate SSTP 高稳精品节点池 & 轻量 Mihomo 订阅引擎 🚀

针对原版 `get-gate` 在实际使用中常见的两大痛点做了彻底重构：
1. **解决 Clash 导入订阅卡顿**：通过总量瘦身（Top 40 / Lite Top 15）+ 单国上限（默认 8）+ 去除 19,848 行内联规则与百节点 `load-balance` 测活风暴，导入秒开、内存减半；
2. **解决“测速好看但实际卡死”的巨大落差**：引入真实带宽/负载/在线时长硬门槛、多样本 Worker 全链延迟与抖动门控、真 Cloudflare Anycast 入口测活，并彻底移除“美国 Runner 空握手覆盖真实延迟 + 强行复活失败僵尸节点”的缺陷。

---

## 核心重构亮点

| 痛点 | 旧版缺陷 | 本版优化 |
| :--- | :--- | :--- |
| **节点数量爆炸导致 Clash 卡死** | 无上限输出 250+ 节点（韩国 111 + 日本 104），经第三方 SUBAPI 膨胀到 1.2MB / 20,898 行 | 单国上限 `MAX_NODES_PER_COUNTRY=8`、总量 `MAX_TOTAL_NODES=40`，额外输出 **Top 15 极速版 `nodes-lite.txt`** |
| **测速结果与实测体感脱节** | `apply_probe_results()` 用美国 Runner 空握手 RTT 覆盖真实 Worker 全链延迟，还强行复活 22 个 Worker 失败僵尸节点 | 默认关闭 `SSTP_RESCUE=0`，保留真实 Worker **2 次采样中位延迟 + 抖动 `jitter_ms`**，绝不覆盖、绝不塞僵尸节点 |
| **低速满载家宽霸榜 `-01`** | 丢弃了 VPN Gate 的 `Speed` / `NumVpnSessions` / `Uptime`，仅按 `fraud=0` 死排第一 | 解析全部性能元数据，硬门槛 `MIN_SPEED_MBPS=15`、`MAX_SESSIONS=80`、`MIN_UPTIME_MINUTES=30`、`MAX_WORKER_LATENCY_MS=1800` |
| **入口池混入假 CF / 慢入口** | 168 个未测活入口随机轮询（含 Akamai 非 CF 域名与 >1000ms 慢域名） | 内置官方 **Cloudflare IPv4/IPv6 CIDR 校验** + TCP/TLS 443 并发测活，仅保留最快的 Top 12 真 CF 入口 |
| **第三方转换规则卡顿 + DNS 泄露** | `CM_Online_Full_MultiMode_CF` 生成 19,848 行内联规则 + 111 节点 `load-balance` + 国内 DNS 泄露 | 新增原生轻量 Mihomo 生成器 `clash_export.py`（`.mrs` 二进制规则 + 零泄露 DoH + 微信/银行直连）与 `clash/edgetunnel-lite-override.js` 覆写脚本 |

---

## 本地运行与测试（使用 `uv`）

```bash
# 安装依赖（含 pytest）
uv sync

# 运行全套单元测试
uv run pytest -v

# 本地试跑采集与筛选流水线
CHECK_WORKER="https://your-worker.workers.dev/check?sstp=vpn:vpn@" uv run python vpngate.py
```

---

## 部署与推荐用法

### 1. GitHub Actions 配置
0. 在 GitHub 网页端将 `workflows/check.yml` 移动（或新建复制）到 `.github/workflows/check.yml` 以启用每小时定时任务（因默认 OAuth Token 不含 `workflow` 作用域，需在网页端或 SSH 下启用）。
1. 开启仓库 **Settings → Pages → Source = GitHub Actions**
2. 在 **Settings → Secrets and variables → Actions** 中配置：
   - **Secrets**：
     - `DOMAIN`：你的 CheckSocks5 检测 Worker 地址（如 `https://xxx.workers.dev/check?sstp=vpn:vpn@`）
     - `SECRET_KEY`（推荐）：16–64 位随机密钥，避免公开暴露节点清单
     - `EDT_DOMAIN` / `EDT_UUID`（可选）：配置后额外生成 ~15KB 原生轻量 `clash.yaml`，无需第三方 SUBAPI 转换
   - **Variables（可选）**：
     - `SITE_URL`：你的 Pages 根地址（默认 `https://biubiu996.github.io/get-gate-pro`）
     - `CUSTOM_DIRECT_DOMAINS`：逗号分隔的自定义私有直连域名

### 2. 配合 edgetunnel 后台（强烈推荐）
- 在 edgetunnel 后台「自定义优选」中优先填入 **极速精简版**（15 个精品节点，加载零卡顿）：
  ```text
  https://<your-pages>/<SECRET_KEY>/nodes-lite.txt
  ```
  或标准版（最多 40 个精品节点）：
  ```text
  https://<your-pages>/<SECRET_KEY>/nodes.txt
  ```
- **强烈建议在主订阅（Clash Verge Rev / Clash Party）中通过 `proxy-providers` 引入 edgetunnel 的 `&b64` 纯节点接口**（并开启 `lazy: true` 懒测速），彻底绕开第三方 1.2MB 规则转换和 `load-balance` 风暴！
- 如需直接导入 edgetunnel 的 `&clash` 订阅，请在 Clash Verge Rev / Clash Party 中挂上本仓库自带的 [`clash/edgetunnel-lite-override.js`](clash/edgetunnel-lite-override.js) 覆写脚本，即可一键替换为 `.mrs` 二进制规则与零 DNS 泄露配置。

---

## 关键调优环境变量一览

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CHECK_SAMPLES` | `2` | Worker 全链采样次数（取中位数并计算抖动 `jitter_ms`） |
| `CHECK_TIMEOUT` | `18` | 单次 Worker 超时秒数（快速淘汰慢节点） |
| `MIN_SPEED_MBPS` | `15` | 预筛最低带宽门槛（Mbps） |
| `MAX_WORKER_LATENCY_MS` | `5600` | 真实全链 Worker 延迟上限（ms，兼容日韩/东南亚跨洋全链耗时） |
| `MAX_JITTER_MS` | `1200` | 采样抖动上限（ms） |
| `MAX_SESSIONS` | `80` | 节点并发人数上限 |
| `MIN_UPTIME_MINUTES` | `30` | 节点最小稳定在线时长（分钟） |
| `MAX_FRAUD_SCORE` | `45` | 多源综合欺诈分上限（`purity.fraud`，兼容旧 `scamalytics`） |
| `MAX_NODES_PER_COUNTRY` | `10` | 单国家最大输出节点数 |
| `MAX_TOTAL_NODES` | `60` | `nodes.txt` 总节点上限 |
| `LITE_TOTAL_NODES` | `30` | `nodes-lite.txt` 极速版总节点上限 |
| `RESIDENTIAL_ONLY` | `0` | 设为 `1` 时仅保留经 ASN/rDNS/多源确认的真住宅家宽（空时不回退塞机房） |
| `PREFER_COUNTRIES` | `TW,JP,KR` | 偏好国家优先级（复检与精选轮转最先保留，防止小池偏好国被挤掉） |
| `IPINFO_TOKEN` | 空（可选） | 免费档 ipinfo.io Token（留空自动跳过，绝不抓取非公开接口） |
| `IPAPI_IS_KEY` | 空（可选） | ipapi.is 可选 Key（留空自动走免费每日额度，遇 402/429 自动跳过） |
| `STATIC_LANDING` | 空（可选） | Clash 导出可选固定落地（如 `socks5://user:pass@host:port`），通过 `dialer-proxy` 挂在住宅中转后 |
| `STATIC_LANDING_TYPE` | `socks5` | 固定落地简写 `host:port` 时的协议类型（`socks5`/`http`/`ss`/`trojan`） |
| `STATIC_LANDING_NAME` | `🔗 固定落地` | 固定落地在 Clash 里的节点名称 |
| `LOCAL_CF_IPS` | 空（可选） | 本机实测最优 CF IP（逗号分隔，Tier 1 最高优先，绝不被海外 Runner 重排） |
| `LOCAL_CF_CSV` | 空（可选） | `XIU2/CloudflareSpeedTest` 导出的 `result.csv` 路径 |
| `LOCAL_CF_IPS_URL` | 空（可选） | 远程托管的本机实测 IP/CSV 地址 |
| `STABILITY_WINDOW_HOURS` | `72` | 节点/出口 IP 历史在线率与延迟波动统计窗口（小时，24–168） |
| `EDGE_PROBE` | `1` | 开启真 Cloudflare CIDR 校验与 TCP/TLS 443 测活 |
| `MAX_EDGE_HOSTS` | `12` | 仅保留最快的 Top N 优选入口 |
| `SSTP_RESCUE` | `0` | 禁止空握手复活 Worker 失败僵尸节点 |
