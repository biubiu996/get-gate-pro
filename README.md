# get-gate-pro · VPN Gate SSTP 高稳精品家宽节点池 & 轻量 Mihomo 订阅引擎 🚀

面向自建场景的零成本、高稳定 VPN Gate SSTP 节点采集、多源 IP 纯净度筛选、本机宽带 Cloudflare 优选入口与轻量 Mihomo/Clash 订阅引擎。每小时通过 GitHub Actions 自动运行，产物经随机 `SECRET_KEY` 隔离发布到 GitHub Pages。

---

## 核心特性

| 维度 | 痛点 | 本仓库方案 |
| :--- | :--- | :--- |
| **精准家宽识别** | 旧版“不是机房就当家宽 / `vpn12345` 一律当家宽”，大量假住宅混入；台湾 HiNet 正式 org（`Data Communication Business Group`）无法识别 | **ASN 白/黑名单 + 多源 hosting/proxy 交叉共识 + rDNS + 扩展运营商关键词**；覆盖台湾 HiNet（AS3462）/台湾大哥大/远传/凯擘与日韩主流家宽 ISP；支持 `RESIDENTIAL_ONLY=1` 严格纯住宅模式（绝不把机房保底塞回） |
| **零成本多源 IP 纯净度** | 单靠 Scamalytics 容易误判、限流或缺失 | 借鉴多维度交叉验证思路，纯零成本聚合 `ip-api.com`（官方 batch + 限速）、`ipapi.is`（免费额度 + 402/429 自动熔断）、可选免费 `ipinfo.io`、`Scamalytics` 与 `rDNS`，输出 `schema: 2`（兼容旧 `purity.purity` / `purity.scamalytics` / `F` / `Q`） |
| **三层 CF 优选入口池** | 公共优选 IP 在别人宽带快，在你家宽带可能绕道欧洲；且常混入 Akamai 非 CF IP | **Tier 1 本机宽带实测**（`LOCAL_CF_IPS` / `XIU2 CloudflareSpeedTest` `result.csv` / `tools/local_cf_bench.py --interface en0`，锁定最高优先且不被海外 Runner 重排）→ **Tier 2 公共源交叉投票**（090227 / 030101 / ymyuuu / bestcf / ZhiXuanWang / 微测网 / HostMonit / uouin）→ **Tier 3 保底列表**，全部强校验 Cloudflare CIDR |
| **24–72h 历史稳定性优先** | VPN Gate 节点上下波动，只看单次测速会导致客户端每小时跳节点 | `state.py` 滚动记录每个节点及出口 IP 最近 24–72h 在线率与延迟标准差（贝叶斯平滑 `stability_score`），排序时让**“一直稳定在线”排在“这次碰巧最快”前面** |
| **偏好地区 & 台湾节点观测** | 台湾节点稀缺容易被日韩大池在复检/总量轮转阶段挤掉 | 新增 `PREFER_COUNTRIES=TW,JP,KR` 贯穿复检与精选全流程；每轮日志与 `data.json` 记录 `stats.tw_counts`（原始 / 判定 / 精选） |
| **轻量 Mihomo & 可选固定落地** | 第三方订阅转换动辄 2 万行规则 + 百节点 `load-balance` 导致 Clash 卡顿 | 原生输出 `clash.yaml`（`.mrs` 二进制规则 + 零泄露 DoH + AI/流媒体高危区隔离 + 微信/国内直连），并预留可选 **`STATIC_LANDING` + `dialer-proxy` 链式固定落地**（不配时零侵入） |
| **可选 `vpntaiwan` 台湾家宽补池** | VPN Gate 经常长时间无台湾节点，而公开订阅里大量云厂商 IP 冒充“台湾” | 默认关闭（`ENABLE_VPNTAIWAN=0`）；开启后只收 Worker 可直拨协议（`socks5` / `http` / `https` / `turn`），DoH 解析 + 严格 ASN 白名单（台湾 HiNet 等 12 个家宽 ASN 优先，剔除 Google/阿里云/GTHost/CF 等云 ASN）+ 必须走 `CHECK_WORKER` 全链实测与出口复验，保留原域名、标注公开订阅且不排默认首位 |
| **可选全球免费 Worker 落地池** | 免费代理 75% 端口不通、10s 超时会漏杀 90% 活节点、标签准确率不一，且单次抽样无法积累历史可用率 | 新增 `sources/proxy_pool.py`（默认关闭 `ENABLE_RESI_POOL=0`），按“纯净 + 长期可用”优先默认接入 `proxifly` 国家文件、`monosans`、`proxyscrape v4 API`、`proxmint`（约 590 条全量测，不抽样）（`trio666`/`dpangestuw`/`gfpcom` 默认关，可按需开启）；`POOL_COUNTRIES` 默认 `*`（全球），每源按 `md5(协议://ip:port)` 确定性抽样 `POOL_SAMPLE_CAP=700`；经 `asyncio` 500 并发 TCP 预筛(4s) → 严格 TLS 证书校验 `cdn-cgi/trace`(30s, 丢弃 Tor `loc=T1`, 证书异常拉黑 24h) → 自有 Worker 全链复测 → 严格 ASN 白名单 + `POOL_MAX_FRAUD=30` + `ipapi.is` 纯净判定 + 可选全国家 `SITE_CHECK=1`；连续 2 次（间隔 `>=10min`）上线，`POOL_STICKY=1` 老节点不被普通新节点挤掉，`POOL_DROP_FAILS` 长寿节点（`>=24h`）容忍 2 次失败，支持 `POOL_COUNTRY_FILL=pure|fill` 点亮全球国家，每国上限 3 / 总上限 40 |
| **可选额外 SSTP 纯净住宅增量源** | VPN Gate 官方列表单轮轮换且覆盖有限，而公开代理池住宅极短命 | 新增 `sources/sstp_extra.py`（默认关闭 `ENABLE_SSTP_EXTRA=0`），接入 `Kaklaber/sstp-list`（默认开 `ENABLE_SSTP_KAKLABER=1`）与可选 `F0rc3Run/sstp`（默认关 `ENABLE_SSTP_F0RC3RUN=0`，`*.opengw.net` 域名经 DoH 解析，绝不走本机 DNS）；与 VPN Gate 按 IP 合并去重，沿用 SSTP TLS+`SSTP_DUPLEX_POST` 探测 → Worker 全链复测 → `classify_network` + `purity`（`POOL_MAX_FRAUD=30`），按纯净 SSTP 排在代理池前面，每国上限沿用 `RESI_POOL_MAX_PER_COUNTRY` |
| **可选多源直连协议节点订阅** | VLESS / Trojan / AnyTLS / Reality / Hysteria2 / SS / VMess 无法走 CF Worker 拨号，但公开源里既有台湾/韩国住宅也有高稳全球多国节点 | 新增 `direct.py`（默认关闭 `ENABLE_DIRECT_NODES=0`），默认接入 `zmxoo.xyz`、`vpntaiwan`、`NiREvil/vless`、`ermaozi`、`4n0nymou3`、`roosterkid`、`Au1rxx`（`all-verified` + `network/isp` 抽样，`country-gap` 全量覆盖 TW/CZ/IL/NO 等缺口国）（`SoliSpirit` 按国目录默认关），每源按节点 key 确定性抽样 `DIRECT_SAMPLE_CAP=350`；仅用固定版本 `mihomo`（`v1.19.34`）作本地临时测活工具（不开 TUN、不做链式代理），以真实出口 IP 走相同 `classify_network` + `purity` + 统一发布规则（`POOL_MAX_FRAUD` / `POOL_STICKY` / `POOL_DROP_FAILS` / `POOL_COUNTRY_FILL`）；独立输出 `nodes-direct.txt`（绝不混入 `nodes.txt`/`nodes-lite.txt`/`clash.yaml`，且共享同一套 `国家-类型-序号-F-Q` 连续编号） |

---

## 5 分钟自己部署一套（人手 / AI Agent 均可）

### 方式 A：交给 AI Coding Agent 一键自部署（推荐）

Fork 或克隆本仓库后，把仓库交给 **Codex / Claude Code / Antigravity** 等支持 `AGENTS.md` 的 Agent，直接发下面这段提示词即可：

```text
请阅读本仓库的 AGENTS.md（尤其是第 6 节「End-to-End Self-Deployment Playbook」），
帮我在我的 GitHub 账号下完整部署一套独立的 get-gate-pro：
1. 生成随机 SECRET_KEY，开启 GitHub Pages (GitHub Actions) 并配置 Secrets / Variables；
2. 用本机物理网卡直连（绕过代理/TUN）跑一次 tools/local_cf_bench.py 生成我当前宽带最优的 LOCAL_CF_IPS；
3. 触发一次全新的 GitHub Actions 运行，验证根路径 /nodes.txt 返回 404 且 /<SECRET_KEY>/nodes.txt 返回 200；
4. 全程遵守隐私红线，绝不把任何密钥、Worker 域名、邮箱或本机路径提交到公开仓库；
5. 如果需要更新我本机 Clash/Mihomo 节点，仅刷新订阅 provider，绝不重启 Clash。
```

### 方式 B：手动部署步骤

1. **Fork 本仓库** 到你自己的 GitHub 账号，并在仓库开启：
   - **Settings → Pages → Source = `GitHub Actions`**
2. **生成随机隔离密钥 `SECRET_KEY`**（16–64 位，防止公开暴露你的节点链接）：
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(24))"
   ```
3. **配置 GitHub Actions Secrets 与 Variables**（仓库 **Settings → Secrets and variables → Actions**）：
   - **Secrets（必填其一 + 推荐密钥）**：
     - `SECRET_KEY`：第 2 步生成的随机密钥（强烈推荐）
     - `DOMAIN`：你的 CheckSocks5 检测 Cloudflare Worker 地址（如 `https://your-worker.workers.dev/check?sstp=vpn:vpn@`）
     - `UPSTREAM_DATA_URL`（可选回退）：若暂不部署 Worker，可填上游 `data.json` 地址走混合复检模式
     - `EDT_DOMAIN` / `EDT_UUID` / `EDT_WS_PATH`（可选）：配置后自动额外生成轻量原生 `clash.yaml`
     - `IPINFO_TOKEN` / `IPAPI_IS_KEY`（可选，免费档）：留空则自动跳过或走免密免费额度
     - `STATIC_LANDING` / `STATIC_LANDING_USER` / `STATIC_LANDING_PASSWORD`（可选）：配置固定落地代理（支持 `socks5://`、`http://`、`ss://`、`trojan://` 或 `host:port`）
   - **Variables（强烈推荐）**：
     - `SITE_URL`：你的 Pages 根地址，例如 `https://<your-username>.github.io/<your-repo>`
     - `LOCAL_CF_IPS`：本机物理宽带实测的最优 Cloudflare IP（逗号分隔，见第 4 步）
     - `RESIDENTIAL_ONLY`：默认 `0`；设为 `1` 时仅输出经 ASN/rDNS/多源验证的真家宽
     - `PREFER_COUNTRIES`：默认 `TW,JP,KR`（留空保持默认；设为 `none` 清空偏好）
     - `STABILITY_WINDOW_HOURS`：默认 `72`（支持 `24`–`168`）
     - `CUSTOM_DIRECT_DOMAINS`（可选）：自定义直连域名（逗号分隔）
     - `STATIC_LANDING_TYPE` / `STATIC_LANDING_NAME` / `STATIC_LANDING_CIPHER`（可选）：固定落地类型与展示名称
4. **在本机真实宽带实测 Cloudflare 优选 IP（强烈推荐，收益最大）**：
   > ⚠️ **切勿通过代理/TUN 测速！** 走代理测出的落点是代理 VPS 的位置，不是你家宽带的直连路由。
   ```bash
   # 安装依赖
   uv sync

   # 方案 1（零额外工具）：绑定物理网卡直接绕过 Clash TUN 实测全部公共候选（macOS 用 en0，Linux 用 eth0）
   uv run python tools/local_cf_bench.py --bench --interface en0 --limit 150 --top 12 --samples 3

   # 方案 2（更高精度）：先用 XIU2/CloudflareSpeedTest 在直连环境跑出 result.csv 再导入
   uv run python tools/local_cf_bench.py --csv /path/to/result.csv --top 12
   ```
   将输出的一行逗号分隔 IP 写入 GitHub Actions Variable `LOCAL_CF_IPS`（例如 `gh variable set LOCAL_CF_IPS --body "<输出>"`）。
5. **手动触发首次运行并校验**：
   - 在仓库 **Actions → VPN Gate Node Check → Run workflow** 触发一次（或 `gh workflow run check.yml`）。
   - 等待绿色完成后验证：
     - `https://<your-username>.github.io/<your-repo>/nodes.txt` → 必须返回 **HTTP 404**（根路径隔离生效）
     - `https://<your-username>.github.io/<your-repo>/<SECRET_KEY>/nodes.txt` → **HTTP 200**，首行入口为你实测的 `LOCAL_CF_IPS`
     - `https://<your-username>.github.io/<your-repo>/<SECRET_KEY>/data.json` → **HTTP 200**，含 `stats.tw_counts`、`purity.schema: 2`、`stability_score`
6. **接入 edgetunnel / Mihomo 客户端**：
   - **配合 edgetunnel 后台**：填入标准版（最多 60 节点）`https://<your-pages>/<SECRET_KEY>/nodes.txt` 或极速版（Top 30）`https://<your-pages>/<SECRET_KEY>/nodes-lite.txt`。
   - **主订阅推荐用法**：在 Clash Party / Clash Verge Rev 中通过 `proxy-providers` 引入 edgetunnel `&b64` 接口（开启 `lazy: true`），后续更新节点**只需点击刷新该订阅 provider，无需重启 Clash 内核**。
   - 如需直接导入 edgetunnel `&clash` 订阅，可挂上本仓库自带的 [`clash/edgetunnel-lite-override.js`](clash/edgetunnel-lite-override.js) 覆写脚本。

---

## 本地开发与测试（`uv`）

```bash
# 同步依赖（含 pytest）
uv sync

# 运行全套单元测试（本机有 mihomo-smart 时自动校验生成的 clash.yaml 与 dialer-proxy 语法）
uv run pytest -v

# 本地试跑（产物输出到仓库外临时目录，避免污染工作区）
PUBLIC_DIR=/tmp/get-gate-out CHECK_WORKER="https://your-worker.workers.dev/check?sstp=vpn:vpn@" uv run python vpngate.py
```

---

## 全部可调环境变量一览

| 变量 | 类型/位置 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `SECRET_KEY` | Secret | 空（强烈建议设） | 16–64 位随机路径密钥，将公开站点隔离在 `/<SECRET_KEY>/` 下 |
| `DOMAIN` (`CHECK_WORKER`) | Secret | 空 | CheckSocks5 Cloudflare Worker 地址（与 `UPSTREAM_DATA_URL` 二选一） |
| `UPSTREAM_DATA_URL` | Secret | 空 | 上游 `data.json` 地址（混合复检模式） |
| `SITE_URL` | Variable | 仓库 Pages 地址 | 站点根 URL，用于自动拼接上一轮 `data.json` 缓存与稳定性历史 |
| `LOCAL_CF_IPS` | Variable | 空 | **Tier 1** 本机实测最优 CF IP（逗号分隔），锁定最前且不被海外 Runner 重排 |
| `LOCAL_CF_CSV` | 本地 env | 空 | 本地 `XIU2/CloudflareSpeedTest` `result.csv` 路径 |
| `LOCAL_CF_IPS_URL` | Secret | 空 | 远程托管的本机实测 IP 列表或 `result.csv` URL |
| `LOCAL_CF_MAX_LOSS` | env | `0.10` | 解析 `result.csv` 时允许的最大丢包率 |
| `RESIDENTIAL_ONLY` | Variable | `0` | 设为 `1` 严格只留确认的 `residential` 家宽（为空时绝不回退塞机房） |
| `PREFER_COUNTRIES` | Variable | `TW,JP,KR` | 偏好国家优先级（贯穿复检与精选；留空保持默认，设 `none` 清空） |
| `STABILITY_WINDOW_HOURS` | Variable | `72` | 节点/出口 IP 历史在线率与延迟波动窗口（小时，范围 `24`–`168`） |
| `IPINFO_TOKEN` | Secret | 空 | 可选免费档 ipinfo.io Token（缺省自动跳过） |
| `IPAPI_IS_KEY` | Secret | 空 | 可选 ipapi.is API Key（强烈建议在启用代理池/直连“纯净节点”判定时配置）。不带 key 时 ipapi.is 免费额度很快触发限流并返回空；无 key 或被限流时纯净判定自动降级为仅检查“住宅 + `fraud <= POOL_MAX_FRAUD`”，并在 `data.json` 标记 `flags_checked: false` |
| `IP_API_RPM` | env | `30` | `ip-api.com` 免费单查速率限制（次/分钟，最高 45） |
| `RDNS_TIMEOUT` | env | `1.5` | 反向 DNS（PTR）短超时秒数 |
| `EDT_DOMAIN` / `EDT_UUID` / `EDT_WS_PATH` | Secret | 空 / 空 / `/` | 配置后直出原生轻量 `clash.yaml` |
| `STATIC_LANDING` | Secret | 空 | 可选固定落地（`socks5://user:pass@host:port` / `http://` / `ss://` / `trojan://` / `host:port`），通过 Mihomo `dialer-proxy` 挂在 `🌉 住宅中转` 后 |
| `STATIC_LANDING_TYPE` | Variable | `socks5` | `STATIC_LANDING` 为简写 `host:port` 时的协议类型 |
| `STATIC_LANDING_NAME` | Variable | `🔗 固定落地` | 固定落地节点名称 |
| `STATIC_LANDING_USER` / `STATIC_LANDING_PASSWORD` | Secret | 空 | 简写 `host:port` 时的可选认证凭据 |
| `STATIC_LANDING_CIPHER` | Variable | `aes-256-gcm` | 固定落地为 Shadowsocks (`ss`) 时的加密方式 |
| `CUSTOM_DIRECT_DOMAINS` | Variable | 空 | 逗号分隔的自定义直连域名（写入 `clash.yaml`） |
| `CHECK_SAMPLES` / `CHECK_TIMEOUT` | env | `2` / `18` | Worker 采样次数与单次超时（秒） |
| `MIN_SPEED_MBPS` / `MAX_SESSIONS` / `MIN_UPTIME_MINUTES` | env | `15` / `80` / `30` | 预筛硬门槛（带宽/连接数/在线时长） |
| `MAX_WORKER_LATENCY_MS` / `MAX_JITTER_MS` | env | `5600` / `1200` | 全链实测延迟与抖动上限（ms） |
| `MAX_FRAUD_SCORE` | env | `45` | 多源综合欺诈分上限（`purity.fraud`，兼容旧 `scamalytics`） |
| `MAX_NODES_PER_COUNTRY` / `MAX_TOTAL_NODES` / `LITE_TOTAL_NODES` | env | `10` / `60` / `30` | 单国与全局精选输出规模上限 |
| `EDGE_PROBE` / `MAX_EDGE_HOSTS` | env | `1` / `12` | CF CIDR 校验测活开关与最终保留入口数量 |
| `SSTP_RESCUE` | env | `0` | 禁止空握手复活 Worker 失败僵尸节点 |
| `ENABLE_VPNTAIWAN` | Variable | `0` | 可选公开订阅补池开关（默认关闭，`0` 时输出与原流水线完全一致；`1` 时需配置 `CHECK_WORKER`/`DOMAIN`） |
| `VPNTAIWAN_FETCH_INTERVAL_HOURS` | Variable | `6` | `vpntaiwan` 订阅拉取缓存间隔（小时，建议 `6`–`24`，历史可用率保存在 `data.json`） |
| `VPNTAIWAN_COUNTRIES` | Variable | `TW,JP,KR` | `vpntaiwan` 允许的家宽目标地区（台湾优先） |
| `VPNTAIWAN_MAX_FAILS` | env | `3` | `vpntaiwan` 单个落地连续验证失败达到该次数自动下线 |
| `EXTRA_BAD_ASNS` | Variable | 空 | 逗号分隔的额外云厂商/机房黑名单 ASN（在内置 Google/Alibaba/GTHost/CF 等基础上追加） |
| `ENABLE_RESI_POOL` | Variable | `0` | 全球免费 Worker 落地池总开关（默认关闭，`0` 时输出逐字节不变；需配 `CHECK_WORKER`/`DOMAIN`） |
| `ENABLE_PROXIFLY` / `ENABLE_MONOSANS` / `ENABLE_PROXYSCRAPE` / `ENABLE_PROXMINT` | Variable | 均默认 `1` | 全球 Worker 落地池默认开启的 4 个高质源（`proxifly` 国家文件 / `monosans` / `proxyscrape v4 API` / `proxmint` 全量测不抽样） |
| `ENABLE_TRIO666` / `ENABLE_DPANGESTUW` / `ENABLE_GFPCOM` | Variable | `0` / `0` / `0` | 可选大池补充源（默认关闭；仅在定向挖掘 PH/TR 时建议开启） |
| `ENABLE_SSTP_EXTRA` | Variable | `0` | 额外公开 SSTP 纯净住宅增量源总开关（默认关闭，`0` 时输出逐字节不变；需配 `CHECK_WORKER`/`DOMAIN`） |
| `ENABLE_SSTP_KAKLABER` / `ENABLE_SSTP_F0RC3RUN` | Variable | `1` / `0` | `Kaklaber/sstp-list`（默认开）与 `F0rc3Run/sstp`（默认关，经 DoH 解析 `*.opengw.net`）；均按 IP 与 VPN Gate 去重并按 `POOL_MAX_FRAUD` 判纯净 |
| `POOL_COUNTRIES` | Variable | `*` | Worker 落地池目标国家（`*` 表示全球，最终以出口 IP 国家归类；排序沿用 `PREFER_COUNTRIES`） |
| `POOL_SAMPLE_CAP` | Variable | `700` | 每个 Worker 源每轮确定性抽样上限（按 `md5(协议://ip:port)` 排序取前 N，保证跨轮可算历史可用率） |
| `POOL_MAX_FRAUD` | Variable | `30` | 代理池与直连“纯净节点”欺诈分上限（SSTP 仍沿用 `MAX_FRAUD_SCORE=45`） |
| `POOL_STICKY` | Variable | `1` | 老节点防挤占开关：已发布且仍通过的老节点优先占名额，仅允许纯净新节点替换非纯净老节点 |
| `POOL_DROP_FAILS` | Variable | 自动（`>=24h` 给 `2`，其余 `1`） | 已发布节点连续失败下线阈值；显式设正整数可覆盖默认动态策略 |
| `POOL_COUNTRY_FILL` / `POOL_FILL_PER_COUNTRY` | Variable | `pure` / `1` | `pure` 仅发布纯净节点；设为 `fill` 时，某国无纯净节点允许补 `POOL_FILL_PER_COUNTRY` 个欺诈分 `<= MAX_FRAUD_SCORE` 的机房/未知节点点亮该国（出现纯净节点时立即替换） |
| `RESI_POOL_MAX_PER_COUNTRY` / `RESI_POOL_MAX_TOTAL` | Variable | `3` / `40` | Worker 落地池单国发布上限与全球总发布上限 |
| `SITE_CHECK` | Variable | `0` | 设为 `1` 时对所有国家出口统一检测 `chatgpt.com`/`gemini.google.com`/`claude.ai`（仅淘汰明确封区，CF 403 挑战页只记录不淘汰） |
| `CHECK_WORKER_BASE` | Secret/env | 自动从 `CHECK_WORKER` 推导 | Worker 基址（去掉 query），供 `socks5`/`http`/`https` 全链复测使用，不破坏 SSTP 原逻辑 |
| `ENABLE_DIRECT_NODES` | Variable | `0` | 直连协议节点总开关（默认关闭，`0` 时不下载不启动 `mihomo`、不生成 `nodes-direct.txt`；开启后绝不影响 `nodes.txt`/`nodes-lite.txt`/`clash.yaml`） |
| `ENABLE_DIRECT_ZMXOO` / `ENABLE_DIRECT_VPNTAIWAN` / `ENABLE_DIRECT_NIREVIL` / `ENABLE_DIRECT_ERMAOZI` / `ENABLE_DIRECT_4N0NYMOU3` / `ENABLE_DIRECT_ROOSTERKID` / `ENABLE_DIRECT_AU1RXX` | Variable | 均默认 `1` | 直连协议默认开启的 7 个长期高稳源（其中 `Au1rxx` 的 `country-gap` 全量测、`all-verified`+`network/isp` 走 `DIRECT_SAMPLE_CAP`） |
| `ENABLE_DIRECT_SOLISPIRIT` | Variable | `0` | 可选按国家目录拉取 `SoliSpirit/v2ray-configs`（每国最多 12 条，目录列表缓存 24h） |
| `DIRECT_SAMPLE_CAP` | Variable | `350` | 每个直连源每轮按节点 key 确定性排序的抽样上限 |
| `DIRECT_RESIDENTIAL_ONLY` | Variable | 跟随 `POOL_COUNTRY_FILL` | 设为 `1` 等价于直连部分强制 `POOL_COUNTRY_FILL=pure`；未设时统一跟随 `POOL_COUNTRY_FILL` |
| `DIRECT_SUB_B64` | Variable | `1` | 直连订阅 `nodes-direct.txt` 默认采用标准 Base64 编码输出（兼容 Mihomo/Clash/Shadowrocket/v2rayN，不暴露明文链接） |
| `MIHOMO_VERSION` | Variable | `v1.19.34` | Actions 临时下载 `mihomo` 检测工具的固定版本号（仅测活使用，不做链式、不写入产物） |

---

## TODO（暂不实现，待观察后评估）

- **Cloudflare Worker 原生 AnyTLS 客户端**：在 Worker（edgetunnel / CheckSocks5）内基于 `connect()` + TLS 实现 AnyTLS 会话分帧与填充，以支持 `vpntaiwan` 与 `zmxoo.xyz` 订阅中解析到台湾 HiNet（`AS3462`）与香港 Netvigator 的 AnyTLS/VLESS 真家宽节点。等确认这类节点能稳定存活多日后再评估立项。
