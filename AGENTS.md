# AGENTS.md

Guidance for Codex, Claude Code, Antigravity, and other coding agents working in or deploying `get-gate-pro`.

## 1. Repository Purpose & Architecture

Automated zero-cost VPN Gate SSTP node collector, verifier, multi-source IP purity & residential classifier, 3-tier Cloudflare Anycast edge selector, 24–72h stability ranker, and lightweight Mihomo/Clash exporter designed to run hourly on GitHub Actions and publish private node lists via GitHub Pages.

### Key Files
- `vpngate.py`: Pipeline entrypoint (fetch -> prefilter -> verify -> edge pool -> purity/quality -> curate -> write outputs).
- `config.py`: Immutable `Config` dataclass and all default thresholds/env vars. **Keep tuning defaults here** (single source of truth; avoid hardcoding threshold overrides in `.github/workflows/check.yml`). Empty strings from unset GitHub Actions `${{ vars.* }}` must cleanly fall back to defaults (e.g., `PREFER_COUNTRIES=""` -> `["TW", "JP", "KR"]`; pass `"none"` to explicitly clear).
- `sources/` package (`sources/__init__.py`, `sources/vpngate_source.py`, `sources/proxy_pool.py`, `sources/vpntaiwan.py`, `sources/asia_proxies.py`):
  - `sources/vpngate_source.py` (re-exported at top-level `sources`): Fetches VPN Gate CSV/mirror, parses SSTP(TCP) nodes while preserving `speed_mbps`, `sessions`, `uptime_min`, `vpngate_score`.
  - `sources/proxy_pool.py` (opt-in via `ENABLE_RESI_POOL=1`, default `0`): Unified 5-source residential proxy pool (`proxifly` 9-country `data.txt`, `monosans` `proxies.json`, `trio666`, `dpangestuw`, opt-in `gfpcom` HTTP) for 9 countries (`TW,JP,KR,HK,SG,PH,TR,DE,BO`). Uses 24h-cached `ipdeny` CIDR index + `POOL_SAMPLE_CAP=1500/country`, 500-concurrent 4s asyncio TCP prefilter, strict-TLS-verified `cloudflare.com/cdn-cgi/trace` exit test (30s timeout, `<=60` concurrency, instant 24h blacklist on cert error/MITM), `{CHECK_WORKER_BASE}/check?{proto}=` Worker re-check, strict `RESI_ASNS` whitelist (incl. HK/PH/TR/DE/BO) + rDNS bonus + `purity.py` + optional `SITE_CHECK=1` (records CF 403 challenge without dropping; drops explicit geo-blocks), 2-consecutive-runs (`>=10min`) publish gate, 1-fail unpublish, 24-run `<50%` 24h blacklist, unified `RESI_POOL_MAX_PER_COUNTRY=3` / `RESI_POOL_MAX_TOTAL=12`, zero-carry-over retention, and shared `output.format_node_entries()` naming (`国家-类型-序号-F-Q`) without extra prefixes.
  - `sources/vpntaiwan.py` & `sources/asia_proxies.py`: Legacy opt-in modules kept backward-compatible (`ENABLE_VPNTAIWAN=0`, `ENABLE_ASIA_PROXIES=0`).
- `checker.py`:
  - Direct mode (`CHECK_WORKER` / Secret `DOMAIN`): concurrent multi-sample Cloudflare Worker full-tunnel SSTP checks.
  - Hybrid upstream mode (`UPSTREAM_DATA_URL`): strips `sstp_probe`-only zombies, restores real `worker_latency_ms`, prioritizes `PREFER_COUNTRIES` + round-robin country balance, and runs live 2-sample TLS + `SSTP_DUPLEX_POST` liveness checks.
  - Strict network classifier `classify_network()`: ASN allowlist/blocklist (incl. Taiwan HiNet AS3462 / `Data Communication Business Group`), multi-source hosting/proxy consensus, short-timeout rDNS, and org keywords.
- `edge.py` & `optimal_apis.txt`: 3-tier Cloudflare edge pool:
  - **Tier 1 (highest priority)**: User's local broadband measurements (`LOCAL_CF_IPS`, `LOCAL_CF_CSV` for `XIU2/CloudflareSpeedTest` `result.csv`, `LOCAL_CF_IPS_URL`), locked in user-measured order so overseas GitHub Runners never override local ISP routing.
  - **Tier 2**: Cross-source voted public CF APIs (`090227`, `030101`, `ymyuuu`, `bestcf`, `ZhiXuanWang`, `wetest.vip`, `HostMonit`, `uouin`) with safe HTML/JSON/POST parsing and CF CIDR validation.
  - **Tier 3**: Static fallback `edge_hosts.txt`.
- `tools/local_cf_bench.py`: Zero-dependency local broadband CF edge benchmarker (`--bench --interface <nic>` binds to physical NIC via macOS `IP_BOUND_IF=25` / Linux `SO_BINDTODEVICE` to bypass Clash TUN, or `--csv result.csv` to import `XIU2/CloudflareSpeedTest`).
- `purity.py`: Zero-cost multi-source IP purity aggregator (`ip-api.com` official batch + rate-limited fallback, `ipapi.is` with 402/429 circuit-breaker, optional free `ipinfo.io`, `Scamalytics`, `rDNS`) outputting `schema: 2` (`purity`, `fraud`, `scamalytics`, `sources`) + `quality_100` / `quality` (`Q0–Q10`) and re-classifying nodes with multi-source evidence.
- `state.py`: Previous-run state loader (accepts `purity.fraud` even without `scamalytics`), blacklist handling (`blacklist.txt`), and 24–72h rolling per-node & per-exit-IP uptime/latency-stddev stability window (`stability_score`).
- `direct.py` (opt-in via `ENABLE_DIRECT_NODES=1`, default `0`): Separate direct-connect protocol node collector & verifier (`zmxoo.xyz` default ON via `ENABLE_DIRECT_ZMXOO=1`; `vpntaiwan` default OFF via `ENABLE_DIRECT_VPNTAIWAN=0`). Supports `vless`/`vmess`/`trojan`/`ss`(no plugin)/`anytls`/`hysteria2`/`hy2`/`socks5`/`http`/`https` (skips & counts `wireguard`/`hysteria v1`/`ss+plugin`). Temporarily downloads/runs pinned `MIHOMO_VERSION` (`v1.19.34`, `linux-amd64-compatible`) strictly as a local verification tool (no TUN, no system proxy, never chained, never in outputs) with `mode: global`, DoH DNS (`https://1.1.1.1/dns-query`), per-node `127.0.0.1:20000+i` socks listeners (auto-shifts if local ports busy), `-t` bad-proxy pruning (up to 60 retries), and 40-concurrent 25s `socks5h` trace. Exit IP is authoritative (server host stripped during purity check) -> `checker.classify_network()` -> `purity.annotate()` -> `DIRECT_RESIDENTIAL_ONLY=1` -> 2-consecutive-pass publish / 1-fail unpublish -> outputs `nodes-direct.txt` only (never enters `nodes.txt`/`nodes-lite.txt`/`clash.yaml`) using shared `output.format_node_label()` continuing `(country, kind)` counters after `nodes.txt`, with `data.json["direct"]` metadata (no raw share links) and zero-carry-over retention.
- `output.py`: Applies `RESIDENTIAL_ONLY`, `PREFER_COUNTRIES` (`TW,JP,KR`), strict `F -> Q -> unlock -> stability -> latency` ranking, round-robin multi-country curation, Taiwan (`TW`) count logging/stats (`stats.tw_counts`), shared `format_node_label()` / `count_nodes_by_country_kind()`, and writes `data.json`, `index.html`, `nodes.txt`, `nodes-lite.txt`, optional `clash.yaml`, and optional `nodes-direct.txt`.
- `clash_export.py` & `clash/edgetunnel-lite-override.js`: Native lightweight Mihomo/Clash YAML builder (including optional `STATIC_LANDING` via Mihomo `dialer-proxy` chained behind `🌉 住宅中转`) and client override script (`.mrs` binary rulesets, no `load-balance` storms, AI/streaming region isolation).
- `.github/workflows/check.yml`: Hourly + manual (`workflow_dispatch`) CI & GitHub Pages deployment workflow using `uv`.
- `tests/test_pipeline.py`: Unit tests + native `mihomo` config validation (when `mihomo-smart` is available locally).

## 2. Development & Verification Commands (`uv` Only)

Always use **`uv`** for Python environment management and execution:

```bash
# Install / sync dependencies
uv sync

# Run full unit test suite
uv run pytest -v

# Syntax & rule-group isolation check for the Clash JS override
node -e '
const fs = require("fs"), vm = require("vm");
const ctx = {};
vm.runInNewContext(fs.readFileSync("clash/edgetunnel-lite-override.js", "utf8"), ctx);
const out = ctx.main({ proxies: [{name:"日本-住宅-01-F0-Q10"}, {name:"俄罗斯-住宅-01-F0-Q10"}] });
const g = Object.fromEntries(out["proxy-groups"].map(x => [x.name, x.proxies]));
if (!g["🚀 节点选择"].includes("俄罗斯-住宅-01-F0-Q10")) throw new Error("missing in main");
if (g["🤖 AI & Antigravity"].some(x => x.includes("俄罗斯"))) throw new Error("RU leaked to AI");
if (g["📺 国际流媒体"].some(x => x.includes("俄罗斯"))) throw new Error("RU leaked to Streaming");
console.log("OK");
'
```

Never write test artifacts into the repository working tree (use a temporary directory outside the repo via `PUBLIC_DIR`).

## 3. Core Domain Rules & Invariants (Do Not Break)

### 3.1 Node Naming, `F` / `Q` Definitions, and `01/02/03` Sorting
- **Line format**: `<edge_ip_or_host>:<port>#<国家>-<类型>-<序号>-F<欺诈分>-Q<综合分>$sstp://vpn:vpn@<host>:<port>`
  - Example: `172.64.229.7:443#日本-住宅-01-F0-Q10$sstp://vpn:vpn@vpn123456.opengw.net:443`
- **`F` (Fraud Score)**: Multi-source combined fraud score `purity.fraud` (`0–100`, **lower is cleaner**; falls back to legacy `purity.scamalytics` when `fraud` is absent). Default hard cap: `MAX_FRAUD_SCORE=45`.
- **Strict Residential Classification (`checker.classify_network`)**:
  - Order: `BAD_ASNS` -> `>=2` sources flagging hosting/proxy/datacenter -> `public-vpn*` -> research/academic/cloud rDNS -> `RESI_ASNS` (TW/JP/KR/US/EU ISPs, incl. HiNet AS3462 / `Data Communication Business Group`) -> residential rDNS (`dynamic-ip.hinet.net`, etc.) -> org keywords (DC before residential) -> single DC flag -> `unknown`.
  - **NEVER** classify `^vpn\d{5,}` hostnames or a single `is_datacenter=False` as `residential`.
  - `RESIDENTIAL_ONLY=1` drops all non-`residential` nodes without falling back to datacenter/unknown nodes.
  - `PREFER_COUNTRIES` (default `TW,JP,KR`) gets first priority in both `checker.check_from_upstream()` and `output.select_curated_nodes()`.
- **`Q` (Quality Score)**: Composite quality (`0–10`, **higher is better**):
  - Core formula: `0.45 * risk + 0.25 * type + 0.15 * latency + 0.15 * unlock_potential` (`residential` scores 10 for type & unlock; `datacenter` scores 4 & 1).
  - If live `speed_mbps > 0` is present, gently blend `15%` speed/load score (`0.85 * core + 0.15 * speed_load`). **Never penalize missing speed metadata** — clean `F0` residential nodes must score `Q9–Q10`.
- **Strict numbering & sorting priority (`01` = best)** in `output._node_sort_key` and `checker._cand_key`:
  1. Fraud score `F` ascending (unscored last)
  2. Quality score `Q` descending (`Q10` before `Q9`)
  3. Unlock/network type strength (`residential` > `unknown` > `datacenter`)
  4. Rolling 24–72h historical stability (`stability_score` descending: consistently online + low latency jitter beats a one-off fast node!)
  5. Real measured latency ascending
  6. `quality_100` descending -> `speed_mbps` descending

### 3.2 Real SSTP Full-Tunnel Latency & Liveness Calibration
- Cloudflare CheckSocks5 Workers typically execute from a US colo and run a complete SSTP handshake (`TCP + TLS + SSTP_DUPLEX_POST + PPP LCP/CHAP/IPCP + HTTP trace`).
  - Healthy US/CA nodes: `~1400–2500 ms`
  - Healthy JP/KR nodes (cross-Pacific): `~3000–4300 ms`
  - Healthy SEA/Oceania (TH/VN/ID/AU): `~4500–5400 ms`
- Keep `MAX_WORKER_LATENCY_MS` calibrated around `5600` and `MAX_JITTER_MS` around `1200`. Tightening `MAX_WORKER_LATENCY_MS` to `1800–4500` will silently drop Asia-Pacific and Southeast Asia countries.
- **Never** let `probe_latency_ms` overwrite `worker_latency_ms`, and keep `SSTP_RESCUE=0` by default so Worker-failed zombie nodes are never resurrected.
- Keep `edge.is_cloudflare_ip()` active to block non-Cloudflare CDN IPs (e.g. Akamai) and dead entries.

### 3.3 Multi-Country Diversity vs. AI/Streaming Rule-Group Isolation
- **Maximize country diversity in `nodes.txt`**:
  - Select verification candidates prioritizing `PREFER_COUNTRIES` then round-robin per country (`checker.py`, `MAX_CHECK_NODES=200`).
  - Curate outputs with balanced caps (`MAX_NODES_PER_COUNTRY=10`, `MAX_TOTAL_NODES=60`, `LITE_TOTAL_NODES=30`) and exclude only `CN` in `output.py`.
- **Isolate restricted countries at the Clash rule-group layer** (`clash_export.py`, `clash/edgetunnel-lite-override.js`), not by stripping them from `nodes.txt`:
  - `🚀 节点选择`: includes **all** published countries.
  - `🤖 AI & Antigravity` and `⚡ 自动优选`: **must exclude** AI-restricted regions (`CN, HK, MO, RU, IR, BY, KP, SY, CU, VE`).
  - `📺 国际流媒体`: **must exclude** streaming-restricted regions (`CN, RU, IR, BY, KP, SY, CU`).

### 3.4 Clash / Mihomo Performance & Licensing Invariants
- Never use `load-balance` on large node pools; use `url-test` with `lazy: true` and `interval: 600`.
- Prefer MetaCubeX `.mrs` binary rule-providers over large inline rule lists.
- Keep `profile.store-fake-ip: false` (avoids macOS APFS fsync DNS stalls), `tun.mtu: 1400` (mobile/hotspot friendly), and domestic/WeChat/banking direct rules + `fake-ip-filter`.
- **Zero paid dependencies & zero AGPL contamination**: keep dependencies minimal (`requests` + `PyYAML` for `yaml.safe_load` only), never embed or `curl | bash` third-party AGPL scripts (e.g. `xykt/IPQuality`), and never scrape private/anti-bot HTML pages.
- **Worker-dialable protocol discipline**: `edgetunnel` (`$` suffix) & `CheckSocks5` (`/check`) ONLY support `sstp://`, `socks5://`, `http://`, `https://`, `turn://`. Never output unsupported protocols (`anytls`, `vless`, `vmess`, `trojan`, `hysteria2`, `ss`) into `nodes.txt`, `nodes-lite.txt`, or `clash.yaml`. Direct-connect protocols live strictly in `direct.py` -> `nodes-direct.txt` (`ENABLE_DIRECT_NODES=0` default OFF, never chained with mihomo, and `nodes.txt`/`nodes-lite.txt`/`clash.yaml` stay byte-for-byte identical whether `ENABLE_DIRECT_NODES` is `0` or `1`).
- **Public subscription safety**: Mark `vpntaiwan` landings with `public_subscription: true` in `data.json` & `web/index.html`, never place them at default index 0 ahead of trusted SSTP nodes, and never write credentialed public landings outside a `SECRET_KEY`-isolated output path.

## 4. GitHub Actions & Pages Notes

- Keep Pages deployment actions on modern versions (`actions/checkout@v7`, `astral-sh/setup-uv@v6`, `actions/configure-pages@v6`, `actions/upload-pages-artifact@v5`, `actions/deploy-pages@v5`).
- **Two-job Pages pattern (`build` -> `deploy`)**: Separate `build` (which runs `vpngate.py` + `upload-pages-artifact@v5`) from `deploy` (`needs: build`, running `deploy-pages@v5`) to prevent single-job artifact API lookup races (`No artifacts named "github-pages"`) and duplicate-artifact errors when re-running failed deploys.
- Only edit `.github/workflows/check.yml` when CI steps themselves change (pushing workflow file edits via `git` requires the `workflow` OAuth scope).

## 4.1 Roadmap / TODO (Not Yet Implemented)
- **Worker-native AnyTLS client**: Implement AnyTLS inside the Cloudflare Worker (`connect()` + TLS + AnyTLS framing/padding) so HiNet `AS3462` (`*.dynamic-ip.hinet.net`) and HK Netvigator AnyTLS/VLESS residential landings seen in `vpntaiwan` and `zmxoo.xyz` can be dialed directly once multi-day stability is confirmed.

## 5. Privacy & Security Guardrails (Strict)

This repository's **source code is public**, while **generated subscription/node URLs must stay private**.

- **NEVER commit, log, or paste into any tracked file**:
  - Actual `SECRET_KEY`, `DOMAIN` (Worker URL), `UPSTREAM_DATA_URL`, `EDT_DOMAIN`, `EDT_UUID`, `STATIC_LANDING` host/credentials, `IPINFO_TOKEN`, `IPAPI_IS_KEY`, or proxy subscription tokens.
  - Personal/private domains, home server hostnames/IPs, or local filesystem paths (`/Users/...`, `/home/...`).
  - Real personal email addresses or account credentials.
- **Verify root-path isolation**: when `SECRET_KEY` is configured, all generated outputs live strictly in `public/<SECRET_KEY>/`; root `/` and `/nodes.txt` must return `HTTP 404`.
- **Log sanitization**: route any path or URL containing `SECRET_KEY` through `config.mask_secret()` before logging.
- **Commit hygiene**:
  - Run a privacy grep across tracked files before every push to confirm zero leaked secrets, UUIDs, tokens, or personal emails.
  - Use a neutral/noreply Git author & committer identity (e.g. `git -c user.name="agents" -c user.email="agents@openai.com"`); for GitHub Web UI edits, ensure **Keep my email addresses private** is enabled in GitHub email settings.

## 6. End-to-End Self-Deployment Playbook (For Agents Deploying a Fresh Instance)

When a user asks an agent to deploy an independent copy of `get-gate-pro` on their own GitHub account, follow these exact steps in order:

### Step 0 — Pre-flight Check & Minimal User Questions
1. Verify local tools: `gh auth status`, `uv --version`, `git --version`.
2. Ask the user only what cannot be inferred:
   - Target GitHub repository (`<owner>/<repo>`, fork or newly created repo).
   - Verification source: their CheckSocks5 Cloudflare Worker URL (`DOMAIN`) **or** an `UPSTREAM_DATA_URL` for hybrid live re-verification.
   - Optional flags: `RESIDENTIAL_ONLY` (`0` default vs `1` strict), `PREFER_COUNTRIES` (`TW,JP,KR` default), `EDT_DOMAIN`/`EDT_UUID` (if exporting `clash.yaml`), `STATIC_LANDING` (optional chained landing proxy).
   - Whether to benchmark their local broadband for `LOCAL_CF_IPS` now (strongly recommended).

### Step 1 — Create/Fork Repo & Enable GitHub Pages
1. Fork or push the repo cleanly (run `uv run pytest -v` and a privacy `git grep` before pushing).
2. Enable GitHub Pages with **GitHub Actions** source:
   ```bash
   gh api -X POST repos/<owner>/<repo>/pages -f build_type=workflow \
     || gh api -X PUT repos/<owner>/<repo>/pages -f build_type=workflow
   ```
3. Confirm `.github/workflows/check.yml` is present on the default branch.

### Step 2 — Generate `SECRET_KEY` & Configure Secrets / Variables
1. Generate a 32-char URL-safe random `SECRET_KEY` (store it only in a private local scratch file outside the repo or hand directly to the user — **never commit it**):
   ```bash
   SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
   ```
2. Set Secrets (never echo secrets into public logs):
   ```bash
   gh secret set SECRET_KEY -R <owner>/<repo> --body "$SECRET_KEY"
   # Set DOMAIN (preferred) OR UPSTREAM_DATA_URL:
   gh secret set DOMAIN -R <owner>/<repo> --body "<worker-url>"
   # Optional: EDT_DOMAIN, EDT_UUID, EDT_WS_PATH, IPINFO_TOKEN, IPAPI_IS_KEY, STATIC_LANDING*
   ```
3. Set Variables:
   ```bash
   gh variable set SITE_URL -R <owner>/<repo> --body "https://<owner>.github.io/<repo>"
   # Optional: RESIDENTIAL_ONLY, PREFER_COUNTRIES, STABILITY_WINDOW_HOURS, CUSTOM_DIRECT_DOMAINS
   ```

### Step 3 — Benchmark User's Real Broadband for Tier-1 `LOCAL_CF_IPS` (CRITICAL: Bypass Proxy!)
- **NEVER benchmark CF IPs through Clash TUN / VPN** — doing so measures the proxy VPS's route to Cloudflare, not the user's real broadband!
- Identify the user's active physical network interface (`route get 1.1.1.1` / `networksetup -listallhardwareports` on macOS, usually `en0`; `ip route` on Linux, usually `eth0`/`wlan0`).
- Run the zero-dependency benchmarker bound directly to the physical NIC (works **without** disabling or restarting Clash TUN!):
  ```bash
  uv sync
  # macOS (uses IP_BOUND_IF=25 to bypass TUN)
  uv run python tools/local_cf_bench.py --bench --interface en0 --limit 150 --top 12 --samples 3
  # Linux (uses SO_BINDTODEVICE)
  uv run python tools/local_cf_bench.py --bench --interface eth0 --limit 150 --top 12 --samples 3
  # Or import XIU2/CloudflareSpeedTest result.csv directly:
  uv run python tools/local_cf_bench.py --csv /path/to/result.csv --top 12
  ```
- Sanity-check that the benchmark truly bypassed the proxy (e.g. `/cdn-cgi/trace` via the bound interface returns the user's real `loc`, not the proxy VPS country, and filters out detoured colos like `FRA`/`AMS` in favor of nearby colos like `NRT`/`SIN`/`HKG`/`SJC`).
- Save the top 12 comma-separated IPs to GitHub Actions Variable `LOCAL_CF_IPS`:
  ```bash
  gh variable set LOCAL_CF_IPS -R <owner>/<repo> --body "<ip1,ip2,...>"
  ```

### Step 4 — Trigger Fresh Workflow Run & Verify Live Pages
1. Trigger a fresh run and wait for green completion:
   ```bash
   gh workflow run check.yml -R <owner>/<repo>
   # Find the new run ID and watch it:
   RUN_ID="$(gh run list --workflow=check.yml -R <owner>/<repo> -L 1 --json databaseId --jq '.[0].databaseId')"
   gh run watch "$RUN_ID" -R <owner>/<repo> --exit-status
   ```
   *(If `Deploy to GitHub Pages` hits a transient GitHub error, dispatch a **new** `gh workflow run check.yml`, never `gh run rerun --failed`.)*
2. Verify privacy isolation & live artifacts:
   - `curl -sS -o /dev/null -w "%{http_code}\n" "https://<owner>.github.io/<repo>/nodes.txt"` -> **MUST be `404`**.
   - `curl -sS "https://<owner>.github.io/<repo>/${SECRET_KEY}/nodes.txt" | head -n 5` -> **HTTP 200**, first edges match `LOCAL_CF_IPS`.
   - `curl -sS "https://<owner>.github.io/<repo>/${SECRET_KEY}/data.json"` -> **HTTP 200**, verify `stats.tw_counts`, `purity.schema == 2`, and `stability_score` / `uptime_72h`.

### Step 5 — Wire Client / Edgetunnel Safely (Never Lock User Out!)
1. **Edgetunnel integration**: paste `https://<owner>.github.io/<repo>/<SECRET_KEY>/nodes.txt` (standard Top 60) or `nodes-lite.txt` (Top 30) into edgetunnel's custom proxy list URL.
2. **Clash Party / Clash Verge Rev / Mihomo**:
   - Prefer consuming nodes via `proxy-providers` (`lazy: true`, `interval: 3600`).
   - **CRITICAL SAFETY RULE**: When refreshing nodes on a live machine, **ONLY call the provider refresh endpoint** (`PUT /providers/proxies/<provider-name>` on the Mihomo controller API / Unix socket, or click the provider's Refresh icon in UI). **NEVER restart Clash or reload the full configuration** unless the user explicitly asks, as doing so can disconnect the user's active proxy session.

### Step 6 — Hand Off Clean Summary to User
Provide the user with:
- Their private URLs (`/<SECRET_KEY>/nodes.txt`, `/<SECRET_KEY>/nodes-lite.txt`, `/<SECRET_KEY>/data.json`, and `/<SECRET_KEY>/clash.yaml` if enabled).
- Verification results (root 404 check, CI Run ID, node count & residential/datacenter/unknown breakdown, `LOCAL_CF_IPS` colos & RTT).
- Reminder on routine refresh: hourly Actions runs automatically; re-run `tools/local_cf_bench.py` and update `LOCAL_CF_IPS` only if ISP routes shift.
