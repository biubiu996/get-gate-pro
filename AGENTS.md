# AGENTS.md

Guidance for Codex and other coding agents working in this repository (`get-gate-pro`).

## 1. Repository Purpose & Architecture

Automated VPN Gate SSTP node collector, verifier, Cloudflare Anycast edge validator, and lightweight Mihomo/Clash exporter designed to run hourly on GitHub Actions and publish private node lists via GitHub Pages.

### Key Files
- `vpngate.py`: Pipeline entrypoint (fetch -> prefilter -> verify -> edge pool -> purity/quality -> curate -> write outputs).
- `config.py`: Immutable `Config` dataclass and all default thresholds/env vars. **Keep tuning defaults here** (single source of truth; avoid duplicating threshold overrides in `.github/workflows/check.yml`).
- `sources.py`: Fetches VPN Gate CSV/mirror, parses SSTP(TCP) nodes while preserving `speed_mbps`, `sessions`, `uptime_min`, `vpngate_score`.
- `checker.py`:
  - Direct mode (`CHECK_WORKER` / Secret `DOMAIN`): concurrent multi-sample Cloudflare Worker full-tunnel SSTP checks.
  - Hybrid upstream mode (`UPSTREAM_DATA_URL`): strips `sstp_probe`-only zombies, restores real `worker_latency_ms`, balances candidates round-robin across countries, and runs live 2-sample TLS + `SSTP_DUPLEX_POST` liveness checks.
- `edge.py`: 3-tier Cloudflare edge pool: Tier 1 self-measured (`LOCAL_CF_IPS` / `LOCAL_CF_CSV` [XIU2 `CloudflareSpeedTest`] / `LOCAL_CF_IPS_URL`, locked at front in user-measured order) -> Tier 2 cross-source voted public APIs (`090227`, `030101`, `ymyuuu`, `bestcf`, `ZhiXuanWang`, `wetest.vip`, `HostMonit`, `uouin`) -> Tier 3 `edge_hosts.txt`, with strict Cloudflare CIDR + TCP/TLS validation. Helper CLI: `tools/local_cf_bench.py`.
- `purity.py`: Zero-cost multi-source IP purity aggregator (`ip-api.com` rate-limited/batch, `ipapi.is` with 402/429 circuit-breaker, optional free `ipinfo.io`, `Scamalytics`, `rDNS`) outputting `schema: 2` (`purity`, `fraud`, `scamalytics`, `sources`) + `quality_100` / `quality` (`Q0–Q10`), and re-classifying nodes with multi-source evidence.
- `output.py`: Applies `RESIDENTIAL_ONLY`, `PREFER_COUNTRIES` (`TW,JP,KR`), strict `F -> Q -> unlock -> latency` ranking, round-robin multi-country curation, Taiwan (`TW`) count logging/stats (`stats.tw_counts`), and writes `data.json`, `index.html`, `nodes.txt`, `nodes-lite.txt`, and optional `clash.yaml`.
- `clash_export.py` & `clash/edgetunnel-lite-override.js`: Native lightweight Mihomo/Clash YAML builder (including optional `STATIC_LANDING` via Mihomo `dialer-proxy` chained behind residential transit) and client override script (`.mrs` binary rulesets, no `load-balance` storms, AI/streaming region isolation).
- `state.py`: Previous-run state loader, blacklist handling (`blacklist.txt`), and 24–72h rolling per-node & per-exit-IP uptime/latency-stddev stability window (`stability_score`).
- `.github/workflows/check.yml`: Hourly + manual (`workflow_dispatch`) CI & GitHub Pages deployment workflow using `uv`.
- `tests/test_pipeline.py`: Unit tests + native `mihomo` config validation (when `mihomo-smart` is available locally).

## 2. Development & Verification Commands (`uv` Only)

Always use **`uv`** for Python environment management and execution:

```bash
# Install / sync dependencies
uv sync

# Run unit tests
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
  - Example: `172.67.67.89:443#日本-住宅-01-F0-Q10$sstp://vpn:vpn@vpn123456.opengw.net:443`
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
  - Select verification candidates round-robin per country (`checker.py`, `MAX_CHECK_NODES=200`) so high-volume countries (JP/KR) never starve smaller countries.
  - Curate outputs with balanced caps (`MAX_NODES_PER_COUNTRY=10`, `MAX_TOTAL_NODES=60`, `LITE_TOTAL_NODES=30` round-robin) and exclude only `CN` in `output.py`.
- **Isolate restricted countries at the Clash rule-group layer** (`clash_export.py`, `clash/edgetunnel-lite-override.js`), not by stripping them from `nodes.txt`:
  - `🚀 节点选择` (or manual full-country selector): includes **all** published countries.
  - `🤖 AI & Antigravity` and `⚡ 自动优选`: **must exclude** AI-restricted regions (`CN, HK, MO, RU, IR, BY, KP, SY, CU, VE`).
  - `📺 国际流媒体`: **must exclude** streaming-restricted regions (`CN, RU, IR, BY, KP, SY, CU`).

### 3.4 Clash / Mihomo Performance Invariants
- Never use `load-balance` on large node pools; use `url-test` with `lazy: true` and `interval: 600`.
- Prefer MetaCubeX `.mrs` binary rule-providers over large inline rule lists.
- Keep `profile.store-fake-ip: false` (avoids macOS APFS fsync DNS stalls), `tun.mtu: 1400` (mobile/hotspot friendly), and domestic/WeChat/banking direct rules + `fake-ip-filter`.

## 4. GitHub Actions & Pages Notes

- Keep Pages deployment actions on modern versions (`actions/checkout@v7`, `astral-sh/setup-uv@v6`, `actions/configure-pages@v6`, `actions/upload-pages-artifact@v5`, `actions/deploy-pages@v5`). Older `upload-pages-artifact@v3` + `deploy-pages@v4` fails artifact lookup on current runners.
- Only edit `.github/workflows/check.yml` when CI steps themselves change (modifying workflow files requires the `workflow` OAuth scope).
- Required/optional GitHub Actions Secrets:
  - `SECRET_KEY` (strongly recommended): fixed random 16–64 char key (`[A-Za-z0-9_-]`) isolating published files under `/<SECRET_KEY>/`.
  - `DOMAIN` (recommended): CheckSocks5 Cloudflare Worker endpoint for independent 2-sample full-tunnel verification.
  - `UPSTREAM_DATA_URL` (fallback when `DOMAIN` is unset): upstream `data.json` URL for hybrid live SSTP re-verification.
  - `EDT_DOMAIN`, `EDT_UUID`, `EDT_WS_PATH` (optional): enables direct `clash.yaml` export.

## 5. Privacy & Security Guardrails (Strict)

This repository's **source code is public**, while **generated subscription/node URLs must stay private**.

- **NEVER commit, log, or paste into any tracked file**:
  - Actual `SECRET_KEY`, `DOMAIN` (Worker URL), `UPSTREAM_DATA_URL`, `EDT_DOMAIN`, `EDT_UUID`, or proxy subscription tokens.
  - Personal/private domains, home server hostnames/IPs, or local filesystem paths (`/Users/...`, `/home/...`).
  - Real personal email addresses or account credentials.
- **Verify root-path isolation**: when `SECRET_KEY` is configured, all generated outputs live strictly in `public/<SECRET_KEY>/`; root `/` and `/nodes.txt` must return `HTTP 404`.
- **Log sanitization**: route any path or URL containing `SECRET_KEY` through `config.mask_secret()` before logging.
- **Commit hygiene**:
  - Run a privacy grep across tracked files before every push to confirm zero leaked secrets, UUIDs, tokens, or personal emails.
  - Use a neutral/noreply Git author & committer identity; for GitHub Web UI edits, ensure **Keep my email addresses private** is enabled in account settings.
