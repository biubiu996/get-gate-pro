"""vpntaiwan 公开订阅抓取器: 只收 Cloudflare Worker (edgetunnel / CheckSocks5) 可直接拨号的台湾/日韩家宽落地.

经核对 cmliu/edgetunnel (_worker.js L432 & L6335) 与 cmliu/CF-Workers-CheckSocks5 (_worker.js L137-170):
  - Worker `$` 链式落地与 `/check` 接口仅支持 5 种协议:
      1. sstp://[user:pass@]host:port   (本项目主池 VPN Gate SSTP)
      2. socks5://[user:pass@]host:port (Clash type: socks5)
      3. http://[user:pass@]host:port   (Clash type: http, tls: false)
      4. https://[user:pass@]host:port  (Clash type: http + tls: true, 或 type: https)
      5. turn://[user:pass@]host:port   (极少见于 Clash YAML)
  - 认证部分若有 `@`, 必须为 `username:password` 双非空且不含 `#` 与空白; IPv6 须带方括号.
  - anytls / vless / vmess / trojan / hysteria2 / ss 一律跳过 (Worker 无法直拨),
    但会单独解析并统计其中命中台湾家宽 ASN (如 HiNet AS3462) 的节点作为未来 AnyTLS 客户端评估备选.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import requests
import yaml

import checker
import purity
from config import Config
from logsetup import get

log = get("VPNTAIWAN")

# 经 edgetunnel (_worker.js L432) 与 CheckSocks5 (_worker.js L139-169) 源码确认的 Worker 可直拨协议
WORKER_DIALABLE_SCHEMES: frozenset[str] = frozenset({"socks5", "http", "https", "turn"})
_UNSUPPORTED_SCHEMES: frozenset[str] = frozenset(
    {"anytls", "vless", "vmess", "trojan", "hysteria", "hysteria2", "hy2", "ss", "ssr", "tuic", "wireguard"}
)

_YAML_LINK_RE = re.compile(
    r"https?://vpntaiwan\.github\.io/uploads/(\d{4})/(\d{2})/(\d+)-(\d{8})\.yaml",
    re.I,
)
_UPDATE_TIME_RE = re.compile(r"更新时间\s*([0-9]{4}-[0-9]{2}-[0-9]{2}(?:\s+[0-9:]{5,8})?)")
_TW_NAME_RE = re.compile(r"(?:台湾|台灣|🇹🇼|taiwan|taipei|hinet|\btw\b)", re.I)
_HINET_PTR_RE = re.compile(r"(?:^|\.)dynamic-ip\.hinet\.net$", re.I)
_UNSAFE_CRED_RE = re.compile(r"[#\s\r\n\x00-\x1f\x7f]")

_COUNTRY_NAME = {
    "TW": "Taiwan",
    "JP": "Japan",
    "KR": "Korea",
}

_DOH_ENDPOINTS = (
    "https://1.1.1.1/dns-query",
    "https://dns.google/resolve",
)


def _download_capped_utf8(
    url: str,
    session: requests.Session,
    *,
    timeout: float,
    max_bytes: int,
) -> str | None:
    """带超时与体积上限的安全 HTTP 下载, 强制按 UTF-8 解码避免 ISO-8859-1 乱码."""
    try:
        with session.get(
            url,
            timeout=timeout,
            stream=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        ) as resp:
            if resp.status_code != 200:
                return None
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    log.info("跳过超大订阅文件 (>%d bytes): %s", max_bytes, url)
                    return None
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception as exc:
        log.info("下载失败 (%s): %s: %s", url, type(exc).__name__, exc)
        return None


def parse_readme_yaml_urls(readme_text: str) -> tuple[list[str], str]:
    """从 vpntaiwan README.md 提取最新一期的 0..4 号 yaml 链接和日期 (YYYYMMDD)."""
    if not readme_text:
        return [], ""
    first_line = readme_text.splitlines()[0] if readme_text.splitlines() else ""
    m_time = _UPDATE_TIME_RE.search(first_line)
    updated_hint = m_time.group(1).strip() if m_time else ""

    by_date: dict[str, dict[int, str]] = {}
    for matched in _YAML_LINK_RE.finditer(readme_text):
        idx = int(matched.group(3))
        ymd = matched.group(4)
        url = matched.group(0)
        by_date.setdefault(ymd, {})[idx] = url

    if not by_date:
        return [], updated_hint

    latest_ymd = max(by_date.keys())
    urls = [by_date[latest_ymd][i] for i in sorted(by_date[latest_ymd].keys())]
    return urls, latest_ymd


def discover_yaml_urls(
    cfg: Config,
    session: requests.Session,
    *,
    today: datetime | None = None,
) -> tuple[list[str], str]:
    """优先从 README.md 提取最新 yaml 链接; 失败时从今天往前回退最多 7 天."""
    readme = _download_capped_utf8(
        cfg.vpntaiwan_readme_url,
        session,
        timeout=cfg.vpntaiwan_timeout,
        max_bytes=512 * 1024,
    )
    if readme:
        urls, feed_date = parse_readme_yaml_urls(readme)
        if urls:
            log.info("从 README 发现最新订阅 (%s): %d 个 YAML", feed_date or "unknown", len(urls))
            return urls, feed_date

    # 回退: 从今天 (UTC+8) 往前回退最多 7 天探测 uploads/YYYY/MM/{0..4}-YYYYMMDD.yaml
    now_dt = today or datetime.now(timezone(timedelta(hours=8)))
    base = cfg.vpntaiwan_base_url.rstrip("/")
    for delta in range(8):
        day = now_dt - timedelta(days=delta)
        yyyy = day.strftime("%Y")
        mm = day.strftime("%m")
        ymd = day.strftime("%Y%m%d")
        probe_url = f"{base}/uploads/{yyyy}/{mm}/0-{ymd}.yaml"
        try:
            resp = session.head(probe_url, timeout=min(8.0, cfg.vpntaiwan_timeout), allow_redirects=True)
            if resp.status_code == 200:
                urls = [f"{base}/uploads/{yyyy}/{mm}/{i}-{ymd}.yaml" for i in range(5)]
                log.info("README 回退探测命中日期 %s: 5 个 YAML", ymd)
                return urls, ymd
        except Exception:
            continue

    log.info("vpntaiwan 订阅源当前不可用 (README 与近 7 天路径均未命中)")
    return [], ""


def normalize_proxy_scheme(proxy: dict[str, Any]) -> str:
    """将 Clash proxy 的 type (+ tls 标志) 规范为协议名."""
    raw_type = str(proxy.get("type") or "").strip().lower()
    if raw_type == "http" and proxy.get("tls") is True:
        return "https"
    if raw_type == "socks":
        return "socks5"
    return raw_type


def build_landing_url(scheme: str, server: str, port: int, username: str = "", password: str = "") -> str | None:
    """按 edgetunnel (_worker.js L432/L6335) 精确格式构建 `$<scheme>://[user:pass@]host:port`.

    规则:
      - 只允许 WORKER_DIALABLE_SCHEMES (socks5 / http / https / turn)
      - 保留原始域名 (动态 IP 变化时域名会自动更新)
      - 认证若存在则必须 username 和 password 双非空 (edgetunnel L6348 要求), 且不含 # 或空白
      - IPv6 须带方括号
    """
    scheme = (scheme or "").strip().lower()
    if scheme not in WORKER_DIALABLE_SCHEMES:
        return None
    host = (server or "").strip()
    if not host or _UNSAFE_CRED_RE.search(host) or "/" in host:
        return None
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port_num <= 65535):
        return None

    # IPv6 字面量必须加方括号
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if ip_obj.version == 6:
            host = f"[{ip_obj.compressed}]"
    except ValueError:
        pass

    user = str(username or "").strip()
    pwd = str(password or "").strip()
    if user or pwd:
        # edgetunnel L6348: authPart 必须同时有 username 和 password
        if not (user and pwd):
            return None
        if _UNSAFE_CRED_RE.search(user) or _UNSAFE_CRED_RE.search(pwd) or ":" in user or "@" in user or "@" in pwd:
            return None
        auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}@"
    else:
        auth = ""

    return f"{scheme}://{auth}{host}:{port_num}"


def proxy_node_id(scheme: str, server: str, port: int, account: str) -> str:
    """基于 (scheme, server, port, 账号) 生成稳定匿名节点 ID (不把明文密码写入统计键)."""
    raw = f"{scheme.lower()}|{server.strip().lower()}|{int(port)}|{account}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"vpntw:{digest}"


def parse_clash_proxies(yaml_text: str) -> list[dict[str, Any]]:
    """严格使用 yaml.safe_load 解析 Clash 订阅的 proxies 列表 (绝不执行订阅内容)."""
    if not yaml_text or not yaml_text.strip():
        return []
    try:
        doc = yaml.safe_load(yaml_text)
    except Exception as exc:
        log.info("YAML 解析失败 (已跳过): %s", exc)
        return []
    if not isinstance(doc, dict):
        return []
    proxies = doc.get("proxies")
    if not isinstance(proxies, list):
        return []
    return [item for item in proxies if isinstance(item, dict)]


def dedupe_and_partition_proxies(
    raw_proxies: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """按 (type, server, port, 账号) 去重, 并拆分为 Worker 可拨协议 与 跳过协议."""
    seen: set[tuple[str, str, int, str]] = set()
    dialable: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    counts = {
        "raw_total": len(raw_proxies),
        "deduped_total": 0,
        "labeled_tw": 0,
        "dialable": 0,
        "skipped_unsupported": 0,
        "skipped_invalid_auth": 0,
    }

    for proxy in raw_proxies:
        scheme = normalize_proxy_scheme(proxy)
        server = str(proxy.get("server") or "").strip()
        try:
            port = int(proxy.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not scheme or not server or not (1 <= port <= 65535):
            continue

        username = str(proxy.get("username") or "").strip()
        password = str(proxy.get("password") or "").strip()
        uuid_val = str(proxy.get("uuid") or "").strip()
        account = f"{username}:{password}" if (username or password) else uuid_val

        dedupe_key = (scheme, server.lower(), port, account)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        counts["deduped_total"] += 1

        raw_name = str(proxy.get("name") or "").strip()
        is_labeled_tw = bool(_TW_NAME_RE.search(raw_name))
        if is_labeled_tw:
            counts["labeled_tw"] += 1

        record = {
            "node_id": proxy_node_id(scheme, server, port, account),
            "protocol": scheme,
            "host": server,  # 保留原始域名!
            "port": port,
            "raw_name": raw_name[:80],
            "labeled_tw": is_labeled_tw,
            "username": username,
            "password": password,
        }

        if scheme in WORKER_DIALABLE_SCHEMES:
            landing_url = build_landing_url(scheme, server, port, username, password)
            if not landing_url:
                counts["skipped_invalid_auth"] += 1
                continue
            record["link"] = landing_url
            dialable.append(record)
            counts["dialable"] += 1
        else:
            skipped.append(record)
            counts["skipped_unsupported"] += 1

    return dialable, skipped, counts


def _is_global_ipv4(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
        return ip.version == 4 and ip.is_global
    except ValueError:
        return False


def resolve_doh_a(
    host: str,
    session: requests.Session,
    cache: dict[str, list[str]],
    timeout: float = 5.0,
) -> list[str]:
    """通过 Cloudflare / Google DoH 解析 A 记录 (带缓存, 过滤私网/回环防 SSRF)."""
    key = (host or "").strip().lower().strip("[]")
    if not key:
        return []
    if key in cache:
        return cache[key]

    try:
        ip_obj = ipaddress.ip_address(key)
        res = [ip_obj.compressed] if (ip_obj.version == 4 and ip_obj.is_global) else []
        cache[key] = res
        return res
    except ValueError:
        pass

    ips: list[str] = []
    for endpoint in _DOH_ENDPOINTS:
        try:
            resp = session.get(
                endpoint,
                params={"name": key, "type": "A"},
                headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"},
                timeout=timeout,
            )
            if resp.status_code != 200:
                continue
            payload = resp.json()
            for ans in payload.get("Answer") or []:
                if isinstance(ans, dict) and int(ans.get("type") or 0) == 1:
                    data = str(ans.get("data") or "").strip()
                    if _is_global_ipv4(data) and data not in ips:
                        ips.append(data)
            if ips:
                break
        except Exception:
            continue

    cache[key] = ips
    return ips


def is_residential_whitelist_asn(
    asn: Any,
    extra_bad_asns: frozenset[int] = frozenset(),
) -> bool:
    """严格 ASN 白名单判定: 必须命中 RESI_ASNS 且绝不命中 BAD_ASNS / extra_bad_asns."""
    asn_num = checker.parse_asn(asn)
    if asn_num is None:
        return False
    if asn_num in checker.BAD_ASNS or asn_num in extra_bad_asns:
        return False
    return asn_num in checker.RESI_ASNS


def is_hinet_dynamic_ptr(ptr: str | None) -> bool:
    return bool(ptr and _HINET_PTR_RE.search(ptr.strip().rstrip(".")))


def _lookup_ip_meta_batch(
    ips: list[str],
    cfg: Config,
    session: requests.Session,
    ip_cache: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """复用项目现有 ip-api batch (+ 可选 ipinfo 回退) 批量查 ASN/国家/运营商并缓存."""
    missing = [ip for ip in dict.fromkeys(ips) if ip and ip not in ip_cache]
    if missing:
        batch = purity.fetch_ip_api_batch(missing, session, cfg.purity_timeout)
        for ip, info in batch.items():
            ip_cache[ip] = info

        # 若 batch 未返回且配置了免费 IPINFO_TOKEN, 逐个回退查询 (限额小, 只补缺失项)
        if cfg.ipinfo_token:
            still_missing = [ip for ip in missing if ip not in ip_cache][:25]
            for ip in still_missing:
                info = purity.query_ipinfo(ip, session, cfg.purity_timeout, token=cfg.ipinfo_token)
                if info:
                    ip_cache[ip] = info

    return {ip: ip_cache[ip] for ip in ips if ip in ip_cache}


def _resolve_hosts_parallel(
    hosts: list[str],
    session: requests.Session,
    doh_cache: dict[str, list[str]],
    timeout: float = 5.0,
) -> None:
    unique_hosts = [h for h in dict.fromkeys(h.strip().lower() for h in hosts if h) if h not in doh_cache]
    if not unique_hosts:
        return
    with ThreadPoolExecutor(max_workers=min(12, len(unique_hosts))) as pool:
        futures = {pool.submit(resolve_doh_a, h, session, doh_cache, timeout): h for h in unique_hosts}
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception:
                pass


def prefilter_by_asn_whitelist(
    dialable: list[dict[str, Any]],
    skipped: list[dict[str, Any]],
    cfg: Config,
    session: requests.Session,
    *,
    doh_cache: dict[str, list[str]] | None = None,
    ip_cache: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """DoH 解析 + 严格 ASN 白名单预筛 (只收 RESI_ASNS, 台湾优先, 丢弃云厂商 ASN).

    同时检查被跳过的非 Worker 协议里解析到台湾家宽 ASN 的节点 (作为未来 AnyTLS 评估备选).
    """
    doh_cache = {} if doh_cache is None else doh_cache
    ip_cache = {} if ip_cache is None else ip_cache
    allowed_cc = set(cfg.vpntaiwan_countries or ["TW", "JP", "KR"])

    # 1. 对全部 Worker 可拨节点 + 跳过的台湾标记/anytls 节点执行 DoH 解析
    skipped_to_inspect = [
        item for item in skipped if item.get("labeled_tw") or item.get("protocol") == "anytls"
    ]
    all_hosts = [item["host"] for item in dialable] + [item["host"] for item in skipped_to_inspect]
    _resolve_hosts_parallel(all_hosts, session, doh_cache, timeout=min(6.0, cfg.vpntaiwan_timeout))

    all_ips: list[str] = []
    for h in all_hosts:
        for ip in doh_cache.get(h.strip().lower(), []):
            if ip not in all_ips:
                all_ips.append(ip)
    _lookup_ip_meta_batch(all_ips, cfg, session, ip_cache)

    # 2. 筛选 Worker 可拨节点: 必须严格命中 RESI_ASNS (台湾/日韩优先)
    candidates: list[dict[str, Any]] = []
    for item in dialable:
        ips = doh_cache.get(item["host"].strip().lower(), [])
        if not ips:
            continue
        entry_ip = ips[0]
        meta = ip_cache.get(entry_ip) or {}
        asn_num = checker.parse_asn(meta.get("asn") or meta.get("as"))
        if not is_residential_whitelist_asn(asn_num, cfg.extra_bad_asns):
            continue

        cc = str(meta.get("country_code") or "").strip().upper()
        if not cc and asn_num in checker.TW_RESI_ASNS:
            cc = "TW"
        if allowed_cc and cc and cc not in allowed_cc:
            continue

        ptr = checker.lookup_rdns(entry_ip, cfg.rdns_timeout)
        hinet_bonus = is_hinet_dynamic_ptr(ptr)
        cand = {
            **item,
            "ip": entry_ip,
            "entry_ip": entry_ip,
            "entry_asn": asn_num,
            "entry_org": str(meta.get("org") or meta.get("isp") or ""),
            "entry_ptr": ptr,
            "hinet_ptr": hinet_bonus,
            "country_code": cc or ("TW" if asn_num in checker.TW_RESI_ASNS else "TW"),
            "country": _COUNTRY_NAME.get(cc, cc or "Taiwan"),
            "source": "vpntaiwan",
            "source_type": "public_subscription",
            "source_label": "公开订阅 (vpntaiwan)",
            "public_subscription": True,
        }
        candidates.append(cand)

    # 台湾家宽优先, HiNet 动态 PTR 加分排最前
    pref_order = {c: idx for idx, c in enumerate(cfg.vpntaiwan_countries or ["TW", "JP", "KR"])}
    candidates.sort(
        key=lambda c: (
            0 if c["entry_asn"] in checker.TW_RESI_ASNS else 1,
            pref_order.get(c["country_code"], 9),
            0 if c.get("hinet_ptr") else 1,
            c["host"],
        )
    )

    # 3. 统计被跳过的非 Worker 协议中命中台湾家宽 ASN 的备选 (供未来 AnyTLS 评估)
    tw_skipped_candidates: list[dict[str, Any]] = []
    for item in skipped_to_inspect:
        ips = doh_cache.get(item["host"].strip().lower(), [])
        if not ips:
            continue
        entry_ip = ips[0]
        meta = ip_cache.get(entry_ip) or {}
        asn_num = checker.parse_asn(meta.get("asn") or meta.get("as"))
        if asn_num in checker.TW_RESI_ASNS and is_residential_whitelist_asn(asn_num, cfg.extra_bad_asns):
            ptr = checker.lookup_rdns(entry_ip, cfg.rdns_timeout)
            tw_skipped_candidates.append(
                {
                    "protocol": item["protocol"],
                    "host": item["host"],
                    "port": item["port"],
                    "entry_ip": entry_ip,
                    "asn": asn_num,
                    "org": str(meta.get("org") or meta.get("isp") or ""),
                    "ptr": ptr,
                    "hinet_ptr": is_hinet_dynamic_ptr(ptr),
                }
            )

    return candidates, tw_skipped_candidates


def _serialize_cached_candidate(cand: dict[str, Any], include_credentials: bool) -> dict[str, Any]:
    """序列化缓存候选; 未设 SECRET_KEY 时绝不落盘账号密码."""
    link = str(cand.get("link") or "")
    if not include_credentials and "@" in link:
        # 仅保留无账号链接或放弃缓存带密节点
        return {}
    return {
        "node_id": cand.get("node_id"),
        "protocol": cand.get("protocol"),
        "host": cand.get("host"),
        "port": int(cand.get("port") or 0),
        "link": link,
        "ip": cand.get("ip") or cand.get("entry_ip") or "",
        "entry_ip": cand.get("entry_ip") or "",
        "entry_asn": cand.get("entry_asn"),
        "entry_org": cand.get("entry_org") or "",
        "entry_ptr": cand.get("entry_ptr"),
        "hinet_ptr": bool(cand.get("hinet_ptr")),
        "country_code": cand.get("country_code") or "TW",
        "country": cand.get("country") or "Taiwan",
        "source": "vpntaiwan",
        "source_type": "public_subscription",
        "source_label": "公开订阅 (vpntaiwan)",
        "public_subscription": True,
    }


def collect_and_verify(
    cfg: Config,
    session: requests.Session,
    previous_vpntw_state: dict[str, Any] | None = None,
    *,
    now: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """主入口: 拉取/复用缓存 -> DoH+ASN 白名单预筛 -> Worker 全链验证 -> 出口 ASN+purity 二次校验.

    源不可用、未配置 CHECK_WORKER 或当期 0 合格节点时均安全返回空列表, 绝不抛致命错误影响主流水线.
    """
    prev = dict(previous_vpntw_state) if isinstance(previous_vpntw_state, dict) else {}
    history: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("history") or {}).items() if isinstance(v, dict)
    }
    ts_now = int(time.time()) if now is None else int(now)

    if not cfg.enable_vpntaiwan:
        return [], prev

    if not cfg.worker_check_url:
        log.info("ENABLE_VPNTAIWAN=1 但未配置 CHECK_WORKER (Secret DOMAIN), 禁止 Runner 直连落地, 已跳过本轮验证")
        return [], prev

    interval_sec = max(0.0, float(cfg.vpntaiwan_fetch_interval_hours)) * 3600.0
    last_fetch = int(prev.get("last_fetch_ts") or 0)
    cached_cands = [c for c in (prev.get("candidates") or []) if isinstance(c, dict) and c.get("link")]

    feed_date = str(prev.get("feed_date") or "")
    summary_counts = dict(prev.get("last_counts") or {})
    tw_skipped_candidates: list[dict[str, Any]] = list(prev.get("tw_skipped_candidates") or [])
    used_cache = False

    if interval_sec > 0 and last_fetch > 0 and (ts_now - last_fetch) < interval_sec and cached_cands:
        candidates = [dict(c) for c in cached_cands]
        used_cache = True
        log.info(
            "复用 %s 期缓存 (距上次拉取 %.1fh < %.1fh): 待 Worker 复检候选 %d 个 (跳过的台湾家宽备选 %d 个)",
            feed_date or "cached",
            (ts_now - last_fetch) / 3600.0,
            cfg.vpntaiwan_fetch_interval_hours,
            len(candidates),
            len(tw_skipped_candidates),
        )
    else:
        urls, feed_date = discover_yaml_urls(cfg, session)
        raw_proxies: list[dict[str, Any]] = []
        for url in urls:
            text = _download_capped_utf8(
                url,
                session,
                timeout=cfg.vpntaiwan_timeout,
                max_bytes=cfg.vpntaiwan_max_bytes,
            )
            if text:
                raw_proxies.extend(parse_clash_proxies(text))

        dialable, skipped, counts = dedupe_and_partition_proxies(raw_proxies)
        candidates, tw_skipped_candidates = prefilter_by_asn_whitelist(dialable, skipped, cfg, session)
        summary_counts = {
            **counts,
            "asn_resi_matched": len(candidates),
            "tw_skipped_resi": len(tw_skipped_candidates),
        }
        last_fetch = ts_now
        log.info(
            "订阅抓取汇总 (%s): 抓到总数=%d (去重=%d, 标台湾=%d) | Worker可拨协议=%d | 跳过不支持协议=%d (其中台湾家宽ASN备选=%d) | 家宽ASN命中=%d",
            feed_date or "none",
            counts["raw_total"],
            counts["deduped_total"],
            counts["labeled_tw"],
            counts["dialable"],
            counts["skipped_unsupported"],
            len(tw_skipped_candidates),
            len(candidates),
        )
        for cand in tw_skipped_candidates[:8]:
            log.info(
                "  [未来 AnyTLS/协议扩展备选] %s %s:%d -> %s | AS%s (%s) | PTR=%s%s",
                cand["protocol"],
                cand["host"],
                cand["port"],
                cand["entry_ip"],
                cand["asn"],
                cand["org"] or "-",
                cand["ptr"] or "-",
                " [HiNet动态]" if cand.get("hinet_ptr") else "",
            )

    # 跳过连续失败 >= vpntaiwan_max_fails 的失活落地
    active_candidates: list[dict[str, Any]] = []
    retired_count = 0
    for cand in candidates:
        nid = str(cand.get("node_id") or "")
        rec = history.get(nid) or {}
        if int(rec.get("fail_streak") or 0) >= cfg.vpntaiwan_max_fails:
            retired_count += 1
            continue
        active_candidates.append(cand)
    if retired_count:
        log.info("连续失败下线: 跳过 %d 个连续失败 >=%d 次的 vpntaiwan 落地", retired_count, cfg.vpntaiwan_max_fails)

    if not active_candidates:
        new_state = {
            "last_fetch_ts": last_fetch,
            "feed_date": feed_date,
            "last_counts": {**summary_counts, "worker_verified": 0},
            "candidates": [],
            "tw_skipped_candidates": tw_skipped_candidates[:20],
            "history": history,
        }
        log.info(
            "vpntaiwan 本轮结束: 家宽ASN命中=%d | Worker全链验证通过=0 | 因协议不支持跳过的台湾家宽备选=%d",
            len(candidates),
            len(tw_skipped_candidates),
        )
        return [], new_state

    # 走现有 CHECK_WORKER 全链验证 (2 次采样中位数 + 抖动 + 出口 IP)
    worker_results = checker.check_all(active_candidates, session, cfg)

    # 沿用现有延迟/抖动/无出口门控 + 多源 purity 评分
    checker.filter_usable_results(worker_results, {}, cfg)
    purity.annotate(worker_results, [], cfg)

    allowed_cc = set(cfg.vpntaiwan_countries or ["TW", "JP", "KR"])
    verified: list[dict[str, Any]] = []

    for item in worker_results:
        nid = str(item.get("node_id") or "")
        rec = history.get(nid) or {"seen": 0, "ok": 0, "fail_streak": 0}
        rec["seen"] = int(rec.get("seen") or 0) + 1
        rec["last"] = ts_now

        passed = False
        if item.get("success"):
            exit_info = item.get("exit") or {}
            exit_ip = str(exit_info.get("ip") or "").strip()
            purity_info = item.get("purity") or {}
            exit_asn = checker.parse_asn(exit_info.get("asn") or purity_info.get("asn"))
            exit_ptr = purity_info.get("rdns") or checker.lookup_rdns(exit_ip, cfg.rdns_timeout)
            exit_cc = str(exit_info.get("country_code") or item.get("country_code") or "").strip().upper()
            if not exit_cc and exit_asn in checker.TW_RESI_ASNS:
                exit_cc = "TW"

            # 出口 IP 必须严格通过 ASN 白名单 + 住宅判定 (入口家宽但出口非家宽一律丢弃!)
            if (
                exit_ip
                and is_residential_whitelist_asn(exit_asn, cfg.extra_bad_asns)
                and item.get("residential") == "residential"
                and (not allowed_cc or exit_cc in allowed_cc)
            ):
                passed = True
                hinet_ptr = is_hinet_dynamic_ptr(exit_ptr) or bool(item.get("hinet_ptr"))
                item["country_code"] = exit_cc
                item["country"] = _COUNTRY_NAME.get(exit_cc, exit_info.get("country") or exit_cc)
                item["exit_ptr"] = exit_ptr
                item["hinet_ptr"] = hinet_ptr
                item["source"] = "vpntaiwan"
                item["source_type"] = "public_subscription"
                item["source_label"] = "公开订阅 (vpntaiwan)"
                item["public_subscription"] = True
                if hinet_ptr:
                    # HiNet 动态家宽 PTR 加分 (温和微调 quality_100, 不破坏 F/Q 体系)
                    if isinstance(item.get("quality_100"), (int, float)):
                        item["quality_100"] = min(100, int(item["quality_100"]) + 5)

        if passed:
            rec["ok"] = int(rec.get("ok") or 0) + 1
            rec["fail_streak"] = 0
            rec["last_ok"] = ts_now
            item["vpntaiwan_uptime_rate"] = round(rec["ok"] / max(1, rec["seen"]), 3)
            verified.append(item)
        else:
            rec["fail_streak"] = int(rec.get("fail_streak") or 0) + 1
            rec["last_fail"] = ts_now

        rec["uptime_rate"] = round(rec["ok"] / max(1, rec["seen"]), 3)
        history[nid] = rec

    # 清理过期历史 (7 天未见)
    cutoff = ts_now - cfg.stats_ttl_days * 24 * 3600
    for k in [key for key, val in history.items() if int(val.get("last") or 0) < cutoff]:
        history.pop(k, None)

    log.info(
        "vpntaiwan Worker 全链验证汇总%s: 家宽ASN候选=%d | Worker全链通过=%d | 跳过台湾家宽备选=%d",
        " (缓存复用)" if used_cache else "",
        len(active_candidates),
        len(verified),
        len(tw_skipped_candidates),
    )
    for node in verified:
        exit_info = node.get("exit") or {}
        fraud = purity.effective_fraud(node)
        log.info(
            "  [通过] %s %s:%d | 出口IP=%s | ASN=AS%s (%s) | PTR=%s | 延迟=%sms (抖动=%sms) | F=%s Q=%s | 历史可用率=%.0f%%",
            node.get("protocol"),
            node.get("host"),
            node.get("port"),
            exit_info.get("ip") or "-",
            checker.parse_asn(exit_info.get("asn") or (node.get("purity") or {}).get("asn")) or "-",
            exit_info.get("org") or "-",
            node.get("exit_ptr") or "-",
            node.get("worker_latency_ms"),
            node.get("jitter_ms"),
            fraud if fraud is not None else "-",
            node.get("quality") if node.get("quality") is not None else "-",
            float(node.get("vpntaiwan_uptime_rate") or 1.0) * 100.0,
        )

    include_creds = bool(cfg.secret_key)
    cached_out = [
        ser
        for c in active_candidates
        if (ser := _serialize_cached_candidate(c, include_credentials=include_creds))
    ]
    new_state = {
        "last_fetch_ts": last_fetch,
        "feed_date": feed_date,
        "last_counts": {**summary_counts, "worker_verified": len(verified)},
        "candidates": cached_out,
        "tw_skipped_candidates": tw_skipped_candidates[:20],
        "history": history,
    }
    return verified, new_state
