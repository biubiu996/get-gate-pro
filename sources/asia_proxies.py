"""亚洲免费公开代理池采集器 (proxifly/free-proxy-list + monosans/proxy-list).

架构约束:
  1. 严格保持纯 edgetunnel 链路: 客户端 -> CF 优选入口 -> Worker -> `$socks5://` / `$http://` / `$https://` 落地
  2. 默认关闭 (`ENABLE_ASIA_PROXIES=0`), 开启后必须配置 `CHECK_WORKER` (Secret `DOMAIN`), 绝不从 Runner 直连测代理
  3. 只保留 `socks5` / `http` / `https` (剔除 Worker 不支持的 `socks4` 等协议)
  4. 不信任代理池国家标签: 入口按 `RESI_ASNS` 白名单预筛, 经 Worker 连续 >=2 次全链测通后, 对**真实出口 IP**再次执行
     `RESI_ASNS` 白名单 + `BAD_ASNS` 黑名单 + rDNS + `purity.py` + 真实出口国家校验
  5. 每国最多保留 `ASIA_PROXIES_MAX_PER_COUNTRY` (默认 3) 个, 标注公开代理池 (仅限测试, 勿登录账号), 绝不排默认首位
"""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests

import checker
import purity
from config import Config
from logsetup import get
from sources import vpntaiwan

log = get("ASIA PROXIES")

ASIA_ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"socks5", "http", "https"})

_COUNTRY_NAME = {
    "TW": "Taiwan",
    "JP": "Japan",
    "KR": "Korea",
    "SG": "Singapore",
    "HK": "Hong Kong",
}


def _download_capped_json(
    url: str,
    session: requests.Session,
    *,
    timeout: float,
    max_bytes: int,
) -> Any | None:
    """带超时与体积上限的安全 JSON 下载."""
    try:
        with session.get(
            url,
            timeout=timeout,
            stream=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        ) as resp:
            if resp.status_code != 200:
                log.info("拉取返回 HTTP %s: %s", resp.status_code, url)
                return None
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    log.info("跳过超大代理列表 (>%d bytes): %s", max_bytes, url)
                    return None
                chunks.append(chunk)
            return json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
    except Exception as exc:
        log.info("拉取失败 (%s): %s: %s", url, type(exc).__name__, exc)
        return None


def _is_global_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
        return bool(ip.is_global)
    except ValueError:
        return False


def _proxy_id(protocol: str, host: str, port: int, auth: str) -> str:
    digest = hashlib.sha256(f"{protocol.lower()}|{host.strip().lower()}|{int(port)}|{auth}".encode("utf-8")).hexdigest()[:16]
    return f"apx:{digest}"


def parse_monosans_proxies(
    payload: Any,
    allowed_countries: list[str],
    extra_bad_asns: frozenset[int] = frozenset(),
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """解析 monosans/proxy-list 的 proxies.json (自带预检出口 IP 与 ASN).

    仅保留协议在 socks5/http/https、出口国家在目标亚洲列表、且 ASN 严格命中 RESI_ASNS 白名单的节点.
    """
    counts = {"raw": 0, "dialable_proto": 0, "target_cc": 0, "resi_asn": 0}
    if not isinstance(payload, list):
        return [], counts

    allowed_set = {c.upper() for c in allowed_countries}
    out: list[dict[str, Any]] = []
    counts["raw"] = len(payload)

    for row in payload:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("protocol") or "").strip().lower()
        if proto not in ASIA_ALLOWED_PROTOCOLS:
            continue
        counts["dialable_proto"] += 1

        host = str(row.get("host") or "").strip()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not host or not (1 <= port <= 65535) or not _is_global_ip(host):
            continue

        geo = row.get("geolocation") if isinstance(row.get("geolocation"), dict) else {}
        country_obj = geo.get("country") if isinstance(geo.get("country"), dict) else {}
        cc = str(country_obj.get("iso_code") or "").strip().upper()
        if allowed_set and cc not in allowed_set:
            continue
        counts["target_cc"] += 1

        asn_obj = row.get("asn") if isinstance(row.get("asn"), dict) else {}
        asn_num = checker.parse_asn(asn_obj.get("autonomous_system_number"))
        if not vpntaiwan.is_residential_whitelist_asn(asn_num, extra_bad_asns):
            continue
        counts["resi_asn"] += 1

        user = str(row.get("username") or "").strip()
        pwd = str(row.get("password") or "").strip()
        landing_url = vpntaiwan.build_landing_url(proto, host, port, user, pwd)
        if not landing_url:
            continue

        exit_ip = str(row.get("exit_ip") or host).strip()
        org = str(asn_obj.get("autonomous_system_organization") or "").strip()
        auth = f"{user}:{pwd}" if (user or pwd) else ""
        out.append(
            {
                "node_id": _proxy_id(proto, host, port, auth),
                "protocol": proto,
                "host": host,
                "port": port,
                "link": landing_url,
                "ip": exit_ip,
                "entry_ip": host,
                "reported_exit_ip": exit_ip,
                "entry_asn": asn_num,
                "entry_org": org,
                "country_code": cc,
                "country": _COUNTRY_NAME.get(cc, cc),
                "pool": "monosans",
                "source": "asia_proxies",
                "source_type": "public_proxy_pool",
                "source_label": "公开代理池 (monosans，仅限测试，勿登录账号)",
                "public_subscription": True,
            }
        )

    return out, counts


def parse_proxifly_country(payload: Any, declared_cc: str) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """解析 proxifly/free-proxy-list 的 countries/{CC}/data.json (仅保留 socks5/http/https 裸公网 IP)."""
    counts = {"raw": 0, "dialable_proto": 0}
    if not isinstance(payload, list):
        return [], counts

    counts["raw"] = len(payload)
    out: list[dict[str, Any]] = []
    cc_u = declared_cc.strip().upper()

    for row in payload:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("protocol") or "").strip().lower()
        if proto not in ASIA_ALLOWED_PROTOCOLS:
            continue
        counts["dialable_proto"] += 1

        host = str(row.get("ip") or "").strip()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not host or not (1 <= port <= 65535) or not _is_global_ip(host):
            continue

        landing_url = vpntaiwan.build_landing_url(proto, host, port)
        if not landing_url:
            continue

        out.append(
            {
                "node_id": _proxy_id(proto, host, port, ""),
                "protocol": proto,
                "host": host,
                "port": port,
                "link": landing_url,
                "ip": host,
                "entry_ip": host,
                "declared_country": cc_u,
                "anonymity": str(row.get("anonymity") or "").strip().lower(),
                "proxifly_score": int(row.get("score") or 0),
                "pool": "proxifly",
                "source": "asia_proxies",
                "source_type": "public_proxy_pool",
                "source_label": "公开代理池 (proxifly，仅限测试，勿登录账号)",
                "public_subscription": True,
            }
        )

    return out, counts


def prefilter_and_merge_candidates(
    monosans_cands: list[dict[str, Any]],
    proxifly_raw: list[dict[str, Any]],
    cfg: Config,
    session: requests.Session,
    *,
    ip_cache: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """对 proxifly 做批量 ASN 白名单预筛, 与 monosans 去重合并并按台湾/HiNet/monosans 优先级排序."""
    ip_cache = {} if ip_cache is None else ip_cache
    allowed_cc = {c.upper() for c in (cfg.asia_proxies_countries or ["TW", "JP", "KR"])}

    # 1. 批量查询 proxifly 入口 IP 的真实 ASN 与国家 (不信 proxifly 的目录国家名)
    pf_ips = [item["entry_ip"] for item in proxifly_raw if item.get("entry_ip")]
    missing_ips = [ip for ip in dict.fromkeys(pf_ips) if ip not in ip_cache]
    if missing_ips:
        batch = purity.fetch_ip_api_batch(missing_ips, session, cfg.purity_timeout)
        ip_cache.update(batch)

    proxifly_resi: list[dict[str, Any]] = []
    for item in proxifly_raw:
        meta = ip_cache.get(item["entry_ip"]) or {}
        asn_num = checker.parse_asn(meta.get("asn") or meta.get("as"))
        if not vpntaiwan.is_residential_whitelist_asn(asn_num, cfg.extra_bad_asns):
            continue
        real_cc = str(meta.get("country_code") or "").strip().upper()
        if not real_cc and asn_num in checker.TW_RESI_ASNS:
            real_cc = "TW"
        if allowed_cc and real_cc not in allowed_cc:
            continue
        proxifly_resi.append(
            {
                **item,
                "entry_asn": asn_num,
                "entry_org": str(meta.get("org") or meta.get("isp") or "").strip(),
                "country_code": real_cc,
                "country": _COUNTRY_NAME.get(real_cc, real_cc),
            }
        )

    # 2. 按 node_id (protocol, host, port, auth) 去重合并 (monosans 优先保留)
    merged: dict[str, dict[str, Any]] = {}
    for item in monosans_cands + proxifly_resi:
        nid = str(item["node_id"])
        if nid not in merged:
            merged[nid] = dict(item)
        else:
            existing = merged[nid]
            pools = set(existing.get("pools") or [existing.get("pool")])
            pools.add(item.get("pool"))
            existing["pools"] = sorted(p for p in pools if p)

    candidates = list(merged.values())

    # 3. 并发补查 rDNS PTR (识别 HiNet 动态家宽, 剔除学术/云 PTR, 避免串行等待超时)
    ptr_map: dict[str, str | None] = {}
    unique_ptr_ips = list(dict.fromkeys((c.get("reported_exit_ip") or c["entry_ip"]) for c in candidates))
    if unique_ptr_ips:
        with ThreadPoolExecutor(max_workers=min(8, len(unique_ptr_ips))) as pool:
            futs = {pool.submit(checker.lookup_rdns, ip, cfg.rdns_timeout): ip for ip in unique_ptr_ips}
            for fut in as_completed(futs):
                ip = futs[fut]
                try:
                    ptr_map[ip] = fut.result()
                except Exception:
                    ptr_map[ip] = None

    filtered: list[dict[str, Any]] = []
    for cand in candidates:
        ptr = ptr_map.get(cand.get("reported_exit_ip") or cand["entry_ip"])
        if ptr and any(pat.search(ptr) for pat in checker._BAD_RDNS_PATTERNS):
            continue
        cand["entry_ptr"] = ptr
        cand["hinet_ptr"] = vpntaiwan.is_hinet_dynamic_ptr(ptr)
        filtered.append(cand)

    pref_order = {c.upper(): idx for idx, c in enumerate(cfg.asia_proxies_countries or ["TW", "JP", "KR"])}
    filtered.sort(
        key=lambda c: (
            0 if c.get("entry_asn") in checker.TW_RESI_ASNS else 1,
            pref_order.get(str(c.get("country_code") or "").upper(), 9),
            0 if c.get("hinet_ptr") else 1,
            0 if c.get("pool") == "monosans" else 1,
            0 if c.get("protocol") == "socks5" else 1,
            c["host"],
        )
    )

    stats = {
        "monosans_resi": len(monosans_cands),
        "proxifly_resi": len(proxifly_resi),
        "merged_resi": len(filtered),
    }
    return filtered, stats


def collect_and_verify(
    cfg: Config,
    session: requests.Session,
    previous_state: dict[str, Any] | None = None,
    *,
    now: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """拉取 proxifly + monosans 亚洲代理池 -> ASN 白名单预筛 -> Worker 连续>=2次全链验证 -> 出口复验 + 每国<=3限流."""
    prev = dict(previous_state) if isinstance(previous_state, dict) else {}
    history: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("history") or {}).items() if isinstance(v, dict)
    }
    ts_now = int(time.time()) if now is None else int(now)

    if not cfg.enable_asia_proxies:
        return [], prev

    if not cfg.worker_check_url:
        log.info("ENABLE_ASIA_PROXIES=1 但未配置 CHECK_WORKER (Secret DOMAIN), 禁止 Runner 直连测代理, 已跳过")
        return [], prev

    target_countries = [c.upper() for c in (cfg.asia_proxies_countries or ["TW", "JP", "KR"])]

    # 1. 拉取 monosans/proxy-list
    mono_payload = _download_capped_json(
        cfg.monosans_url,
        session,
        timeout=cfg.asia_proxies_timeout,
        max_bytes=cfg.asia_proxies_max_bytes,
    )
    mono_cands, mono_counts = parse_monosans_proxies(mono_payload, target_countries, cfg.extra_bad_asns)

    # 2. 按国家拉取 proxifly/free-proxy-list
    pf_raw_all: list[dict[str, Any]] = []
    pf_total_raw = 0
    pf_total_dialable = 0
    base_pf = cfg.proxifly_base_url.rstrip("/")
    for cc in target_countries:
        url = f"{base_pf}/{cc}/data.json"
        pf_payload = _download_capped_json(
            url,
            session,
            timeout=cfg.asia_proxies_timeout,
            max_bytes=cfg.asia_proxies_max_bytes,
        )
        rows, c_stats = parse_proxifly_country(pf_payload, cc)
        pf_raw_all.extend(rows)
        pf_total_raw += c_stats["raw"]
        pf_total_dialable += c_stats["dialable_proto"]

    # 3. ASN 白名单预筛与去重合并
    candidates, merge_stats = prefilter_and_merge_candidates(mono_cands, pf_raw_all, cfg, session)

    # 4. 跳过连续失败 >= asia_proxies_max_fails 的失活代理并按上限截断 Worker 探测预算
    active: list[dict[str, Any]] = []
    retired = 0
    for cand in candidates:
        rec = history.get(str(cand["node_id"])) or {}
        if int(rec.get("fail_streak") or 0) >= cfg.asia_proxies_max_fails:
            retired += 1
            continue
        active.append(cand)
    if cfg.asia_proxies_max_check > 0 and len(active) > cfg.asia_proxies_max_check:
        active = active[: cfg.asia_proxies_max_check]

    log.info(
        "亚洲代理池抓取汇总: monosans(总=%d/可拨=%d/亚洲=%d/家宽ASN=%d) + proxifly(总=%d/可拨=%d/家宽ASN=%d) -> 合并去重=%d (跳过连败=%d, 提交Worker=%d)",
        mono_counts["raw"],
        mono_counts["dialable_proto"],
        mono_counts["target_cc"],
        mono_counts["resi_asn"],
        pf_total_raw,
        pf_total_dialable,
        merge_stats["proxifly_resi"],
        merge_stats["merged_resi"],
        retired,
        len(active),
    )

    if not active:
        return [], {
            "last_run_ts": ts_now,
            "last_counts": {**merge_stats, "submitted": 0, "verified": 0},
            "history": history,
        }

    # 5. 必须走 CHECK_WORKER 且强制连续 >=2 次采样通过 ("连续两次测通才发布")
    strict_cfg = dataclasses.replace(cfg, check_samples=max(2, cfg.check_samples))
    worker_results = checker.check_all(active, session, strict_cfg)
    checker.filter_usable_results(worker_results, {}, strict_cfg)
    purity.annotate(worker_results, [], strict_cfg)

    allowed_cc_set = set(target_countries)
    passed_all: list[dict[str, Any]] = []

    for item in worker_results:
        nid = str(item.get("node_id") or "")
        rec = history.get(nid) or {"seen": 0, "ok": 0, "fail_streak": 0}
        rec["seen"] = int(rec.get("seen") or 0) + 1
        rec["last"] = ts_now

        ok = False
        if item.get("success") and len(item.get("latency_samples") or []) >= 2:
            exit_info = item.get("exit") or {}
            exit_ip = str(exit_info.get("ip") or "").strip()
            purity_info = item.get("purity") or {}
            exit_asn = checker.parse_asn(exit_info.get("asn") or purity_info.get("asn"))
            exit_ptr = purity_info.get("rdns") or checker.lookup_rdns(exit_ip, cfg.rdns_timeout)
            exit_cc = str(exit_info.get("country_code") or "").strip().upper()
            if not exit_cc and exit_asn in checker.TW_RESI_ASNS:
                exit_cc = "TW"
            fraud = purity.effective_fraud(item)
            bad_ptr = bool(exit_ptr and any(pat.search(exit_ptr) for pat in checker._BAD_RDNS_PATTERNS))

            # 严格以 Worker 实测真实出口 IP + 出口国家 + ASN 白名单 + 多源住宅判定为准
            if (
                exit_ip
                and not bad_ptr
                and vpntaiwan.is_residential_whitelist_asn(exit_asn, cfg.extra_bad_asns)
                and item.get("residential") == "residential"
                and (not allowed_cc_set or exit_cc in allowed_cc_set)
                and (
                    cfg.max_fraud_score <= 0
                    or not isinstance(fraud, (int, float))
                    or fraud <= cfg.max_fraud_score
                )
            ):
                ok = True
                hinet_ptr = vpntaiwan.is_hinet_dynamic_ptr(exit_ptr) or bool(item.get("hinet_ptr"))
                item["country_code"] = exit_cc
                item["country"] = _COUNTRY_NAME.get(exit_cc, exit_info.get("country") or exit_cc)
                item["exit_ptr"] = exit_ptr
                item["hinet_ptr"] = hinet_ptr
                item["source"] = "asia_proxies"
                item["source_type"] = "public_proxy_pool"
                item["public_subscription"] = True
                if hinet_ptr and isinstance(item.get("quality_100"), (int, float)):
                    item["quality_100"] = min(100, int(item["quality_100"]) + 5)

        if ok:
            rec["ok"] = int(rec.get("ok") or 0) + 1
            rec["fail_streak"] = 0
            rec["last_ok"] = ts_now
            item["asia_proxy_uptime_rate"] = round(rec["ok"] / max(1, rec["seen"]), 3)
            passed_all.append(item)
        else:
            rec["fail_streak"] = int(rec.get("fail_streak") or 0) + 1
            rec["last_fail"] = ts_now

        rec["uptime_rate"] = round(rec["ok"] / max(1, rec["seen"]), 3)
        history[nid] = rec

    # 6. 每国最多保留 asia_proxies_max_per_country (默认 3) 个最纯净低延迟家宽
    by_cc: dict[str, list[dict[str, Any]]] = {}
    for node in passed_all:
        cc = str(node.get("country_code") or "?").upper()
        by_cc.setdefault(cc, []).append(node)

    selected: list[dict[str, Any]] = []
    cap = max(1, int(cfg.asia_proxies_max_per_country or 3))
    for cc in target_countries:
        group = by_cc.get(cc, [])
        group.sort(
            key=lambda n: (
                purity.effective_fraud(n) if purity.effective_fraud(n) is not None else 999,
                -(int(n.get("quality") or 0)),
                0 if n.get("hinet_ptr") else 1,
                int(n.get("worker_latency_ms") or 99999),
            )
        )
        selected.extend(group[:cap])

    cutoff = ts_now - cfg.stats_ttl_days * 24 * 3600
    for k in [key for key, val in history.items() if int(val.get("last") or 0) < cutoff]:
        history.pop(k, None)

    log.info(
        "亚洲代理池 Worker 验证完成: 提交=%d | 连续2次+真实出口家宽通过=%d -> 每国<=%d 精选保留=%d",
        len(active),
        len(passed_all),
        cap,
        len(selected),
    )
    for node in selected:
        exit_info = node.get("exit") or {}
        fraud = purity.effective_fraud(node)
        log.info(
            "  [通过/%s] %s %s:%d | 真实出口=%s (%s) | ASN=AS%s (%s) | PTR=%s | 延迟=%sms (抖动=%sms) | F=%s Q=%s",
            node.get("pool") or "pool",
            node.get("protocol"),
            node.get("host"),
            node.get("port"),
            exit_info.get("ip") or "-",
            node.get("country_code"),
            checker.parse_asn(exit_info.get("asn") or (node.get("purity") or {}).get("asn")) or "-",
            exit_info.get("org") or "-",
            node.get("exit_ptr") or "-",
            node.get("worker_latency_ms"),
            node.get("jitter_ms"),
            fraud if fraud is not None else "-",
            node.get("quality") if node.get("quality") is not None else "-",
        )

    new_state = {
        "last_run_ts": ts_now,
        "last_counts": {
            **merge_stats,
            "submitted": len(active),
            "verified": len(passed_all),
            "selected": len(selected),
        },
        "history": history,
    }
    return selected, new_state
