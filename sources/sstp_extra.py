"""额外 SSTP 公开来源采集与全链验证器 (sources/sstp_extra.py).

架构与要求 (第 9 节):
  1. 默认关闭 (`ENABLE_SSTP_EXTRA=0`), 关闭时零侵入、产物逐字节不变
  2. 支持两个 GitHub 公开 SSTP 列表 (每源独立开关, 单源失败不影响 VPN Gate 与其他来源):
     - Kaklaber/sstp-list (`ENABLE_SSTP_KAKLABER=1`, 默认开)
     - F0rc3Run/sstp (`ENABLE_SSTP_F0RC3RUN=0`, 默认关; `*.opengw.net` 域名经 DoH 解析为 IP, 绝不走本机 DNS)
  3. 出口 IP 以 SSTP 服务器 IP 为准, 与 VPN Gate 按 IP 合并去重 (同 IP 多端口只留检测通过的第一个)
  4. 检测流程沿用现有 SSTP 探测 (TLS + SSTP_DUPLEX_POST) -> Worker 全链复测 -> classify_network + purity
     纯净判定与 POOL_MAX_FRAUD (默认 30) 一致
  5. 产出按纯净 SSTP 处理 (public_subscription=False), 排在代理池之前, 每国上限 RESI_POOL_MAX_PER_COUNTRY
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from typing import Any, Iterable

import requests

import checker
import output
import purity
from config import Config
from logsetup import get
from sources import vpntaiwan

log = get("SSTP EXTRA")

KAKLABER_SSTP_URL = "https://raw.githubusercontent.com/Kaklaber/sstp-list/main/sstp.txt"
F0RC3RUN_SSTP_URL = "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/sstp-configs/sstp_with_country.txt"

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)


def _is_global_ipv4(text: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(text.strip())
        return bool(ip.is_global)
    except ValueError:
        return False


def _is_valid_host(host: str) -> tuple[bool, bool]:
    """校验主机名合法性, 返回 (valid, is_ipv4)."""
    h = (host or "").strip().lower()
    if not h or " " in h or "/" in h:
        return False, False
    try:
        ip = ipaddress.ip_address(h)
        return (ip.version == 4 and bool(ip.is_global)), (ip.version == 4)
    except ValueError:
        pass
    if _DOMAIN_RE.fullmatch(h):
        return True, False
    return False, False


def parse_sstp_list_lines(
    lines: Iterable[str],
    *,
    source_name: str,
) -> list[dict[str, Any]]:
    """解析 `国家 | host:port` 或 `国家\\thost:port` 列表 (支持 IP 与域名、保留同主机不同端口).

    - 国家标签仅作参考 (`label_country`), 最终归属以出口 IP 为准
    - 相同 `(host.lower(), port)` 去重; 同主机不同端口保留待后续按 IP 取第一个通过项
    """
    out: list[dict[str, Any]] = []
    seen_hp: set[tuple[str, int]] = set()

    for raw in lines:
        line = str(raw or "").strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if "|" in line:
            label_part, hp_part = line.split("|", 1)
        elif "\t" in line:
            label_part, hp_part = line.split("\t", 1)
        else:
            continue

        label_country = label_part.strip()
        hp = hp_part.strip()
        if not hp or ":" not in hp:
            continue
        # 去除可能跟随的尾随注释或空白
        hp = hp.split()[0].strip()
        host_raw, sep, port_str = hp.rpartition(":")
        if not sep or not port_str.isdigit():
            continue
        port = int(port_str)
        if not (1 <= port <= 65535):
            continue

        host = host_raw.strip().lower()
        valid, is_ipv4 = _is_valid_host(host)
        if not valid:
            continue

        hp_key = (host, port)
        if hp_key in seen_hp:
            continue
        seen_hp.add(hp_key)

        out.append(
            {
                "raw_host": host,
                "host": host,
                "port": port,
                "ip": host if is_ipv4 else "",
                "is_ipv4": is_ipv4,
                "label_country": label_country or "?",
                "sstp_source": source_name,
            }
        )
    return out


def resolve_candidates_doh(
    candidates: list[dict[str, Any]],
    session: requests.Session,
    *,
    timeout: float = 5.0,
    doh_cache: dict[str, list[str]] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """对域名型 SSTP 候选严格走 DoH 解析 A 记录 (绝不走本机 DNS); DoH 失败则丢弃该行.

    返回 (resolved_candidates, doh_failed_count).
    """
    cache = {} if doh_cache is None else doh_cache
    domains = list(
        dict.fromkeys(
            str(c["raw_host"]).strip().lower()
            for c in candidates
            if not c.get("is_ipv4") and str(c.get("raw_host") or "").strip()
        )
    )
    if domains:
        vpntaiwan._resolve_hosts_parallel(domains, session, cache, timeout=timeout)

    resolved: list[dict[str, Any]] = []
    seen_ip_port: set[tuple[str, int]] = set()
    doh_failed = 0

    for c in candidates:
        port = int(c["port"])
        if c.get("is_ipv4"):
            ip = str(c["ip"]).strip()
            if not _is_global_ipv4(ip):
                continue
        else:
            host_l = str(c["raw_host"]).strip().lower()
            ips = [x for x in (cache.get(host_l) or []) if _is_global_ipv4(x)]
            if not ips:
                doh_failed += 1
                continue
            ip = ips[0]

        key = (ip, port)
        if key in seen_ip_port:
            continue
        seen_ip_port.add(key)

        item = dict(c)
        item["ip"] = ip
        # 域名型 SSTP (*.opengw.net) 必须保留原域名给 Cloudflare Worker 做 TLS 证书 SNI 校验;
        # 纯 IP 来源沿用 ip; 探测与 IP 去重统一用 DoH 解析出的 ip (绝不走本机 DNS)
        dial_host = str(c["raw_host"]).strip().lower() if not c.get("is_ipv4") else ip
        item["host"] = dial_host
        item["link"] = f"sstp://vpn:vpn@{dial_host}:{port}"
        item["protocol"] = "sstp"
        resolved.append(item)

    return resolved, doh_failed


def _fetch_source_lines(url: str, session: requests.Session, timeout: float) -> list[str] | None:
    try:
        resp = session.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        )
        if resp.status_code != 200:
            log.info("SSTP 来源返回 HTTP %s (已跳过): %s", resp.status_code, url)
            return None
        return resp.content.decode("utf-8", errors="replace").splitlines()
    except Exception as exc:
        log.info("SSTP 来源拉取失败 (已跳过): %s (%s: %s)", url, type(exc).__name__, exc)
        return None


def probe_sstp_candidates(
    candidates: list[dict[str, Any]],
    *,
    timeout: float = 4.0,
    concurrency: int = 80,
) -> list[dict[str, Any]]:
    """并发执行现有 SSTP 握手探测 (TLS + SSTP_DUPLEX_POST), 仅保留返回 HTTP 200 的候选 (保持原顺序)."""
    if not candidates:
        return []

    def _one(idx: int, item: dict[str, Any]) -> tuple[int, int | None]:
        try:
            elapsed_ms, resp = checker.probe_sstp(str(item["ip"]), int(item["port"]), timeout)
            if b"HTTP/" in resp and b" 200" in resp:
                return idx, round(elapsed_ms)
        except Exception:
            pass
        return idx, None

    passed_map: dict[int, int] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, len(candidates)))) as pool:
        futures = [pool.submit(_one, idx, item) for idx, item in enumerate(candidates)]
        for fut in as_completed(futures):
            try:
                idx, ms = fut.result()
                if ms is not None:
                    passed_map[idx] = ms
            except Exception:
                pass

    passed: list[dict[str, Any]] = []
    for idx, item in enumerate(candidates):
        if idx in passed_map:
            rec = dict(item)
            rec["probe_latency_ms"] = passed_map[idx]
            passed.append(rec)
    return passed


def dedupe_by_ip_against_vpngate(
    candidates: list[dict[str, Any]],
    vpngate_ips: set[str],
) -> list[dict[str, Any]]:
    """按服务器/出口 IP 与 VPN Gate 去重, 同 IP 多端口只保留第一个."""
    seen_ips: set[str] = {str(ip).strip() for ip in vpngate_ips if str(ip).strip()}
    kept: list[dict[str, Any]] = []
    for item in candidates:
        server_ip = str(item.get("ip") or "").strip()
        exit_ip = str((item.get("exit") or {}).get("ip") or "").strip()
        if (server_ip and server_ip in seen_ips) or (exit_ip and exit_ip in seen_ips):
            continue
        if server_ip:
            seen_ips.add(server_ip)
        if exit_ip:
            seen_ips.add(exit_ip)
        kept.append(item)
    return kept


def _prescreen_for_worker(
    probed: list[dict[str, Any]],
    cfg: Config,
    session: requests.Session,
) -> list[dict[str, Any]]:
    """当探测通过数较大时 (>40), 用 ip-api /batch 过滤明确机房/云 ASN 并按国限额送入 Worker, 避免超时."""
    max_per_cc = int(getattr(cfg, "sstp_extra_max_check_per_country", 12) or 0)
    if len(probed) <= 40:
        return probed

    ips = [str(c["ip"]) for c in probed if c.get("ip")]
    batch = purity.fetch_ip_api_batch(ips, session, min(15.0, cfg.purity_timeout))
    if not batch:
        return probed

    eligible: list[dict[str, Any]] = []
    for item in probed:
        ip = str(item["ip"])
        meta = batch.get(ip)
        if not meta:
            eligible.append(item)
            continue
        asn_num = checker.parse_asn(meta.get("asn"))
        if asn_num is not None and (asn_num in checker.BAD_ASNS or asn_num in cfg.extra_bad_asns):
            continue
        if meta.get("hosting") is True:
            continue
        enriched = dict(item)
        enriched["_pre_cc"] = str(meta.get("country_code") or "").strip().upper() or "?"
        enriched["_pre_resi_asn"] = bool(asn_num is not None and asn_num in checker.RESI_ASNS)
        eligible.append(enriched)

    if max_per_cc <= 0:
        return eligible

    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in eligible:
        cc = str(item.get("_pre_cc") or item.get("label_country") or "?").upper()
        if cc in ("CN", "T1"):
            continue
        by_cc[cc].append(item)

    chosen: list[dict[str, Any]] = []
    for cc, grp in sorted(by_cc.items()):
        grp.sort(
            key=lambda x: (
                0 if not x.get("is_ipv4") else 1,
                0 if x.get("_pre_resi_asn") else 1,
                int(x.get("probe_latency_ms") or 99999),
                str(x.get("ip") or ""),
            )
        )
        chosen.extend(grp[:max_per_cc])
    return chosen


def collect_and_verify(
    cfg: Config,
    session: requests.Session,
    *,
    vpngate_passing_ips: set[str] | None = None,
    vpngate_known_ips: set[str] | None = None,
    purity_history: list[dict[str, Any]] | None = None,
    doh_cache: dict[str, list[str]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """第 9 节主入口: 拉取额外 SSTP 来源 -> DoH 解析 -> SSTP 探测 -> 按 IP 与 VPN Gate 去重 -> Worker 全链复测 -> 纯净筛选.

    - ENABLE_SSTP_EXTRA=0 时立即返回 ([], {}), 零侵入.
    - 单源失败 (404/超时) 不影响 VPN Gate 与其他来源.
    """
    if not cfg.enable_sstp_extra:
        return [], {}

    if not cfg.worker_check_url:
        log.info("ENABLE_SSTP_EXTRA=1 但未配置 CHECK_WORKER (Secret DOMAIN), 跳过额外 SSTP 全链复测")
        return [], {}

    passing_ips = {str(ip).strip() for ip in (vpngate_passing_ips or set()) if str(ip).strip()}
    known_ips = {str(ip).strip() for ip in (vpngate_known_ips or passing_ips) if str(ip).strip()}

    sources_spec: list[tuple[str, bool, str]] = [
        ("kaklaber", cfg.enable_sstp_kaklaber, KAKLABER_SSTP_URL),
        ("f0rc3run", cfg.enable_sstp_f0rc3run, F0RC3RUN_SSTP_URL),
    ]

    stats_by_source: dict[str, dict[str, int]] = {}
    all_resolved: list[dict[str, Any]] = []
    shared_doh = {} if doh_cache is None else doh_cache

    for src_name, enabled, url in sources_spec:
        if not enabled:
            continue
        stats_by_source[src_name] = {
            "candidates": 0,
            "doh_failed": 0,
            "vpngate_overlap": 0,
            "probe_passed": 0,
            "worker_passed": 0,
            "pure": 0,
            "published": 0,
        }
        lines = _fetch_source_lines(url, session, timeout=cfg.sstp_extra_source_timeout)
        if not lines:
            continue
        parsed = parse_sstp_list_lines(lines, source_name=src_name)
        resolved, doh_failed = resolve_candidates_doh(
            parsed, session, timeout=min(6.0, cfg.sstp_extra_source_timeout), doh_cache=shared_doh
        )
        overlap_ips = {c["ip"] for c in resolved if c["ip"] in known_ips}
        stats_by_source[src_name]["candidates"] = len(resolved)
        stats_by_source[src_name]["doh_failed"] = doh_failed
        stats_by_source[src_name]["vpngate_overlap"] = len(overlap_ips)
        all_resolved.extend(resolved)

    if not all_resolved:
        for src_name, st in stats_by_source.items():
            log.info(
                "  [SSTP源:%s] 候选=%d | 探测通过=%d | 纯净=%d | 与VPN Gate重叠=%d",
                src_name,
                st["candidates"],
                st["probe_passed"],
                st["pure"],
                st["vpngate_overlap"],
            )
        return [], {"by_source": stats_by_source}

    # 跳过 VPN Gate 本轮已通过的 IP (只留第一个通过项), 域名型 (*.opengw.net) 优先于纯 IP 参与去重
    # (Cloudflare Worker connect(secureTransport:'on') 严格校验证书 SNI, 域名型可直通全链复测)
    prioritized_resolved = sorted(all_resolved, key=lambda c: 0 if not c.get("is_ipv4") else 1)
    to_probe: list[dict[str, Any]] = []
    seen_probe_hp: set[tuple[str, int]] = set()
    for c in prioritized_resolved:
        if c["ip"] in passing_ips:
            continue
        hp = (c["ip"], int(c["port"]))
        if hp in seen_probe_hp:
            continue
        seen_probe_hp.add(hp)
        to_probe.append(c)

    probed_all = probe_sstp_candidates(
        to_probe,
        timeout=cfg.sstp_extra_probe_timeout,
        concurrency=cfg.sstp_extra_probe_concurrency,
    )
    for item in probed_all:
        src = str(item.get("sstp_source") or "")
        if src in stats_by_source:
            stats_by_source[src]["probe_passed"] += 1

    # 同 IP 多端口只留探测通过的第一个, 且绝不与 VPN Gate 已通过 IP 重复
    probed_unique = dedupe_by_ip_against_vpngate(probed_all, passing_ips)

    # 大列表下用 ip-api /batch 预滤明确机房并按国限额送入 Worker 全链复测
    worker_targets = _prescreen_for_worker(probed_unique, cfg, session)

    extra_cfg = replace(
        cfg,
        check_samples=max(1, min(2, cfg.check_samples)),
        purity_max_new=max(cfg.purity_max_new, len(worker_targets)),
    )
    worker_results = checker.check_all(worker_targets, session, extra_cfg) if worker_targets else []
    checker.filter_usable_results(worker_results, {}, extra_cfg)

    worker_passed = [r for r in worker_results if r.get("success")]
    if worker_results and not worker_passed:
        err_counts: dict[str, int] = defaultdict(int)
        for r in worker_results:
            err = str(r.get("error") or "unknown").strip()[:80]
            err_counts[err] += 1
        top_errs = sorted(err_counts.items(), key=lambda kv: -kv[1])[:3]
        log.info("额外 SSTP Worker 复测未通过 (送检=%d), 主要原因: %s", len(worker_results), top_errs)
    if worker_passed:
        purity.annotate(worker_passed, list(purity_history or []), extra_cfg)

    # 出口 IP 以 SSTP 服务器 IP 为准 (若 Worker 返回出口 IP 也同时纳入去重), 按 POOL_MAX_FRAUD 判定纯净
    pure_candidates: list[dict[str, Any]] = []
    accepted_ips: set[str] = set(passing_ips)

    for item in worker_passed:
        src = str(item.get("sstp_source") or "")
        if src in stats_by_source:
            stats_by_source[src]["worker_passed"] += 1

        server_ip = str(item.get("ip") or item.get("host") or "").strip()
        exit_info = item.get("exit") if isinstance(item.get("exit"), dict) else {}
        exit_ip = str(exit_info.get("ip") or server_ip).strip()
        if not exit_ip:
            continue
        if (server_ip and server_ip in accepted_ips) or (exit_ip in accepted_ips):
            continue

        pur = item.get("purity") if isinstance(item.get("purity"), dict) else {}
        ip_api_src = (pur.get("sources") or {}).get("ip_api") if isinstance(pur.get("sources"), dict) else None
        exit_cc = str(
            exit_info.get("country_code")
            or (ip_api_src.get("country_code") if isinstance(ip_api_src, dict) else "")
            or item.get("_pre_cc")
            or ""
        ).strip().upper()
        if not exit_cc or exit_cc in ("?", "CN", "T1"):
            continue

        # 再次严格判定纯净: classify_network == residential + fraud <= POOL_MAX_FRAUD + ipapi.is 无不良标记
        pure_eval = purity.evaluate_pure_node(item, max_fraud=cfg.pool_max_fraud)
        if not pure_eval["is_pure"]:
            continue

        accepted_ips.add(exit_ip)
        if server_ip:
            accepted_ips.add(server_ip)

        if src in stats_by_source:
            stats_by_source[src]["pure"] += 1

        # 清理内部预筛字段, 按纯净 SSTP 节点标记 (public_subscription=False -> 排在代理池前面)
        item.pop("_pre_cc", None)
        item.pop("_pre_resi_asn", None)
        item["country_code"] = exit_cc
        item["country"] = output.COUNTRY_ZH.get(exit_cc, exit_info.get("country") or exit_cc)
        item["exit_ip"] = exit_ip
        item["fraud"] = purity.effective_fraud(item)
        item["is_pure"] = True
        item["flags_checked"] = bool(pure_eval["flags_checked"])
        item["ipapi_flags"] = dict(pure_eval["ipapi_flags"])
        item["source"] = f"sstp_extra:{src}"
        item["source_type"] = "sstp_extra"
        item["public_subscription"] = False
        pure_candidates.append(item)

    # 每国上限沿用 RESI_POOL_MAX_PER_COUNTRY, 内部按 SSTP 质量排序
    per_cc_cap = max(1, int(cfg.resi_pool_max_per_country))
    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in pure_candidates:
        by_cc[str(node["country_code"]).upper()].append(node)

    published: list[dict[str, Any]] = []
    for cc in sorted(by_cc.keys(), key=lambda c: (output._country_rank(c, cfg.prefer_countries), c)):
        grp = sorted(by_cc[cc], key=output._node_sort_key)
        for node in grp[:per_cc_cap]:
            published.append(node)
            src = str(node.get("sstp_source") or "")
            if src in stats_by_source:
                stats_by_source[src]["published"] += 1

    # 验收日志: 打印每个 SSTP 源的候选数、探测通过数、纯净数、与 VPN Gate 重叠数
    for src_name, st in stats_by_source.items():
        log.info(
            "  [SSTP源:%s] 候选=%d (DoH失败=%d) | 探测通过=%d | Worker通=%d | 纯净=%d | 与VPN Gate重叠=%d | 纳入=%d",
            src_name,
            st["candidates"],
            st["doh_failed"],
            st["probe_passed"],
            st["worker_passed"],
            st["pure"],
            st["vpngate_overlap"],
            st["published"],
        )

    return published, {"by_source": stats_by_source}
