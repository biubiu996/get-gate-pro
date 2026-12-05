#!/usr/bin/env python3
"""VPN Gate SSTP 节点智能筛选与测活流水线 (v2 实测体验优化版).

流程:
  1. 获取 VPN Gate 原始节点 (保留 Speed / Sessions / Uptime / Score)
  2. 只保留 TCP 入口 SSTP 节点, 合并有界历史优质节点并去重
  3. 预筛选剔除低带宽 / 超载 / 短命节点 + 黑名单过滤, 优先检测高带宽节点
  4. 并发调用检测 Worker 多样本验证 + 并行校验真 Cloudflare 优选入口 (去假 CF/去慢入口)
  5. 真实可用性硬门控 (高延迟/高抖动/无出口 IP 淘汰) + Scamalytics 纯净度 & 综合体验评分
  6. 单国/总量精选瘦身 -> 输出 data.json / index.html / nodes.txt / nodes-lite.txt / 可选 clash.yaml
"""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

import checker
import config
import direct
import edge
import logsetup
import output
import purity
import sources
import state
from config import mask_secret
from sources import asia_proxies as asia_proxies_source
from sources import proxy_pool as proxy_pool_source
from sources import sstp_extra as sstp_extra_source
from sources import vpntaiwan as vpntaiwan_source


class FatalError(RuntimeError):
    """业务上不可继续的错误."""


def main() -> None:
    """执行一次完整流水线."""
    logsetup.setup()
    cfg = config.load_config()
    cfg.validate()

    gate_log = logsetup.get("VPN GATE")
    worker_log = logsetup.get("CLOUDFLARE WORKER")

    session = checker.make_session(cfg.concurrency)
    rows, source = sources.fetch_vpngate(cfg, session)
    raw_count = len(rows)
    if raw_count == 0:
        raise FatalError("VPN Gate 返回 0 个原始节点 (数据源异常, 不允许生成空结果)")

    sstp_nodes = sources.to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    raw_tw_count = sum(
        1 for row in rows if str(row.get("CountryShort") or row.get("country_code") or "").strip().upper() == "TW"
    )
    sstp_tw_count = sum(1 for n in sstp_nodes if str(n.get("country_code") or "").upper() == "TW")
    gate_log.info("台湾(TW)节点统计 [原始源]: 原始 %d | SSTP %d", raw_tw_count, sstp_tw_count)
    if sstp_count == 0:
        raise FatalError(
            f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点 — 数据格式可能已变化, 需要人工适配"
        )

    previous = state.fetch_previous_state(
        cfg.previous_data_url, cfg.http_timeout, max_keep=cfg.history_max_keep
    )
    history = previous.nodes
    node_stats = previous.stats
    unique_nodes = sources.dedupe(list(sstp_nodes) + history)
    gate_log.info(
        "合并候选: 新 %d + 优质历史 %d -> 去重后 %d",
        len(sstp_nodes),
        len(history),
        len(unique_nodes),
    )

    external_blacklist = state.load_external_blacklist(cfg)
    unique_nodes, blacklist_skipped = state.filter_blacklisted(
        unique_nodes, node_stats, external_blacklist, cfg
    )
    unique_nodes, _ = sources.prefilter_and_rank_candidates(unique_nodes, cfg)

    if cfg.max_check_nodes > 0 and len(unique_nodes) > cfg.max_check_nodes:
        gate_log.info("按带宽/负载潜力截断检测队列: %d -> Top %d", len(unique_nodes), cfg.max_check_nodes)
        unique_nodes = unique_nodes[: cfg.max_check_nodes]

    gate_log.info("获取原始节点: %d | SSTP: %d | 最终提交检测: %d", raw_count, sstp_count, len(unique_nodes))
    worker_log.info(
        "提交检测: %d (并发 %d, 采样 %d 次, 单次超时 %ss)",
        len(unique_nodes),
        cfg.concurrency,
        cfg.check_samples,
        cfg.check_timeout,
    )

    started = time.time()
    edge_executor = ThreadPoolExecutor(max_workers=1)
    edge_future = edge_executor.submit(edge.build_edge_pool, cfg)
    try:
        if cfg.worker_check_url:
            results = checker.check_all(unique_nodes, session, cfg)
        else:
            results = checker.check_from_upstream(cfg.upstream_data_url, sstp_nodes, session, cfg)
        edge_hosts = edge_future.result()
    finally:
        edge_executor.shutdown(wait=True)
    elapsed = time.time() - started

    if cfg.sstp_probe:
        checker.probe_latencies(results, cfg)
        rescued = checker.apply_probe_results(results, cfg)
        if rescued:
            worker_log.info("SSTP 兜底探测: 挽回 %d 个节点 (仅在显式开启 SSTP_RESCUE 时生效)", rescued)

    state.update_stats(node_stats, results, cfg)
    checker.filter_usable_results(results, node_stats, cfg)
    purity.annotate(results, history, cfg)

    sstp_extra_stats: dict[str, object] | None = None
    if cfg.enable_sstp_extra:
        try:
            vpngate_known_ips: set[str] = set()
            vpngate_passing_ips: set[str] = set()
            for node_item in list(sstp_nodes) + list(history) + list(results):
                ip_v = str(node_item.get("ip") or "").strip()
                if ip_v:
                    vpngate_known_ips.add(ip_v)
                ex_obj = node_item.get("exit") if isinstance(node_item.get("exit"), dict) else {}
                ex_ip = str(ex_obj.get("ip") or "").strip()
                if ex_ip:
                    vpngate_known_ips.add(ex_ip)
            for node_item in results:
                if not node_item.get("success"):
                    continue
                ip_v = str(node_item.get("ip") or "").strip()
                if ip_v:
                    vpngate_passing_ips.add(ip_v)
                ex_obj = node_item.get("exit") if isinstance(node_item.get("exit"), dict) else {}
                ex_ip = str(ex_obj.get("ip") or "").strip()
                if ex_ip:
                    vpngate_passing_ips.add(ex_ip)

            extra_sstp_nodes, sstp_extra_stats = sstp_extra_source.collect_and_verify(
                cfg,
                session,
                vpngate_passing_ips=vpngate_passing_ips,
                vpngate_known_ips=vpngate_known_ips,
                purity_history=list(results) + list(history),
            )
            if extra_sstp_nodes:
                state.update_stats(node_stats, extra_sstp_nodes, cfg)
                results.extend(extra_sstp_nodes)
        except Exception as exc:  # noqa: BLE001
            logsetup.get("SSTP EXTRA").warning(
                "额外 SSTP 来源异常 (已跳过, 不影响主流水线): %s: %s", type(exc).__name__, exc
            )

    vpntaiwan_state: dict[str, object] | None = None
    if cfg.enable_vpntaiwan:
        try:
            vpntw_nodes, vpntaiwan_state = vpntaiwan_source.collect_and_verify(
                cfg, session, previous.vpntaiwan_state
            )
            if vpntw_nodes:
                results.extend(vpntw_nodes)
        except Exception as exc:  # noqa: BLE001
            logsetup.get("VPNTAIWAN").warning("vpntaiwan 可选来源异常 (已跳过, 不影响主流水线): %s: %s", type(exc).__name__, exc)

    asia_proxies_state: dict[str, object] | None = None
    if cfg.enable_asia_proxies:
        try:
            asia_nodes, asia_proxies_state = asia_proxies_source.collect_and_verify(
                cfg, session, previous.asia_proxies_state
            )
            if asia_nodes:
                results.extend(asia_nodes)
        except Exception as exc:  # noqa: BLE001
            logsetup.get("ASIA PROXIES").warning(
                "亚洲代理池可选来源异常 (已跳过, 不影响主流水线): %s: %s", type(exc).__name__, exc
            )

    resi_pool_state: dict[str, object] | None = None
    if cfg.enable_resi_pool:
        try:
            resi_nodes, resi_pool_state = proxy_pool_source.collect_and_verify(
                cfg,
                session,
                previous.resi_pool_state,
                previous.previous_resi_pool_nodes,
            )
            if resi_nodes:
                results.extend(resi_nodes)
        except Exception as exc:  # noqa: BLE001
            logsetup.get("RESI POOL").warning(
                "全球免费落地池异常 (已跳过, 不影响主流水线): %s: %s", type(exc).__name__, exc
            )

    success = [item for item in results if item.get("success")]
    failed = [item for item in results if not item.get("success")]
    worker_errors = [item for item in failed if item.get("worker_error")]
    tw_classified = sum(1 for item in success if str(item.get("country_code") or "").upper() == "TW")
    tw_classified_resi = sum(
        1
        for item in success
        if str(item.get("country_code") or "").upper() == "TW" and item.get("residential") == "residential"
    )
    gate_log.info("台湾(TW)节点统计 [判定后]: 可用 %d (住宅 %d)", tw_classified, tw_classified_resi)

    worker_log.info("通过全链实测与可用性门控: %d | 淘汰/失败: %d%s | 耗时: %.1fs",
                    len(success),
                    len(failed),
                    f" (其中 Worker 异常 {len(worker_errors)})" if worker_errors else "",
                    elapsed)

    if not success:
        raise FatalError("本次没有任何满足质量门槛的可用节点 — 不生成空结果, 保留上次产物")

    data = output.build_outputs(
        results,
        raw_count,
        sstp_count,
        source,
        cfg,
        len(history),
        node_stats,
        blacklist_skipped,
        raw_tw_count=raw_tw_count,
        vpntaiwan_state=vpntaiwan_state,
        asia_proxies_state=asia_proxies_state,
        resi_pool_state=resi_pool_state,
        sstp_extra_stats=sstp_extra_stats,
    )
    if data["stats"]["success"] == 0:
        raise FatalError("精选过滤后剩余 0 个节点 (请检查 RESIDENTIAL_ONLY 或质量门槛) — 不生成空结果, 保留上次产物")
    gate_log.info("台湾(TW)节点统计 [精选后]: %d", data["stats"]["tw_counts"]["curated"])
    logsetup.get("RESULT").info(
        "全链可用 %d -> 精选输出 %d 个精品节点 (%d 个国家, 均延迟 %dms, 均带宽 %.1fMbps)",
        data["stats"]["success_raw"],
        data["stats"]["success"],
        data["stats"]["countries"],
        data["stats"]["latency_avg_ms"],
        data["stats"]["speed_avg_mbps"],
    )

    direct_text: str | None = None
    if cfg.enable_direct_nodes:
        try:
            prev_direct_text = state.fetch_previous_text(cfg.previous_direct_url, cfg.http_timeout)
            existing_counts = output.count_nodes_by_country_kind(data.get("available") or [])
            direct_text, direct_section, direct_state = direct.collect_and_verify(
                cfg,
                session,
                previous.direct_state,
                prev_direct_text,
                existing_counts,
            )
            if direct_section is not None:
                data["direct"] = direct_section
            if direct_state:
                data["direct_state"] = direct_state
        except Exception as exc:  # noqa: BLE001
            logsetup.get("DIRECT").warning(
                "直连协议节点采集异常 (已跳过, 不影响主流水线): %s: %s",
                type(exc).__name__,
                exc,
            )

    written_paths = output.write_outputs(cfg, data, edge_hosts, direct_text=direct_text)
    for path in written_paths:
        relative = mask_secret(os.path.relpath(path, cfg.repo_dir), cfg.secret_key)
        logsetup.get("WEBSITE").info("生成 %s", relative)

    logsetup.get("USAGE").info(
        "edgetunnel 自动轮换 (标准 %d 节点): %s",
        cfg.max_total_nodes,
        mask_secret(cfg.nodes_url, cfg.secret_key),
    )
    logsetup.get("USAGE").info(
        "edgetunnel 极速精简 (Top %d 节点): %s",
        cfg.lite_total_nodes,
        mask_secret(cfg.nodes_url.replace("nodes.txt", "nodes-lite.txt"), cfg.secret_key),
    )
    if direct_text and direct_text.strip():
        logsetup.get("USAGE").info(
            "直连协议节点独立订阅 (不走 CF/Worker): %s",
            mask_secret(cfg.nodes_url.replace("nodes.txt", "nodes-direct.txt"), cfg.secret_key),
        )
    session.close()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except (
        FatalError,
        config.ConfigError,
        sources.SourceError,
        edge.EdgePoolError,
        output.OutputError,
    ) as exc:
        logsetup.die(str(exc))
    except Exception as exc:  # noqa: BLE001
        logsetup.die(f"程序异常: {type(exc).__name__}: {exc}")
