"""历史节点复用与黑名单管理: 有界保留优质历史节点, 防止节点池无限滚雪球膨胀."""

from __future__ import annotations

import re
import statistics
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from config import Config
from logsetup import get

log = get("VPN GATE")


@dataclass
class PreviousState:
    nodes: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    vpntaiwan_state: dict[str, Any] = field(default_factory=dict)
    asia_proxies_state: dict[str, Any] = field(default_factory=dict)
    resi_pool_state: dict[str, Any] = field(default_factory=dict)
    previous_resi_pool_nodes: list[dict[str, Any]] = field(default_factory=list)
    direct_state: dict[str, Any] = field(default_factory=dict)


def node_key(node: dict[str, Any]) -> str:
    return f"{str(node.get('host') or '').strip().lower()}:{int(node.get('port') or 0)}"


def normalize_key(raw: str) -> str | None:
    raw = raw.strip().lower()
    if not raw or raw.startswith("#"):
        return None
    host, sep, port = raw.rpartition(":")
    if not sep or not port.isdigit():
        host, port = raw, "443"
    if not host or not (1 <= int(port) <= 65535):
        return None
    if "." not in host:
        return None
    return f"{host}:{int(port)}"


def load_external_blacklist(cfg: Config) -> set[str]:
    """外部黑名单: 文件 + URL (每行 host:port 或 host)."""
    keys: set[str] = set()
    sources: list[str] = []
    if cfg.blacklist_file:
        sources.append(cfg.blacklist_file)
    sources.extend(url for url in re.split(r"[\s,]+", cfg.blacklist_url or "") if url)
    for source in sources:
        if source.startswith(("http://", "https://")):
            try:
                resp = requests.get(source, timeout=cfg.http_timeout, headers={"User-Agent": "Mozilla/5.0"})
                if resp.status_code != 200:
                    log.info("黑名单: %s 返回 HTTP %s, 跳过", source, resp.status_code)
                    continue
                lines = resp.text.splitlines()
            except Exception as exc:
                log.info("黑名单: 拉取 %s 失败 (%s: %s), 跳过", source, type(exc).__name__, exc)
                continue
        else:
            try:
                with open(source, "r", encoding="utf-8") as handle:
                    lines = handle.read().splitlines()
            except FileNotFoundError:
                continue
            except Exception as exc:
                log.info("黑名单: 读取 %s 失败 (%s: %s), 跳过", source, type(exc).__name__, exc)
                continue
        for line in lines:
            key = normalize_key(line)
            if key:
                keys.add(key)
    if keys:
        log.info("黑名单: 载入 %d 条外部记录", len(keys))
    return keys


def filter_blacklisted(
    nodes: list[dict[str, Any]], stats: dict[str, dict[str, Any]], external: set[str], cfg: Config
) -> tuple[list[dict[str, Any]], int]:
    """跳过外部黑名单与连续失败达到阈值的节点 (24 小时内不再重试)."""
    if not external and cfg.node_blacklist_fails <= 0:
        return nodes, 0
    now = time.time()
    kept: list[dict[str, Any]] = []
    skipped = 0
    for node in nodes:
        key = node_key(node)
        if key in external:
            skipped += 1
            continue
        if cfg.node_blacklist_fails > 0:
            item = stats.get(key) or {}
            streak = int(item.get("fail_streak") or 0)
            if streak >= cfg.node_blacklist_fails:
                last_fail = float(item.get("last_fail") or 0)
                if now - last_fail < cfg.blacklist_skip_hours * 3600:
                    skipped += 1
                    continue
                stats.pop(key, None)
                skipped += 1
                continue
        kept.append(node)
    if skipped:
        log.info(
            "黑名单: 跳过 %d 个连续失败/外部标记节点 (%sh 内不重试)",
            skipped,
            cfg.blacklist_skip_hours,
        )
    return kept, skipped


def _ip_stat_key(item: dict[str, Any]) -> str | None:
    ip = str((item.get("exit") or {}).get("ip") or item.get("ip") or "").strip()
    return f"ip:{ip}" if ip else None


def _compute_window_metrics(
    history: list[list[Any]],
    now: int,
    window_hours: int = 72,
    streak_ok: int = 0,
) -> dict[str, Any]:
    """根据滚动观测窗口 [ts, ok_int, lat_ms] 计算 24h/72h 在线率、延迟波动与 0-100 稳定性分."""
    cutoff_72 = now - window_hours * 3600
    cutoff_24 = now - 24 * 3600
    recent_72 = [e for e in history if isinstance(e, list) and len(e) >= 2 and int(e[0]) >= cutoff_72]
    recent_24 = [e for e in recent_72 if int(e[0]) >= cutoff_24]

    n72 = len(recent_72)
    ok72 = sum(1 for e in recent_72 if int(e[1]) > 0)
    n24 = len(recent_24)
    ok24 = sum(1 for e in recent_24 if int(e[1]) > 0)

    lats = [
        float(e[2])
        for e in recent_72
        if int(e[1]) > 0 and len(e) >= 3 and isinstance(e[2], (int, float)) and float(e[2]) > 0
    ]
    lat_std = int(round(statistics.pstdev(lats))) if len(lats) >= 2 else 0

    uptime_72 = round(ok72 / n72, 3) if n72 > 0 else None
    uptime_24 = round(ok24 / n24, 3) if n24 > 0 else None

    # 贝叶斯先验平滑: 新出现 1/1 的节点 (~61分) 绝不会排在稳定在线 24/24h (~95分) 的老节点前面!
    if n72 > 0:
        prior_n, prior_rate = 6.0, 0.55
        smoothed = (ok72 + prior_n * prior_rate) / (n72 + prior_n)
        score = smoothed * 100.0
        if lat_std > 250:
            score -= min(18.0, (lat_std - 250.0) / 45.0)
        score += min(6.0, max(0, streak_ok) * 0.5)
        stability_score = max(0, min(100, int(round(score))))
    else:
        stability_score = None

    return {
        "uptime_24h": uptime_24,
        "uptime_72h": uptime_72,
        "samples_72h": n72,
        "latency_std_72h": lat_std if lats else None,
        "streak_ok": int(streak_ok),
        "stability_score": stability_score,
    }


def summarize_stability(
    stats: dict[str, dict[str, Any]],
    item: dict[str, Any],
    *,
    now: int | None = None,
    window_hours: int = 72,
) -> dict[str, Any]:
    """读取节点 (优先 host:port, 回退出口 ip:<ip>) 的 24-72h 在线率、延迟波动与稳定性评分."""
    ts_now = int(time.time()) if now is None else int(now)
    rec = stats.get(node_key(item))
    ip_k = _ip_stat_key(item)
    ip_rec = stats.get(ip_k) if ip_k else None

    # 若 host:port 样本不足但同一出口 IP 有更完整的历史窗口, 采用样本更丰富的记录
    chosen = rec
    if ip_rec and (
        not chosen
        or len(ip_rec.get("history") or []) > len((chosen.get("history") or []))
    ):
        chosen = ip_rec

    if not isinstance(chosen, dict):
        return {
            "stability_rate": None,
            "uptime_24h": None,
            "uptime_72h": None,
            "samples_72h": 0,
            "latency_std_72h": None,
            "streak_ok": 0,
            "stability_score": None,
        }

    hist = chosen.get("history")
    if isinstance(hist, list) and hist:
        metrics = _compute_window_metrics(hist, ts_now, window_hours=window_hours, streak_ok=int(chosen.get("streak_ok") or 0))
        metrics["stability_rate"] = metrics["uptime_72h"]
        return metrics

    # 兼容旧版只有 seen/ok 的历史记录
    seen = int(chosen.get("seen") or 0)
    ok = int(chosen.get("ok") or 0)
    rate = round(ok / seen, 3) if seen > 0 else None
    smoothed = int(round(((ok + 6.0 * 0.55) / (seen + 6.0)) * 100.0)) if seen > 0 else None
    return {
        "stability_rate": rate,
        "uptime_24h": rate,
        "uptime_72h": rate,
        "samples_72h": seen,
        "latency_std_72h": None,
        "streak_ok": int(chosen.get("streak_ok") or 0),
        "stability_score": smoothed,
    }


def _update_single_record(
    stats: dict[str, dict[str, Any]],
    key: str,
    ok_flag: bool,
    lat_ms: int | None,
    now: int,
    window_hours: int,
) -> None:
    record = stats.get(key) or {"seen": 0, "ok": 0, "fail_streak": 0, "streak_ok": 0, "history": []}
    record["seen"] = int(record.get("seen") or 0) + 1
    if ok_flag:
        record["ok"] = int(record.get("ok") or 0) + 1
        record["fail_streak"] = 0
        record["streak_ok"] = int(record.get("streak_ok") or 0) + 1
        record["last_ok"] = now
    else:
        record["fail_streak"] = int(record.get("fail_streak") or 0) + 1
        record["streak_ok"] = 0
        record["last_fail"] = now
    record["last"] = now

    cutoff = now - window_hours * 3600
    hist = [
        e for e in (record.get("history") or [])
        if isinstance(e, list) and len(e) >= 2 and int(e[0]) >= cutoff
    ]
    entry: list[Any] = [now, 1 if ok_flag else 0]
    if ok_flag and lat_ms is not None and lat_ms > 0:
        entry.append(int(lat_ms))
    hist.append(entry)
    # 防止高频手动触发导致单节点历史膨胀 (最多保留 96 条)
    if len(hist) > 96:
        hist = hist[-96:]
    record["history"] = hist

    metrics = _compute_window_metrics(hist, now, window_hours=window_hours, streak_ok=record["streak_ok"])
    record.update(metrics)
    stats[key] = record


def update_stats(
    stats: dict[str, dict[str, Any]],
    results: list[dict[str, Any]],
    cfg: Config,
    *,
    now: int | None = None,
) -> None:
    """更新每个节点及出口 IP 的 seen/ok/fail_streak 与 24-72h 滚动稳定性窗口, 清理过期记录."""
    ts_now = int(time.time()) if now is None else int(now)
    window_hours = int(getattr(cfg, "stability_window_hours", 72) or 72)
    for item in results:
        ok_flag = bool(item.get("success"))
        raw_lat = item.get("worker_latency_ms")
        if not isinstance(raw_lat, (int, float)) or raw_lat <= 0:
            raw_lat = item.get("latency_ms")
        lat_ms = int(round(float(raw_lat))) if isinstance(raw_lat, (int, float)) and raw_lat > 0 else None

        _update_single_record(stats, node_key(item), ok_flag, lat_ms, ts_now, window_hours)
        ip_k = _ip_stat_key(item)
        if ip_k:
            _update_single_record(stats, ip_k, ok_flag, lat_ms, ts_now, window_hours)

    cutoff = ts_now - cfg.stats_ttl_days * 24 * 3600
    for key in [k for k, v in stats.items() if int(v.get("last") or 0) < cutoff]:
        stats.pop(key, None)


def is_resi_pool_blacklisted(rec: dict[str, Any] | None, now: int) -> bool:
    """判断代理池落地是否处于 24h 黑名单内 (可用率 <50% 或 TLS 证书异常)."""
    if not isinstance(rec, dict):
        return False
    until = int(rec.get("blacklist_until") or 0)
    return until > int(now)


def record_resi_pool_outcome(
    history: dict[str, dict[str, Any]],
    key: str,
    *,
    ok: bool,
    now: int,
    cert_error: bool = False,
    exit_ip: str = "",
    min_confirm_gap_sec: int = 600,
    window_hours: int = 72,
    drop_fails: int = 0,
    max_history: int = 160,
    blacklist_hours: float = 24.0,
) -> dict[str, Any]:
    """记录单个代理池/直连落地的滚动历史并执行发布/存活时长/容错下线/黑名单状态机.

    规则:
      - 记录 first_seen、last_ok、检测次数(seen)、成功次数(ok)、出口 IP (exit_ip) 及是否变化
      - 出口 IP 变化时当成新节点重新计时 (重置 first_seen / first_ok_ts / recent / published)
      - uptime_ratio: 最近 window_hours (默认 72h, 沿用 STABILITY_WINDOW_HOURS) 成功率
      - alive_hours: 从第一次连续通过到现在一直在线的小时数
      - 上线: 连续 2 次通过且间隔 >= min_confirm_gap_sec (默认 10 分钟) 才进入 published=True
      - 下线: 已发布节点连续失败 POOL_DROP_FAILS 次才下线 (默认 alive_hours >= 24 给 2 次, 其余 1 次)
      - TLS 证书异常 (疑似 MITM): 立即下线并拉黑 24h
      - uptime_ratio < 50% (窗口内样本 >= 2): 下线并进黑名单 24h
    """
    ts = int(now)
    win_sec = max(1, int(window_hours)) * 3600
    cutoff = ts - win_sec
    rec = dict(history.get(key) or {})

    was_published = bool(rec.get("published"))
    prev_consec = int(rec.get("consecutive_ok") or 0)
    prev_fail_streak = int(rec.get("fail_streak") or 0)
    first_ok_ts = int(rec.get("first_ok_ts") or 0)
    first_seen = int(rec.get("first_seen") or 0)
    prev_exit_ip = str(rec.get("exit_ip") or "").strip()
    cur_exit_ip = str(exit_ip or "").strip()

    # 出口 IP 变化 -> 当成新节点重新计时
    exit_ip_changed = bool(ok and not cert_error and cur_exit_ip and prev_exit_ip and cur_exit_ip != prev_exit_ip)
    if exit_ip_changed:
        recent: list[list[int]] = [[ts, 1]]
        rec["recent"] = recent
        rec["first_seen"] = ts
        rec["first_ok_ts"] = ts
        rec["last_ok"] = ts
        rec["last"] = ts
        rec["seen"] = 1
        rec["ok"] = 1
        rec["uptime_ratio"] = 1.0
        rec["uptime_24"] = 1.0
        rec["alive_hours"] = 0.0
        rec["consecutive_ok"] = 1
        rec["fail_streak"] = 0
        rec["published"] = False
        rec["exit_ip"] = cur_exit_ip
        rec["exit_ip_changed"] = True
        rec["was_published"] = False
        history[key] = rec
        return rec

    rec["exit_ip_changed"] = False
    rec["was_published"] = was_published
    if cur_exit_ip:
        rec["exit_ip"] = cur_exit_ip
    if not first_seen:
        first_seen = first_ok_ts or ts
    rec["first_seen"] = first_seen

    recent = [
        [int(e[0]), int(e[1])]
        for e in (rec.get("recent") or [])
        if isinstance(e, list) and len(e) >= 2 and int(e[0]) >= cutoff
    ]
    recent.append([ts, 1 if (ok and not cert_error) else 0])
    if len(recent) > max_history:
        recent = recent[-max_history:]
    rec["recent"] = recent
    rec["seen"] = len(recent)
    rec["ok"] = sum(e[1] for e in recent)
    ratio = round(rec["ok"] / max(1, rec["seen"]), 3)
    rec["uptime_ratio"] = ratio
    rec["uptime_24"] = ratio
    rec["last"] = ts

    if cert_error:
        rec["published"] = False
        rec["consecutive_ok"] = 0
        rec["fail_streak"] = prev_fail_streak + 1
        rec["first_ok_ts"] = 0
        rec["alive_hours"] = 0.0
        rec["last_fail"] = ts
        rec["cert_error"] = True
        rec["blacklist_until"] = ts + int(blacklist_hours * 3600)
    elif ok:
        rec["last_ok"] = ts
        rec["fail_streak"] = 0
        if was_published:
            rec["published"] = True
            rec["consecutive_ok"] = prev_consec + 1
            if not first_ok_ts:
                first_ok_ts = first_seen or ts
            rec["first_ok_ts"] = first_ok_ts
            rec["alive_hours"] = round(max(0.0, (ts - first_ok_ts) / 3600.0), 2)
        elif prev_consec >= 1 and first_ok_ts > 0:
            if (ts - first_ok_ts) >= min_confirm_gap_sec:
                rec["published"] = True
                rec["consecutive_ok"] = prev_consec + 1
                rec["alive_hours"] = round(max(0.0, (ts - first_ok_ts) / 3600.0), 2)
            else:
                # 两次间隔不足 10 分钟, 保持待确认状态 (不重置 first_ok_ts)
                rec["published"] = False
                rec["consecutive_ok"] = prev_consec
                rec["alive_hours"] = round(max(0.0, (ts - first_ok_ts) / 3600.0), 2)
        else:
            rec["published"] = False
            rec["consecutive_ok"] = 1
            rec["first_ok_ts"] = ts
            rec["alive_hours"] = 0.0
    else:
        fail_streak = prev_fail_streak + 1
        rec["fail_streak"] = fail_streak
        rec["last_fail"] = ts
        prev_alive_h = (
            round(max(0.0, (ts - first_ok_ts) / 3600.0), 2)
            if (was_published and first_ok_ts > 0)
            else float(rec.get("alive_hours") or 0.0)
        )
        drop_threshold = int(drop_fails) if int(drop_fails) > 0 else (2 if prev_alive_h >= 24.0 else 1)
        if was_published and fail_streak < drop_threshold:
            # 长寿节点 (alive_hours >= 24) 给予容错宽限, 连续失败达到阈值才下线
            rec["published"] = True
            rec["alive_hours"] = prev_alive_h
        else:
            rec["published"] = False
            rec["consecutive_ok"] = 0
            rec["first_ok_ts"] = 0
            rec["alive_hours"] = 0.0

    # 最近 window_hours (72h) 可用率 <50% (至少 2 次记录) 进黑名单 24h 并下线
    if len(recent) >= 2 and ratio < 0.5:
        rec["published"] = False
        rec["consecutive_ok"] = 0
        rec["first_ok_ts"] = 0
        rec["alive_hours"] = 0.0
        rec["blacklist_until"] = max(int(rec.get("blacklist_until") or 0), ts + int(blacklist_hours * 3600))

    history[key] = rec
    return rec


def fetch_previous_state(url: str, timeout: float, max_keep: int = 40) -> PreviousState:
    """读取上一轮 data.json 的优质历史节点 (按综合质量分截断, 避免历史滚雪球)."""
    if not url:
        return PreviousState()
    try:
        resp = requests.get(
            url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (gate-checker/2.0)"}
        )
        if resp.status_code != 200:
            log.info("历史节点: 上一轮 data.json 返回 HTTP %s, 跳过", resp.status_code)
            return PreviousState()
        data = resp.json()
    except Exception as exc:
        log.info("历史节点: 读取上一轮 data.json 失败 (%s: %s), 跳过", type(exc).__name__, exc)
        return PreviousState()

    available = data.get("available") if isinstance(data, dict) else None
    if not isinstance(available, list):
        return PreviousState()

    nodes: list[dict[str, Any]] = []
    dropped = 0
    for item in available:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip().lower()
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        if not host or not (1 <= port <= 65535):
            continue
        purity = item.get("purity") if isinstance(item.get("purity"), dict) else None
        quality = item.get("quality")
        has_risk = bool(
            purity
            and (
                isinstance(purity.get("fraud"), (int, float))
                or isinstance(purity.get("scamalytics"), (int, float))
            )
        )
        if not has_risk or not isinstance(quality, (int, float)):
            dropped += 1
            continue
        nodes.append(
            {
                "host": host,
                "port": port,
                "ip": str(item.get("ip") or ""),
                "country": str(item.get("country") or ""),
                "country_code": str(item.get("country_code") or ""),
                "exit": item.get("exit") if isinstance(item.get("exit"), dict) else None,
                "purity": purity,
                "speed_mbps": float(item.get("speed_mbps") or 0.0),
                "sessions": int(item.get("sessions") or 0),
                "uptime_min": int(item.get("uptime_min") or 0),
                "quality_100": int(item.get("quality_100") or round(float(quality) * 10)),
            }
        )

    # 只保留上一轮最优质的 Top max_keep 历史节点, 杜绝 250+ 滚雪球!
    nodes.sort(key=lambda n: (-int(n.get("quality_100") or 0), -float(n.get("speed_mbps") or 0.0)))
    if max_keep > 0 and len(nodes) > max_keep:
        nodes = nodes[:max_keep]

    raw_stats = data.get("node_stats") if isinstance(data, dict) else None
    stats = {str(k): v for k, v in (raw_stats or {}).items() if isinstance(v, dict)}
    raw_vpntw = data.get("vpntaiwan_state") if isinstance(data, dict) else None
    vpntw_state = dict(raw_vpntw) if isinstance(raw_vpntw, dict) else {}
    raw_asia = data.get("asia_proxies_state") if isinstance(data, dict) else None
    asia_state = dict(raw_asia) if isinstance(raw_asia, dict) else {}
    raw_resi_pool = data.get("resi_pool_state") if isinstance(data, dict) else None
    resi_pool_state = dict(raw_resi_pool) if isinstance(raw_resi_pool, dict) else {}
    raw_direct = data.get("direct_state") if isinstance(data, dict) else None
    direct_state = dict(raw_direct) if isinstance(raw_direct, dict) else {}
    prev_resi_pool_nodes = [
        dict(item)
        for item in available
        if isinstance(item, dict) and item.get("source_type") == "resi_pool" and item.get("link")
    ]
    if dropped:
        log.info("历史节点: 丢弃 %d 个无 F/Q 的旧记录", dropped)
    log.info("历史节点: 从上一轮 data.json 取回 %d 个优质候选, %d 条统计", len(nodes), len(stats))
    return PreviousState(
        nodes=nodes,
        stats=stats,
        vpntaiwan_state=vpntw_state,
        asia_proxies_state=asia_state,
        resi_pool_state=resi_pool_state,
        previous_resi_pool_nodes=prev_resi_pool_nodes,
        direct_state=direct_state,
    )


def fetch_previous_text(url: str, timeout: float) -> str:
    """读取上一轮文本产物 (如 nodes-direct.txt), 用于本轮结果为 0 时保底保留."""
    if not url:
        return ""
    try:
        resp = requests.get(
            url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (gate-checker/2.0)"}
        )
        if resp.status_code == 200 and resp.text.strip():
            return resp.content.decode("utf-8", errors="replace")
    except Exception:
        pass
    return ""
