"""IP 纯净度 (Scamalytics) + 面向真实浏览体验的综合质量评分引擎.

旧版缺陷:
- 旧版延迟 <=800ms 就给 10/10 满分, 且排序把 fraud=0 放死第一, 导致 0.5Mbps / 3000ms 蜗牛机霸榜
新版综合质量分 (0-100 精确排序, 换算 0-10 展示为 Q0-Q10):
- 带宽与负载能力 (30%): 综合 VPN Gate 实测带宽 (Mbps) 与并发连接数 (sessions)
- 实测全链延迟与抖动 (25%): <=350ms 满分, 800ms 约 6 分, >=2000ms 0 分, 高抖动额外扣分
- IP 纯净度 / 欺诈风险 (25%): Scamalytics (100 - fraud)
- 网络类型与长期稳定率 (20%): 住宅属性 + 持续在线时长 + 历史可用率 (ok/seen)
"""

from __future__ import annotations

import math
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests

from config import Config
from logsetup import get

log = get("PURITY")
UA = {"User-Agent": "Mozilla/5.0 (compatible; gate-purity/2.0)"}
_FRAUD_RE = re.compile(r"Fraud Score:\s*(\d{1,3})", re.I)


def score_ip(ip: str, session: requests.Session, timeout: float) -> dict[str, Any] | None:
    """查询 Scamalytics 欺诈分, 换算为 0-100 纯净度."""
    try:
        resp = session.get(f"https://scamalytics.com/ip/{ip}", timeout=timeout, headers=UA)
        if resp.status_code != 200:
            return None
        matched = _FRAUD_RE.search(resp.text)
        if not matched:
            return None
        fraud = int(matched.group(1))
    except Exception:
        return None

    purity = max(0, min(100, 100 - fraud))
    return {"purity": purity, "scamalytics": fraud}


def _speed_load_score(speed_mbps: Any, sessions: Any) -> float:
    """带宽与并发负载评分 (0-10): 反映真实网页/图片/视频加载速度."""
    speed = float(speed_mbps or 0.0)
    sess = int(sessions or 0)
    if speed <= 0:
        base = 5.0  # 缺失速度字段时给中性分
    elif speed >= 150.0:
        base = 10.0
    elif speed >= 10.0:
        # 对数平滑: 15Mbps -> ~5.5, 50Mbps -> ~8.0, 100Mbps -> ~9.3, 150Mbps -> 10.0
        base = 4.5 + 5.5 * (math.log10(speed) - 1.0) / (math.log10(150.0) - 1.0)
    else:
        base = max(0.5, speed / 10.0 * 4.5)

    # 拥挤惩罚: >25 连接开始温和扣分, 80 连接扣 2.5 分
    penalty = 0.0
    if sess > 25:
        penalty = min(3.0, (sess - 25) / 22.0)
    return max(0.0, min(10.0, base - penalty))


def _latency_score(latency_ms: Any, jitter_ms: Any = None) -> float:
    """贴近真实 SSTP 全链握手体感的延迟与抖动评分 (0-10).

    CF Worker 全链检测包含完整 TLS+SSTP+PPP+HTTP 多次往返:
    - 近端/极速节点 <=1500ms 满分
    - 跨太平洋优质日韩/亚太节点 2800-4200ms 区分在 5.5-8.5 分
    - 劣化慢速尾部 >=5500ms 归零
    """
    if not isinstance(latency_ms, (int, float)) or latency_ms <= 0:
        return 3.0
    ms = float(latency_ms)
    if ms <= 1500:
        base = 10.0
    elif ms <= 3500:
        base = 10.0 - (ms - 1500.0) / 2000.0 * 2.5  # 3500ms -> 7.5
    elif ms <= 4500:
        base = 7.5 - (ms - 3500.0) / 1000.0 * 3.0   # 4500ms -> 4.5
    elif ms <= 5500:
        base = 4.5 - (ms - 4500.0) / 1000.0 * 3.0   # 5500ms -> 1.5
    else:
        base = max(0.0, 1.5 - (ms - 5500.0) / 1500.0 * 1.5)

    jitter = float(jitter_ms or 0.0)
    jitter_penalty = min(2.5, max(0.0, (jitter - 350.0) / 350.0)) if jitter > 350 else 0.0
    return max(0.0, min(10.0, base - jitter_penalty))


def _stability_type_score(node: dict[str, Any]) -> float:
    """网络类型 (住宅优先) + 持续在线时长 + 历史可用率 + 实时在榜加权综合评分 (0-10)."""
    kind = node.get("residential") or "unknown"
    type_pts = {"residential": 10.0, "unknown": 6.0, "datacenter": 4.0}.get(kind, 6.0)

    uptime_min = int(node.get("uptime_min") or 0)
    if uptime_min >= 1440:      # >= 24h
        up_pts = 10.0
    elif uptime_min >= 360:     # >= 6h
        up_pts = 8.0
    elif uptime_min >= 60:      # >= 1h
        up_pts = 6.0
    elif uptime_min > 0:
        up_pts = 3.5
    else:
        up_pts = 6.0

    rate = node.get("stability_rate")
    hist_pts = float(rate) * 10.0 if isinstance(rate, (int, float)) else 7.0
    score = 0.50 * type_pts + 0.25 * up_pts + 0.25 * hist_pts
    if node.get("in_live_vpngate") is True:
        score = min(10.0, score + 1.0)
    elif node.get("in_live_vpngate") is False:
        score = max(0.0, score - 1.5)
    return score


def quality_score_100(node: dict[str, Any]) -> int:
    """精确 0-100 综合体验评分 (用于高区分度排序)."""
    speed_s = _speed_load_score(node.get("speed_mbps"), node.get("sessions"))
    lat_s = _latency_score(node.get("worker_latency_ms") or node.get("latency_ms"), node.get("jitter_ms"))
    stab_s = _stability_type_score(node)

    fraud = (node.get("purity") or {}).get("scamalytics")
    if isinstance(fraud, (int, float)):
        risk_s = max(0.0, min(10.0, (100.0 - float(fraud)) / 10.0))
    else:
        risk_s = 6.0  # 未查到 Scamalytics 时中性处理

    total_10 = 0.30 * speed_s + 0.25 * lat_s + 0.25 * risk_s + 0.20 * stab_s
    return max(0, min(100, int(round(total_10 * 10.0))))


def quality_score(node: dict[str, Any]) -> int:
    """展示用 0-10 综合质量分 (Q0-Q10)."""
    return max(0, min(10, int(round(quality_score_100(node) / 10.0))))


def annotate(
    results: list[dict[str, Any]], history: list[dict[str, Any]], cfg: Config
) -> int:
    """给成功节点附加 Scamalytics 纯净度与综合体验评分 (所有成功节点均有 quality_100)."""
    cached: dict[str, dict[str, Any]] = {}
    for source_list in (history, results):
        for item in source_list:
            ip = (item.get("exit") or {}).get("ip")
            score = item.get("purity")
            if ip and isinstance(score, dict) and score.get("purity") is not None:
                if "proxycheck" in score or "ipapi" in score:
                    continue
                cached[str(ip)] = score

    fetched: dict[str, dict[str, Any]] = {}
    pending: list[str] = []
    if cfg.purity_check:
        for item in results:
            if not item.get("success"):
                continue
            ip = (item.get("exit") or {}).get("ip")
            if not ip or ip in cached or ip in pending:
                continue
            pending.append(ip)
        pending = pending[: cfg.purity_max_new]

        if pending:
            session = requests.Session()
            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = {pool.submit(score_ip, ip, session, cfg.purity_timeout): ip for ip in pending}
                for future in as_completed(futures):
                    ip = futures[future]
                    try:
                        score = future.result()
                    except Exception:
                        score = None
                    if score:
                        fetched[ip] = score
            session.close()

    merged = {**cached, **fetched}
    annotated = 0
    for item in results:
        if not item.get("success"):
            continue
        ip = (item.get("exit") or {}).get("ip")
        if ip and ip in merged:
            item["purity"] = merged[ip]
            annotated += 1
        item["quality_100"] = quality_score_100(item)
        item["quality"] = max(0, min(10, int(round(item["quality_100"] / 10.0))))

    log.info(
        "纯净度与体验评分: 历史复用 %d, 本轮新查 %d/%d, 已标注纯净度 %d 个节点",
        len(cached),
        len(fetched),
        len(pending),
        annotated,
    )
    return annotated
