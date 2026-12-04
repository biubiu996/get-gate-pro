"""IP 纯净度 (Scamalytics) + 原版口径综合质量评分引擎 (F=欺诈分越低越纯, Q=0-10综合质量).

评分口径 (与原仓库完全一致, 延迟曲线适配真实 SSTP 全链耗时):
- F<数字>: Scamalytics 欺诈分 (0-100, 0 最纯净)
- Q<数字>: 综合质量分 0-10 = 风险 45% + 类型 25% + 延迟 15% + 解锁潜力 15%
  (仅在拿到实时带宽且低速/拥挤时做轻微修正, 缺失带宽数据时绝不无故扣分)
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
    """延迟与抖动评分 (0-10): 适配 CF Worker 完整 SSTP 全链耗时.

    - <=1500ms: 10.0
    - 3500ms (跨太平洋优质日韩): 8.5
    - 4500ms (亚太/欧美正常): 7.0
    - 5600ms (东南亚/澳新正常): 5.0
    - >=8000ms: 0.0
    """
    if not isinstance(latency_ms, (int, float)) or latency_ms <= 0:
        return 6.0
    ms = float(latency_ms)
    if ms <= 1500:
        base = 10.0
    elif ms <= 3500:
        base = 10.0 - (ms - 1500.0) / 2000.0 * 1.5   # 3500ms -> 8.5
    elif ms <= 4500:
        base = 8.5 - (ms - 3500.0) / 1000.0 * 1.5    # 4500ms -> 7.0
    elif ms <= 5600:
        base = 7.0 - (ms - 4500.0) / 1100.0 * 2.0    # 5600ms -> 5.0
    elif ms <= 8000:
        base = 5.0 - (ms - 5600.0) / 2400.0 * 5.0    # 8000ms -> 0.0
    else:
        base = 0.0

    jitter = float(jitter_ms or 0.0)
    jitter_penalty = min(2.0, max(0.0, (jitter - 400.0) / 400.0)) if jitter > 400 else 0.0
    return max(0.0, min(10.0, base - jitter_penalty))


def quality_score_100(node: dict[str, Any]) -> int:
    """原仓库口径综合质量分 (0-100 精度, 用于换算 Q0-Q10).

    权重与原版完全一致: 风险 45% + 类型 25% + 延迟 15% + 解锁潜力 15%.
    仅当具备真实实时带宽数据时, 才额外用 15% 权重微调速度/负载, 缺失时不扣分.
    """
    fraud = (node.get("purity") or {}).get("scamalytics")
    if isinstance(fraud, (int, float)):
        risk_s = max(0.0, min(10.0, (100.0 - float(fraud)) / 10.0))
    else:
        risk_s = 6.0

    kind = node.get("residential") or "unknown"
    type_s = {"residential": 10.0, "datacenter": 4.0, "unknown": 6.0}.get(kind, 6.0)
    unlock_s = {"residential": 10.0, "datacenter": 1.0, "unknown": 5.0}.get(kind, 5.0)
    lat_s = _latency_score(node.get("worker_latency_ms") or node.get("latency_ms"), node.get("jitter_ms"))

    core_10 = 0.45 * risk_s + 0.25 * type_s + 0.15 * lat_s + 0.15 * unlock_s
    speed = float(node.get("speed_mbps") or 0.0)
    if speed > 0:
        speed_s = _speed_load_score(speed, node.get("sessions"))
        total_10 = 0.85 * core_10 + 0.15 * speed_s
    else:
        total_10 = core_10
    return max(0, min(100, int(round(total_10 * 10.0))))


def quality_score(node: dict[str, Any]) -> int | None:
    """展示用 0-10 综合质量分 (Q0-Q10), 与原版一致."""
    fraud = (node.get("purity") or {}).get("scamalytics")
    if not isinstance(fraud, (int, float)):
        return None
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
        item["quality"] = quality_score(item)

    log.info(
        "纯净度与体验评分: 历史复用 %d, 本轮新查 %d/%d, 已标注纯净度 %d 个节点",
        len(cached),
        len(fetched),
        len(pending),
        annotated,
    )
    return annotated
