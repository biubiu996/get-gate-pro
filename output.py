"""产物生成: data.json / index.html / nodes.txt / nodes-lite.txt / 可选原生轻量 clash.yaml.

核心优化:
1. 按综合实测体验分 (quality_100 降序 -> 实测全链延迟升序 -> 带宽降序) 排序, 告别 0.5Mbps 蜗牛机霸榜
2. 单国上限 MAX_NODES_PER_COUNTRY (默认 8) + 总量上限 MAX_TOTAL_NODES (默认 40), 彻底根治 Clash 导入 250+ 节点卡顿
3. 同步输出 nodes-lite.txt (精选 Top 15 极速节点) 与可选原生轻量 clash.yaml (~15KB + .mrs 二进制规则)
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Iterable

import clash_export
import purity
from config import Config
from logsetup import get

log = get("WEBSITE")


class OutputError(RuntimeError):
    """产物生成失败."""


COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "MA": "摩洛哥", "DZ": "阿尔及利亚", "TN": "突尼斯", "JO": "约旦",
    "KW": "科威特", "QA": "卡塔尔", "OM": "阿曼", "LB": "黎巴嫩",
    "CY": "塞浦路斯", "IS": "冰岛", "LU": "卢森堡", "MT": "马耳他",
    "CR": "哥斯达黎加", "PA": "巴拿马", "PE": "秘鲁", "EC": "厄瓜多尔",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特", "IR": "伊朗",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达", "BO": "玻利维亚",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
    "AL": "阿尔巴尼亚", "VE": "委内瑞拉", "PY": "巴拉圭", "UY": "乌拉圭",
    "PK": "巴基斯坦", "BD": "孟加拉国", "KH": "柬埔寨", "LA": "老挝",
    "BA": "波黑", "MK": "北马其顿", "AZ": "阿塞拜疆", "TJ": "塔吉克斯坦",
    "TM": "土库曼斯坦", "KG": "吉尔吉斯斯坦", "ME": "黑山", "MO": "澳门",
    "NG": "尼日利亚", "KE": "肯尼亚", "GH": "加纳", "TZ": "坦桑尼亚",
    "BH": "巴林", "IQ": "伊拉克", "DO": "多米尼加", "GT": "危地马拉",
    "HN": "洪都拉斯", "SV": "萨尔瓦多", "NI": "尼加拉瓜", "JM": "牙买加",
    "PR": "波多黎各", "CU": "古巴", "SY": "叙利亚", "AF": "阿富汗",
}

NETWORK_BUCKETS = (
    ("residential", "住宅"),
    ("datacenter", "机房"),
    ("unknown", "未知"),
)

_TYPE_RANK = {"residential": 0, "unknown": 1, "datacenter": 2}
# 常见热门地区靠前展示, 同时完整保留全球所有可用国家以保证国家丰富度
_REGION_PRIORITY = {
    "JP": 0, "KR": 1, "US": 2, "SG": 3, "HK": 4, "TW": 5, "GB": 6, "UK": 6,
    "DE": 7, "FR": 8, "NL": 9, "CA": 10, "AU": 11, "TH": 12, "VN": 13,
    "ID": 14, "IT": 15, "MX": 16, "AE": 17, "CH": 18, "SE": 19,
}
# 剔除中国大陆直连无意义节点及 Tor (T1) 出口
_EXCLUDED_COUNTRIES = {"CN", "T1"}


def _country_rank(code: str, prefer_countries: list[str] | None = None) -> tuple[int, int]:
    """国家排序权重: PREFER_COUNTRIES 最优先 (如 TW,JP,KR), 其余按 _REGION_PRIORITY."""
    cc = (code or "?").upper()
    if prefer_countries:
        prefs = [c.upper() for c in prefer_countries]
        if cc in prefs:
            return (0, prefs.index(cc))
    return (1, _REGION_PRIORITY.get(cc, 50))


def pool_node_sort_key(node: dict[str, Any]) -> tuple[Any, ...]:
    """代理池与直连节点排序键 (SSTP 不变):
    纯净节点在前 -> uptime_ratio 高 -> alive_hours 长 -> 欺诈分低 -> Q 高 -> 延迟低.
    """
    is_pure = 0 if node.get("is_pure") else 1
    up = node.get("uptime_ratio")
    if up is None:
        up = node.get("resi_pool_uptime_24")
    if up is None:
        up = node.get("direct_uptime_24")
    up_val = float(up) if isinstance(up, (int, float)) else -1.0
    alive_val = float(node.get("alive_hours") or 0.0)
    fraud = purity.effective_fraud(node)
    has_fraud = isinstance(fraud, (int, float))
    quality = node.get("quality")
    has_q = isinstance(quality, (int, float))
    lat = node.get("worker_latency_ms")
    if lat is None:
        lat = node.get("latency_ms")
    return (
        is_pure,
        -up_val,
        -alive_val,
        0 if has_fraud else 1,
        int(round(float(fraud))) if has_fraud else 999,
        0 if has_q else 1,
        -(int(round(float(quality))) if has_q else -1),
        lat is None,
        int(round(float(lat))) if isinstance(lat, (int, float)) else 99999,
        str(node.get("node_id") or node.get("host") or ""),
    )


def select_pool_nodes(
    candidates: list[dict[str, Any]],
    *,
    max_per_country: int,
    max_total: int,
    fill_mode: str = "pure",
    fill_per_country: int = 1,
    max_fraud_fill: int = 45,
    sticky: bool = True,
    prefer_countries: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """代理池与直连节点统一发布筛选器: 纯净优先 + 老节点防挤占 (POOL_STICKY) + 国家点亮 (POOL_COUNTRY_FILL).

    规则:
      - POOL_COUNTRY_FILL=pure: 仅发布 is_pure=True 的节点
      - POOL_COUNTRY_FILL=fill: 某国无纯净节点时, 允许补 POOL_FILL_PER_COUNTRY 个欺诈分 <= MAX_FRAUD_SCORE 的非纯净节点;
        一旦同国出现纯净节点, fill 节点立即被替换
      - POOL_STICKY=1: 已发布且本轮仍通过的老节点优先占名额, 仅允许纯净新节点替换非纯净老节点
    """
    mode = "fill" if str(fill_mode or "pure").lower() == "fill" else "pure"
    per_cc_cap = max(1, int(max_per_country)) if max_per_country > 0 else 9999
    total_cap = max(1, int(max_total)) if max_total > 0 else 9999
    fill_cap = max(1, min(per_cc_cap, int(fill_per_country)))

    by_cc: dict[str, list[dict[str, Any]]] = {}
    all_old_ids: set[str] = set()
    for node in candidates:
        cc = str(node.get("country_code") or "").strip().upper()
        if not cc or cc == "?" or cc in _EXCLUDED_COUNTRIES:
            continue
        nid = str(node.get("node_id") or f"{node.get('host')}:{node.get('port')}")
        if node.get("was_published"):
            all_old_ids.add(nid)
        by_cc.setdefault(cc, []).append(node)

    def _sticky_key(n: dict[str, Any]) -> tuple[Any, ...]:
        if sticky:
            return (0 if n.get("was_published") else 1, pool_node_sort_key(n))
        return (0, pool_node_sort_key(n))

    pure_queues: dict[str, list[dict[str, Any]]] = {}
    fill_queues: dict[str, list[dict[str, Any]]] = {}

    for cc, grp in by_cc.items():
        pure_nodes = [n for n in grp if n.get("is_pure")]
        if pure_nodes:
            pure_nodes.sort(key=_sticky_key)
            picked_pure = pure_nodes[:per_cc_cap]
            for n in picked_pure:
                n["is_fill"] = False
            pure_queues[cc] = picked_pure
        elif mode == "fill":
            fill_eligible: list[dict[str, Any]] = []
            for n in grp:
                fraud = purity.effective_fraud(n)
                if max_fraud_fill > 0 and isinstance(fraud, (int, float)) and fraud > max_fraud_fill:
                    continue
                fill_eligible.append(n)
            if fill_eligible:
                fill_eligible.sort(key=_sticky_key)
                picked_fill = fill_eligible[:fill_cap]
                for n in picked_fill:
                    n["is_fill"] = True
                fill_queues[cc] = picked_fill

    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()

    def _add_round_robin(queues: dict[str, list[dict[str, Any]]], only_sticky: bool | None = None) -> None:
        ordered_ccs = sorted(
            queues.keys(),
            key=lambda c: (_country_rank(c, prefer_countries), pool_node_sort_key(queues[c][0])),
        )
        filtered = {}
        for c in ordered_ccs:
            items = [
                n for n in queues[c]
                if str(n.get("node_id") or f"{n.get('host')}:{n.get('port')}") not in selected_ids
                and (only_sticky is None or bool(n.get("was_published")) is only_sticky)
            ]
            if items:
                filtered[c] = items
        r = 0
        while len(selected) < total_cap and filtered:
            added = False
            for c in list(filtered.keys()):
                q = filtered[c]
                if r < len(q):
                    node = q[r]
                    nid = str(node.get("node_id") or f"{node.get('host')}:{node.get('port')}")
                    selected.append(node)
                    selected_ids.add(nid)
                    added = True
                    if len(selected) >= total_cap:
                        return
            if not added:
                break
            r += 1

    # 1. 纯净节点优先占满 (sticky=True 时老纯净节点不被新纯净节点挤掉, 但新纯净节点永远优先于老 fill 节点)
    if sticky:
        _add_round_robin(pure_queues, only_sticky=True)
        _add_round_robin(pure_queues, only_sticky=False)
    else:
        _add_round_robin(pure_queues, only_sticky=None)

    # 2. fill 节点补空缺 (仅当 fill_mode='fill' 且总配额未满; sticky=True 时老 fill 优先于新 fill)
    if mode == "fill" and len(selected) < total_cap:
        if sticky:
            _add_round_robin(fill_queues, only_sticky=True)
            _add_round_robin(fill_queues, only_sticky=False)
        else:
            _add_round_robin(fill_queues, only_sticky=None)

    retained_old = sum(1 for n in selected if n.get("was_published"))
    replaced_old = len(all_old_ids - selected_ids)
    fill_count = sum(1 for n in selected if n.get("is_fill"))
    pure_count = sum(1 for n in selected if n.get("is_pure"))
    return selected, {
        "retained_old": retained_old,
        "replaced_old": replaced_old,
        "fill_count": fill_count,
        "pure_count": pure_count,
    }


def _node_sort_key(node: dict[str, Any]) -> tuple[Any, ...]:
    """01/02/03 编号与精选排序规则:
    - SSTP 节点保持原有顺序: 欺诈分 F 升序 -> Q 降序 -> 住宅优先 -> 稳定性 -> 延迟 -> quality_100 -> 带宽
    - 代理池节点排在 SSTP 之后 (is_public_sub=1), 内部沿用 pool_node_sort_key (纯净 -> uptime_ratio -> alive_hours -> F -> Q -> 延迟)
    """
    is_public_sub = 1 if node.get("public_subscription") else 0
    if node.get("source_type") == "resi_pool":
        return (is_public_sub, 1, pool_node_sort_key(node))
    fraud = purity.effective_fraud(node)
    has_fraud = isinstance(fraud, (int, float))
    quality = node.get("quality")
    has_q = isinstance(quality, (int, float))
    q100 = node.get("quality_100")
    stab = node.get("stability_score")
    stab_rank = int(round(float(stab))) if isinstance(stab, (int, float)) else 60
    lat = node.get("worker_latency_ms")
    if lat is None:
        lat = node.get("latency_ms")
    return (
        is_public_sub,
        0,
        (
            0 if has_fraud else 1,
            int(round(float(fraud))) if has_fraud else 999,
            0 if has_q else 1,
            -(int(round(float(quality))) if has_q else -1),
            _TYPE_RANK.get(node.get("residential") or "unknown", 2),
            -stab_rank,
            lat is None,
            int(lat) if isinstance(lat, (int, float)) else 99999,
            -(int(q100) if isinstance(q100, (int, float)) else -1),
            -(float(node.get("speed_mbps") or 0.0)),
            node.get("host") or "",
        ),
    )


def select_curated_nodes(
    available: list[dict[str, Any]],
    max_per_country: int,
    max_total: int,
    max_fraud_score: int = 0,
    *,
    residential_only: bool = False,
    prefer_countries: list[str] | None = None,
) -> list[dict[str, Any]]:
    """按家宽过滤 + 欺诈上限 + 偏好国优先 + 单国/总量轮转精选高质量节点."""
    base_pool: list[dict[str, Any]] = []
    for node in available:
        cc = str(node.get("country_code") or "").upper()
        if cc in _EXCLUDED_COUNTRIES:
            continue
        if residential_only and node.get("residential") != "residential":
            continue
        base_pool.append(node)

    if residential_only and not base_pool:
        log.warning("RESIDENTIAL_ONLY=1 过滤后剩余 0 个住宅节点 (不回退塞入机房/未知节点)")
        return []

    pool: list[dict[str, Any]] = []
    for node in base_pool:
        fraud = purity.effective_fraud(node)
        if max_fraud_score > 0 and isinstance(fraud, (int, float)) and fraud > max_fraud_score:
            continue
        pool.append(node)
    if not pool:
        # 仅在欺诈过滤清空时回退到已过 RESIDENTIAL_ONLY 的 base_pool, 绝不误伤 RESIDENTIAL_ONLY
        pool = list(base_pool)

    # 先按国家分组, 每国按综合质量排序并截断至 max_per_country
    by_code: dict[str, list[dict[str, Any]]] = {}
    for node in pool:
        code = str(node.get("country_code") or "?").upper()
        by_code.setdefault(code, []).append(node)

    for nodes in by_code.values():
        nodes.sort(key=_node_sort_key)

    ordered_codes = sorted(
        by_code.keys(),
        key=lambda c: (_country_rank(c, prefer_countries), _node_sort_key(by_code[c][0])),
    )

    per_country_capped: list[dict[str, Any]] = []
    for code in ordered_codes:
        nodes = by_code[code]
        cap = max_per_country if max_per_country > 0 else len(nodes)
        per_country_capped.extend(nodes[:cap])

    # 若总量仍超过 max_total, 按偏好国优先顺序轮转每国最优节点 (保证 TW 等偏好小国不被大池挤掉!)
    if max_total > 0 and len(per_country_capped) > max_total:
        queues = {c: by_code[c][: (max_per_country or len(by_code[c]))] for c in ordered_codes}
        selected: list[dict[str, Any]] = []
        round_idx = 0
        while len(selected) < max_total:
            added = False
            for c in ordered_codes:
                q = queues[c]
                if round_idx < len(q):
                    selected.append(q[round_idx])
                    added = True
                    if len(selected) >= max_total:
                        break
            if not added:
                break
            round_idx += 1
        return selected

    return per_country_capped


def build_outputs(
    results: Iterable[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    cfg: Config,
    history_count: int = 0,
    node_stats: dict[str, Any] | None = None,
    blacklist_skipped: int = 0,
    raw_tw_count: int | None = None,
    vpntaiwan_state: dict[str, Any] | None = None,
    asia_proxies_state: dict[str, Any] | None = None,
    resi_pool_state: dict[str, Any] | None = None,
    sstp_extra_stats: dict[str, Any] | None = None,
    direct: dict[str, Any] | None = None,
    direct_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """汇总检测结果, 按质量精简后生成 data.json 内容."""
    results_list = list(results)
    all_available = [item for item in results_list if item.get("success")]
    curated = select_curated_nodes(
        all_available,
        max_per_country=cfg.max_nodes_per_country,
        max_total=cfg.max_total_nodes,
        max_fraud_score=cfg.max_fraud_score,
        residential_only=cfg.residential_only,
        prefer_countries=cfg.prefer_countries,
    )

    tw_raw = (
        int(raw_tw_count)
        if raw_tw_count is not None
        else sum(1 for item in results_list if str(item.get("country_code") or "").upper() == "TW")
    )
    tw_classified = sum(1 for item in all_available if str(item.get("country_code") or "").upper() == "TW")
    tw_classified_resi = sum(
        1
        for item in all_available
        if str(item.get("country_code") or "").upper() == "TW" and item.get("residential") == "residential"
    )
    tw_curated = sum(1 for item in curated if str(item.get("country_code") or "").upper() == "TW")
    log.info(
        "台湾(TW)节点统计: 原始=%d | 判定可用=%d (住宅=%d) | 精选输出=%d",
        tw_raw,
        tw_classified,
        tw_classified_resi,
        tw_curated,
    )

    countries: dict[str, dict[str, Any]] = {}
    for node in curated:
        name = node.get("country") or "未知"
        countries.setdefault(name, {"code": node.get("country_code") or "?", "nodes": []})["nodes"].append(node)

    scored_purity = [item["purity"]["purity"] for item in curated if item.get("purity")]
    scored_lat = [
        item["latency_ms"] for item in curated if isinstance(item.get("latency_ms"), (int, float))
    ]
    scored_spd = [
        item["speed_mbps"] for item in curated if isinstance(item.get("speed_mbps"), (int, float)) and item["speed_mbps"] > 0
    ]

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results_list),
        "success_raw": len(all_available),
        "success": len(curated),
        "failed": len(results_list) - len(all_available),
        "countries": len(countries),
        "residential_est": sum(1 for node in curated if node.get("residential") == "residential"),
        "datacenter_est": sum(1 for node in curated if node.get("residential") == "datacenter"),
        "unknown_est": sum(1 for node in curated if node.get("residential") == "unknown"),
        "history_nodes": history_count,
        "blacklist_skipped": blacklist_skipped,
        "purity_avg": int(round(sum(scored_purity) / max(1, len(scored_purity)))) if scored_purity else 0,
        "latency_avg_ms": int(round(sum(scored_lat) / max(1, len(scored_lat)))) if scored_lat else 0,
        "speed_avg_mbps": round(sum(scored_spd) / max(1, len(scored_spd)), 1) if scored_spd else 0.0,
        "tw_counts": {
            "raw": tw_raw,
            "classified": tw_classified,
            "classified_residential": tw_classified_resi,
            "curated": tw_curated,
        },
    }

    by_country: dict[str, dict[str, Any]] = {}
    for name, group in countries.items():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for node in group["nodes"] if node.get("residential") == "residential")
        group["datacenter"] = sum(1 for node in group["nodes"] if node.get("residential") == "datacenter")
        group["unknown"] = sum(1 for node in group["nodes"] if node.get("residential") == "unknown")
        group["nodes"].sort(key=_node_sort_key)
        by_country[name] = group

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "stats": stats,
        "countries": by_country,
        "available": curated,
        "node_stats": node_stats or {},
    }
    if vpntaiwan_state:
        payload["vpntaiwan_state"] = vpntaiwan_state
    if asia_proxies_state:
        payload["asia_proxies_state"] = asia_proxies_state
    if resi_pool_state:
        payload["resi_pool_state"] = resi_pool_state
    if sstp_extra_stats:
        payload["sstp_extra"] = sstp_extra_stats
    if direct:
        payload["direct"] = direct
    if direct_state:
        payload["direct_state"] = direct_state
    return payload


def _pick_entry(edge_hosts: list[str], ports: list[int], index: int) -> str:
    """按序号轮转已测活的优质 CF 入口与端口."""
    host = edge_hosts[index % len(edge_hosts)]
    if not ports:
        return host
    port = ports[index % len(ports)]
    base, sep, _ = host.rpartition(":")
    if not sep:
        return f"{host}:{port}"
    return f"{base}:{port}"


def format_node_label(node: dict[str, Any], country_code: str, seq: int) -> str:
    """统一节点标签生成器 (供 nodes.txt / nodes-lite.txt / clash.yaml / nodes-direct.txt 共用).

    格式: 国家-类型-序号-F<欺诈分>-Q<综合分> (不加任何额外前缀后缀).
    """
    code = str(country_code or node.get("country_code") or "?").upper()
    zh = COUNTRY_ZH.get(code) or (code if code != "?" else "未知")
    labels = dict(NETWORK_BUCKETS)
    kind = node.get("residential") or "unknown"
    if kind not in labels:
        kind = "unknown"
    fraud = purity.effective_fraud(node)
    fraud_suffix = f"-F{int(round(float(fraud)))}" if isinstance(fraud, (int, float)) else ""
    quality = node.get("quality")
    quality_suffix = f"-Q{int(round(float(quality)))}" if isinstance(quality, (int, float)) else ""
    return f"{zh}-{labels[kind]}-{int(seq):02d}{fraud_suffix}{quality_suffix}"


def count_nodes_by_country_kind(nodes: Iterable[dict[str, Any]]) -> dict[tuple[str, str], int]:
    """统计各 (country_code, kind) 已占用的序号数, 供 nodes-direct.txt 接着连续编号."""
    valid_kinds = {k for k, _ in NETWORK_BUCKETS}
    counts: dict[tuple[str, str], int] = {}
    for node in nodes:
        if node.get("source") in ("asia_proxies", "vpntaiwan"):
            continue
        code = str(node.get("country_code") or "?").upper()
        kind = node.get("residential") or "unknown"
        if kind not in valid_kinds:
            kind = "unknown"
        counts[(code, kind)] = counts.get((code, kind), 0) + 1
    return counts


def format_node_entries(
    nodes: list[dict[str, Any]],
    edge_hosts: list[str],
    ports: list[int] | None = None,
    prefer_countries: list[str] | None = None,
) -> list[dict[str, Any]]:
    """为精选节点生成统一命名与入口分配 (供 nodes.txt / nodes-lite.txt / clash.yaml 共享)."""
    if not edge_hosts:
        raise OutputError("优选入口池为空, 无法生成节点清单")
    ports = ports or [443]
    labels = dict(NETWORK_BUCKETS)

    # 按偏好国优先度 + 节点体验分排序
    grouped: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        code = str(node.get("country_code") or "?").upper()
        grouped.setdefault(code, []).append(node)

    ordered_codes = sorted(
        grouped.keys(),
        key=lambda c: (_country_rank(c, prefer_countries), -len(grouped[c]), c),
    )

    entries: list[dict[str, Any]] = []
    idx = 0
    for code in ordered_codes:
        zh = COUNTRY_ZH.get(code) or (code if code != "?" else "未知")
        counters = {kind: 0 for kind, _ in NETWORK_BUCKETS}
        vpntw_counter = 0
        proxy_counter = 0
        for node in sorted(grouped[code], key=_node_sort_key):
            kind = node.get("residential") or "unknown"
            if kind not in labels:
                kind = "unknown"
            entry = _pick_entry(edge_hosts, ports, idx)
            idx += 1

            fraud = purity.effective_fraud(node)
            fraud_suffix = f"-F{int(round(float(fraud)))}" if isinstance(fraud, (int, float)) else ""
            quality = node.get("quality")
            quality_suffix = f"-Q{int(round(float(quality)))}" if isinstance(quality, (int, float)) else ""

            if node.get("source") == "asia_proxies":
                proxy_counter += 1
                label = f"{code}-RESI-proxy-{proxy_counter:02d}{fraud_suffix}{quality_suffix}"
                landing_url = str(node.get("link") or "").strip() or f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            elif node.get("source") == "vpntaiwan":
                vpntw_counter += 1
                label = f"{code}-RESI-vpntaiwan-{vpntw_counter:02d}{fraud_suffix}{quality_suffix}"
                landing_url = str(node.get("link") or "").strip() or f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            else:
                counters[kind] += 1
                # 严格沿用统一命名函数: 国家-类型-序号-F<欺诈分>-Q<综合分>
                label = format_node_label(node, code, counters[kind])
                landing_url = str(node.get("link") or "").strip() or f"sstp://vpn:vpn@{node['host']}:{node['port']}"

            entries.append(
                {
                    "entry": entry,
                    "label": label,
                    "sstp": landing_url,
                    "landing_url": landing_url,
                    "line": f"{entry}#{label}${landing_url}",
                    "country_code": code,
                    "country_zh": zh,
                    "public_subscription": bool(node.get("public_subscription")),
                    "node": node,
                }
            )

    # 安全策略: 公开订阅节点 (vpntaiwan) 绝不排在默认首位 (当存在 SSTP 节点时置于受信任 SSTP 之后)
    if entries and entries[0].get("public_subscription"):
        trusted = [e for e in entries if not e.get("public_subscription")]
        public_sub = [e for e in entries if e.get("public_subscription")]
        if trusted:
            entries = trusted + public_sub
    return entries


def build_nodes_text(
    data: dict[str, Any],
    edge_hosts: list[str],
    ports: list[int] | None = None,
    limit: int = 0,
    prefer_countries: list[str] | None = None,
) -> str:
    """生成纯节点行: 每行 = 入口地址#国家-类别-序号-F欺诈-Q质量$sstp://vpn:vpn@host:port."""
    available = list(data.get("available") or [])
    if limit > 0 and len(available) > limit:
        # 极速版 (nodes-lite.txt) 按偏好国优先顺序轮转取每国最纯净节点, 兼顾精简与多国丰富度
        by_cc: dict[str, list[dict[str, Any]]] = {}
        for n in available:
            cc = str(n.get("country_code") or "?").upper()
            by_cc.setdefault(cc, []).append(n)
        for items in by_cc.values():
            items.sort(key=_node_sort_key)
        ordered_ccs = sorted(
            by_cc.keys(),
            key=lambda c: (_country_rank(c, prefer_countries), _node_sort_key(by_cc[c][0])),
        )
        picked: list[dict[str, Any]] = []
        r = 0
        while len(picked) < limit:
            added = False
            for cc in ordered_ccs:
                if r < len(by_cc[cc]):
                    picked.append(by_cc[cc][r])
                    added = True
                    if len(picked) >= limit:
                        break
            if not added:
                break
            r += 1
        available = picked
    entries = format_node_entries(available, edge_hosts, ports, prefer_countries=prefer_countries)
    return "\n".join(item["line"] for item in entries) + "\n"


def _render_html(template_path: str) -> str:
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as handle:
            return handle.read()
    return (
        "<html><head><meta charset='utf-8'><title>VPN Gate SSTP 节点</title></head>"
        "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'></pre></body>"
        "<script>fetch('data.json').then(r=>r.json()).then(d=>out.textContent=JSON.stringify(d.stats))"
        ".catch(e=>out.textContent='加载失败:'+e)</script></html>"
    )


def output_dir(cfg: Config) -> str:
    """产物目录: 配置了 SECRET_KEY 时发布到 public/<SECRET_KEY>/."""
    return os.path.join(cfg.public_dir, cfg.secret_key) if cfg.secret_key else cfg.public_dir


def _strip_public_sub_credentials(data: dict[str, Any], has_secret_key: bool) -> dict[str, Any]:
    """安全防线: 未设置 SECRET_KEY 时, 绝不将带账号密码的公开订阅落地写入公开根路径产物."""
    if has_secret_key:
        return data
    has_cred_pub = any(
        n.get("public_subscription") and "@" in str(n.get("link") or "")
        for n in (data.get("available") or [])
    )
    if not has_cred_pub:
        return data
    log.warning("未设置 SECRET_KEY, 已从公开根路径输出中过滤带账号密码的公开订阅节点 (设置 SECRET_KEY 后自动输出)")
    filtered_avail = [
        n
        for n in (data.get("available") or [])
        if not (n.get("public_subscription") and "@" in str(n.get("link") or ""))
    ]
    cleaned = dict(data)
    cleaned["available"] = filtered_avail
    if isinstance(data.get("countries"), dict):
        cleaned_countries = {}
        for cname, group in data["countries"].items():
            nodes = [
                n
                for n in (group.get("nodes") or [])
                if not (n.get("public_subscription") and "@" in str(n.get("link") or ""))
            ]
            if nodes:
                cleaned_countries[cname] = {**group, "nodes": nodes, "count": len(nodes)}
        cleaned["countries"] = cleaned_countries
    return cleaned


def write_outputs(
    cfg: Config,
    data: dict[str, Any],
    edge_hosts: list[str],
    *,
    direct_text: str | None = None,
) -> list[str]:
    """写出全部产物 (data.json / index.html / nodes.txt / nodes-lite.txt / 可选 clash.yaml / 可选 nodes-direct.txt)."""
    safe_data = _strip_public_sub_credentials(data, bool(cfg.secret_key))
    out_dir = output_dir(cfg)
    os.makedirs(out_dir, exist_ok=True)
    written: list[str] = []

    data_path = os.path.join(out_dir, "data.json")
    with open(data_path, "w", encoding="utf-8") as handle:
        json.dump(safe_data, handle, ensure_ascii=False, indent=1)
    written.append(data_path)

    html_path = os.path.join(out_dir, "index.html")
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(_render_html(cfg.template_html))
    written.append(html_path)

    nodes_path = os.path.join(out_dir, "nodes.txt")
    with open(nodes_path, "w", encoding="utf-8") as handle:
        handle.write(build_nodes_text(safe_data, edge_hosts, cfg.edge_ports, prefer_countries=cfg.prefer_countries))
    written.append(nodes_path)

    lite_path = os.path.join(out_dir, "nodes-lite.txt")
    with open(lite_path, "w", encoding="utf-8") as handle:
        handle.write(
            build_nodes_text(
                safe_data, edge_hosts, cfg.edge_ports, limit=cfg.lite_total_nodes, prefer_countries=cfg.prefer_countries
            )
        )
    written.append(lite_path)

    # 若配置了 EDT_DOMAIN + EDT_UUID (通过 Actions Secrets), 直接生成轻量原生 Mihomo/Clash 订阅!
    if cfg.edt_domain and cfg.edt_uuid:
        entries = format_node_entries(
            list(safe_data.get("available") or []), edge_hosts, cfg.edge_ports, prefer_countries=cfg.prefer_countries
        )
        clash_path = os.path.join(out_dir, "clash.yaml")
        with open(clash_path, "w", encoding="utf-8") as handle:
            handle.write(clash_export.build_clash_yaml(entries, cfg))
        written.append(clash_path)

    # 直连协议节点独立订阅 (仅在 ENABLE_DIRECT_NODES=1 且有产出/保留文本时写出, 绝不混入 nodes.txt/clash.yaml)
    if direct_text is not None and direct_text.strip():
        direct_path = os.path.join(out_dir, "nodes-direct.txt")
        with open(direct_path, "w", encoding="utf-8") as handle:
            handle.write(direct_text if direct_text.endswith("\n") else direct_text + "\n")
        written.append(direct_path)

    return written
