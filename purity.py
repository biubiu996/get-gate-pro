"""多源 IP 纯净度聚合 + 原版口径综合质量评分引擎 (零成本免费接口).

评分口径:
- F<数字>: 综合欺诈分 purity.fraud (0-100, 越低越纯净; 兼容旧字段 purity.scamalytics)
- Q<数字>: 综合质量分 0-10 = 风险 45% + 类型 25% + 延迟 15% + 解锁潜力 15%
  (仅在拿到实时带宽时做轻微融合, 缺失带宽数据时绝不扣分)

免费数据源 (零付费硬依赖, 任意单源失败均不中断流水线):
1. ip-api.com (免密钥 HTTP, 全局限速 <= 30 req/min; 批处理优先走官方 /batch)
2. ipapi.is (免费每日额度; 可选 IPAPI_IS_KEY; 402/429 自动熔断跳过)
3. ipinfo.io (仅当配置了免费档 IPINFO_TOKEN 时启用, 绝不抓取 widget)
4. Scamalytics (保留现有 HTML 解析作为一票, 限速防封)
5. rDNS PTR + ASN (与 checker.classify_network 共用, 短超时)
"""

from __future__ import annotations

import math
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

import requests

import checker
from config import Config
from logsetup import get

log = get("PURITY")
UA = {"User-Agent": "Mozilla/5.0 (compatible; gate-purity/2.1)"}
PURITY_SCHEMA_VERSION = 2

_FRAUD_RE = re.compile(r"Fraud Score:\s*(\d{1,3})", re.I)
_ABUSER_NUM_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)")
_IP_API_FIELDS = "status,message,country,countryCode,isp,org,as,asname,proxy,hosting,mobile,query"


class _RateLimiter:
    """线程安全的最小间隔限速器 (保证 ip-api 远低于 45/min 红线)."""

    def __init__(self, min_interval_sec: float) -> None:
        self._min_interval = max(0.0, float(min_interval_sec))
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait = self._next_allowed - now
            if wait > 0:
                self._next_allowed += self._min_interval
            else:
                wait = 0.0
                self._next_allowed = now + self._min_interval
        if wait > 0:
            time.sleep(wait)


def effective_fraud(node_or_purity: dict[str, Any] | None) -> float | None:
    """统一读取有效欺诈分: 优先多源合计 purity.fraud, 回退旧字段 purity.scamalytics."""
    if not isinstance(node_or_purity, dict):
        return None
    pur = node_or_purity.get("purity") if "purity" in node_or_purity and isinstance(node_or_purity.get("purity"), dict) else node_or_purity
    if not isinstance(pur, dict):
        return None
    val = pur.get("fraud")
    if isinstance(val, (int, float)):
        return float(val)
    scam = pur.get("scamalytics")
    if isinstance(scam, (int, float)):
        return float(scam)
    return None


def _parse_ip_api_payload(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return None
    as_raw = str(payload.get("as") or "")
    return {
        "asn": checker.parse_asn(as_raw),
        "country_code": str(payload.get("countryCode") or "").strip().upper(),
        "org": str(payload.get("org") or "").strip(),
        "isp": str(payload.get("isp") or "").strip(),
        "asname": str(payload.get("asname") or "").strip(),
        "hosting": bool(payload.get("hosting")),
        "proxy": bool(payload.get("proxy")),
        "mobile": bool(payload.get("mobile")),
    }


def query_ip_api(
    ip: str,
    session: requests.Session,
    timeout: float,
    limiter: _RateLimiter | None = None,
) -> dict[str, Any] | None:
    """查询 ip-api.com 免费单 IP 接口 (必须配合限速器避免 429)."""
    if limiter is not None:
        limiter.acquire()
    url = f"http://ip-api.com/json/{ip}?fields={_IP_API_FIELDS}"
    try:
        resp = session.get(url, timeout=timeout, headers=UA)
        if resp.status_code != 200:
            log.debug("ip-api %s 返回 HTTP %s", ip, resp.status_code)
            return None
        return _parse_ip_api_payload(resp.json())
    except Exception as exc:
        log.debug("ip-api %s 查询失败: %s", ip, exc)
        return None


def fetch_ip_api_batch(
    ips: list[str],
    session: requests.Session,
    timeout: float,
) -> dict[str, dict[str, Any]]:
    """使用 ip-api.com 官方免费 /batch 接口批量预查 (单次最多 100 IP, 极速且避免 429)."""
    out: dict[str, dict[str, Any]] = {}
    if not ips:
        return out
    url = f"http://ip-api.com/batch?fields={_IP_API_FIELDS}"
    for idx in range(0, len(ips), 100):
        chunk = ips[idx : idx + 100]
        try:
            resp = session.post(url, json=chunk, timeout=timeout, headers=UA)
            if resp.status_code != 200:
                log.debug("ip-api batch 返回 HTTP %s, 回退单 IP 限速模式", resp.status_code)
                continue
            rows = resp.json()
            if not isinstance(rows, list):
                continue
            for row in rows:
                parsed = _parse_ip_api_payload(row)
                q_ip = str(row.get("query") or "").strip() if isinstance(row, dict) else ""
                if parsed and q_ip:
                    out[q_ip] = parsed
        except Exception as exc:
            log.debug("ip-api batch 失败 (%s), 回退单 IP 限速模式", exc)
    return out


def _parse_abuser_score(raw: Any) -> float | None:
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        m = _ABUSER_NUM_RE.search(raw)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                return None
    return None


def query_ipapi_is(
    ip: str,
    session: requests.Session,
    timeout: float,
    api_key: str = "",
    disabled_flag: list[bool] | None = None,
) -> dict[str, Any] | None:
    """查询 ipapi.is 官方 JSON 接口; 遇 402/429 自动熔断本轮剩余请求."""
    if disabled_flag and disabled_flag[0]:
        return None
    url = f"https://api.ipapi.is/?q={ip}"
    if api_key:
        url += f"&key={api_key}"
    try:
        resp = session.get(url, timeout=timeout, headers=UA)
        if resp.status_code in (402, 429):
            if disabled_flag is not None and not disabled_flag[0]:
                disabled_flag[0] = True
                log.info("ipapi.is 触发限额 (HTTP %s), 本轮自动跳过后续请求", resp.status_code)
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict) or data.get("error"):
            return None
        if not any(k in data for k in ("ip", "is_proxy", "is_vpn", "is_tor", "is_abuser", "is_datacenter", "asn")):
            return None
        asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        comp_obj = data.get("company") if isinstance(data.get("company"), dict) else {}
        asn_type = str(asn_obj.get("type") or "").strip().lower()
        comp_type = str(comp_obj.get("type") or "").strip().lower()
        best_type = asn_type or comp_type
        abuser_score = _parse_abuser_score(comp_obj.get("abuser_score") or asn_obj.get("abuser_score"))
        return {
            "asn": checker.parse_asn(asn_obj.get("asn")),
            "org": str(asn_obj.get("org") or comp_obj.get("name") or "").strip(),
            "company": str(comp_obj.get("name") or "").strip(),
            "type": best_type,
            "datacenter": bool(data.get("is_datacenter")) or best_type == "hosting",
            "proxy": bool(data.get("is_proxy")),
            "vpn": bool(data.get("is_vpn")),
            "tor": bool(data.get("is_tor")),
            "abuser": bool(data.get("is_abuser")),
            "abuser_score": abuser_score,
        }
    except Exception as exc:
        log.debug("ipapi.is %s 查询失败: %s", ip, exc)
        return None


def query_ipinfo(
    ip: str,
    session: requests.Session,
    timeout: float,
    token: str = "",
) -> dict[str, Any] | None:
    """仅在配置了免费档 IPINFO_TOKEN 时查询 ipinfo.io 官方 JSON."""
    if not token:
        return None
    try:
        headers = {**UA, "Authorization": f"Bearer {token}"}
        resp = session.get(f"https://ipinfo.io/{ip}/json", timeout=timeout, headers=headers)
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict):
            return None
        org_raw = str(data.get("org") or "").strip()
        asn_num = checker.parse_asn(org_raw)
        org_clean = re.sub(r"^AS\d+\s*", "", org_raw, flags=re.I).strip()
        privacy = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
        return {
            "asn": asn_num,
            "country_code": str(data.get("country") or "").strip().upper(),
            "org": org_clean or org_raw,
            "hosting": bool(privacy.get("hosting")),
            "proxy": bool(privacy.get("proxy")),
            "vpn": bool(privacy.get("vpn")),
            "tor": bool(privacy.get("tor")),
        }
    except Exception as exc:
        log.debug("ipinfo %s 查询失败: %s", ip, exc)
        return None


def query_scamalytics(
    ip: str,
    session: requests.Session,
    timeout: float,
    limiter: _RateLimiter | None = None,
) -> int | None:
    """查询 Scamalytics 欺诈分 (0-100, 作为多源之一)."""
    if limiter is not None:
        limiter.acquire()
    try:
        resp = session.get(f"https://scamalytics.com/ip/{ip}", timeout=timeout, headers=UA)
        if resp.status_code != 200:
            return None
        matched = _FRAUD_RE.search(resp.text)
        if not matched:
            return None
        return max(0, min(100, int(matched.group(1))))
    except Exception as exc:
        log.debug("Scamalytics %s 查询失败: %s", ip, exc)
        return None


def synthesize_purity(
    *,
    scamalytics: int | None = None,
    ip_api: dict[str, Any] | None = None,
    ipapi_is: dict[str, Any] | None = None,
    ipinfo: dict[str, Any] | None = None,
    rdns: str | None = None,
    host: str = "",
    exit_org: str | None = None,
    exit_asn: Any = None,
    worker_is_datacenter: bool | None = None,
) -> dict[str, Any] | None:
    """多源交叉合成 IP 纯净度、合计欺诈分与网络类型 (兼容旧版 purity/scamalytics 字段)."""
    sources: dict[str, Any] = {}
    flags: dict[str, Any] = {}

    if isinstance(scamalytics, (int, float)):
        scam_val: int | None = max(0, min(100, int(round(float(scamalytics)))))
        sources["scamalytics"] = scam_val
    else:
        scam_val = None

    if isinstance(ip_api, dict):
        sources["ip_api"] = ip_api
        flags["ip_api"] = ip_api
    if isinstance(ipapi_is, dict):
        sources["ipapi_is"] = ipapi_is
        flags["ipapi_is"] = ipapi_is
    if isinstance(ipinfo, dict):
        sources["ipinfo"] = ipinfo
        flags["ipinfo"] = ipinfo
    if worker_is_datacenter is not None:
        flags["worker"] = {"datacenter": bool(worker_is_datacenter)}
    if rdns:
        sources["rdns"] = rdns

    best_asn = (
        checker.parse_asn(exit_asn)
        or (ipapi_is.get("asn") if isinstance(ipapi_is, dict) else None)
        or (ip_api.get("asn") if isinstance(ip_api, dict) else None)
        or (ipinfo.get("asn") if isinstance(ipinfo, dict) else None)
    )
    best_org = (
        (exit_org or "").strip()
        or (ip_api.get("org") or ip_api.get("isp") if isinstance(ip_api, dict) else "")
        or (ipapi_is.get("org") or ipapi_is.get("company") if isinstance(ipapi_is, dict) else "")
        or (ipinfo.get("org") if isinstance(ipinfo, dict) else "")
    )

    network_type = checker.classify_network(
        host,
        best_org or exit_org,
        worker_is_datacenter,
        asn=best_asn,
        rdns=rdns,
        flags=flags or None,
    )

    has_non_scam_evidence = bool(ip_api or ipapi_is or ipinfo or rdns or best_asn is not None)
    if scam_val is None and not has_non_scam_evidence:
        return None

    signal_fraud: float | None = None
    if has_non_scam_evidence:
        dc_votes = 0
        proxy_votes = 0
        abuser_flag = False
        clean_votes = 0

        for src in (ip_api, ipapi_is, ipinfo):
            if not isinstance(src, dict):
                continue
            is_dc = bool(src.get("hosting") or src.get("datacenter")) or str(src.get("type") or "").lower() in (
                "hosting", "datacenter", "education",
            )
            is_px = bool(src.get("proxy") or src.get("vpn") or src.get("tor"))
            is_ab = bool(src.get("abuser"))
            if is_dc:
                dc_votes += 1
            if is_px:
                proxy_votes += 1
            if is_ab:
                abuser_flag = True
            if not is_dc and not is_px and not is_ab:
                clean_votes += 1

        if dc_votes >= 2:
            signal_fraud = 92.0 if (proxy_votes >= 1 or abuser_flag) else 85.0
        elif dc_votes == 1 and (proxy_votes >= 1 or abuser_flag):
            signal_fraud = 78.0
        elif dc_votes == 1 or proxy_votes >= 1 or abuser_flag:
            signal_fraud = 68.0
        elif network_type == "datacenter":
            signal_fraud = 75.0
        elif network_type == "residential":
            # 多源交叉确认清洁住宅 -> 10-18 分 (单源不足以无条件给 0)
            signal_fraud = 10.0 if (clean_votes >= 2 or (clean_votes >= 1 and best_asn in checker.RESI_ASNS)) else 16.0
        else:
            signal_fraud = 40.0

        # ipapi.is 数值 abuser_score 较高时适当上调风险分
        if isinstance(ipapi_is, dict):
            ab_num = ipapi_is.get("abuser_score")
            if isinstance(ab_num, (int, float)) and ab_num >= 0.05:
                signal_fraud = min(100.0, max(signal_fraud, 65.0 + ab_num * 100.0))

    if scam_val is not None and signal_fraud is not None:
        combined = 0.60 * float(scam_val) + 0.40 * float(signal_fraud)
    elif scam_val is not None:
        combined = float(scam_val)
    else:
        combined = float(signal_fraud if signal_fraud is not None else 40.0)

    fraud_int = max(0, min(100, int(round(combined))))
    purity_int = max(0, min(100, 100 - fraud_int))

    return {
        "schema": PURITY_SCHEMA_VERSION,
        "purity": purity_int,
        "fraud": fraud_int,
        "scamalytics": scam_val,
        "network_type": network_type,
        "asn": best_asn,
        "org": best_org,
        "rdns": rdns,
        "sources": sources,
    }


def score_ip(
    ip: str,
    session: requests.Session,
    timeout: float,
    cfg: Config | None = None,
    *,
    host: str = "",
    exit_org: str | None = None,
    exit_asn: Any = None,
    worker_is_datacenter: bool | None = None,
    prefetched_ip_api: dict[str, Any] | None = None,
    cached_scamalytics: int | None = None,
    ip_api_limiter: _RateLimiter | None = None,
    scam_limiter: _RateLimiter | None = None,
    ipapi_disabled: list[bool] | None = None,
    lookup_rdns_fn: Callable[[str, float], str | None] | None = None,
) -> dict[str, Any] | None:
    """多源查询并合成单个出口 IP 的纯净度与网络属性 (零付费依赖)."""
    ip_api_res = prefetched_ip_api if prefetched_ip_api is not None else query_ip_api(ip, session, timeout, ip_api_limiter)
    ipapi_is_key = cfg.ipapi_is_key if cfg is not None else ""
    ipapi_is_res = query_ipapi_is(ip, session, timeout, api_key=ipapi_is_key, disabled_flag=ipapi_disabled)
    ipinfo_token = cfg.ipinfo_token if cfg is not None else ""
    ipinfo_res = query_ipinfo(ip, session, timeout, token=ipinfo_token) if ipinfo_token else None
    scam_res = (
        int(cached_scamalytics)
        if isinstance(cached_scamalytics, (int, float))
        else query_scamalytics(ip, session, timeout, scam_limiter)
    )
    rdns_timeout = cfg.rdns_timeout if cfg is not None else 1.5
    rdns_fn = lookup_rdns_fn or checker.lookup_rdns
    rdns_res = rdns_fn(ip, rdns_timeout)

    return synthesize_purity(
        scamalytics=scam_res,
        ip_api=ip_api_res,
        ipapi_is=ipapi_is_res,
        ipinfo=ipinfo_res,
        rdns=rdns_res,
        host=host,
        exit_org=exit_org,
        exit_asn=exit_asn,
        worker_is_datacenter=worker_is_datacenter,
    )


def _speed_load_score(speed_mbps: Any, sessions: Any) -> float:
    """带宽与并发负载评分 (0-10): 反映真实网页/图片/视频加载速度."""
    speed = float(speed_mbps or 0.0)
    sess = int(sessions or 0)
    if speed <= 0:
        base = 5.0
    elif speed >= 150.0:
        base = 10.0
    elif speed >= 10.0:
        base = 4.5 + 5.5 * (math.log10(speed) - 1.0) / (math.log10(150.0) - 1.0)
    else:
        base = max(0.5, speed / 10.0 * 4.5)

    penalty = 0.0
    if sess > 25:
        penalty = min(3.0, (sess - 25) / 22.0)
    return max(0.0, min(10.0, base - penalty))


def _latency_score(latency_ms: Any, jitter_ms: Any = None) -> float:
    """延迟与抖动评分 (0-10): 适配 CF Worker 完整 SSTP 全链耗时."""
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

    权重: 风险 45% + 类型 25% + 延迟 15% + 解锁潜力 15%.
    风险分优先读取多源合计 purity.fraud, 回退 purity.scamalytics; 完全无任何源时才用中性 6.0.
    """
    fraud = effective_fraud(node)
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

    # 有足够历史观测 (>=3 轮) 时, 将 24-72h 稳定性微调融入综合体验分 (一直在线加分, 频繁抽风/高波动扣分)
    samples_72h = int(node.get("samples_72h") or 0)
    stab_score = node.get("stability_score")
    if samples_72h >= 3 and isinstance(stab_score, (int, float)):
        if stab_score >= 85:
            total_10 += 0.3
        elif stab_score < 60:
            total_10 -= min(1.0, (60.0 - float(stab_score)) / 30.0)
    return max(0, min(100, int(round(total_10 * 10.0))))


def evaluate_pure_node(
    node: dict[str, Any],
    *,
    max_fraud: int = 30,
) -> dict[str, Any]:
    """统一判定代理池/直连节点是否为'纯净节点'.

    定义:
      1. classify_network 判住宅 (residential == 'residential')
      2. purity.effective_fraud <= POOL_MAX_FRAUD (默认 30)
      3. ipapi.is 未标记 is_proxy / is_vpn / is_tor / is_abuser
         - 若无 ipapi.is 响应 (例如未配置 IPAPI_IS_KEY 被限流返回空), 仅按前两条判定,
           并记录 flags_checked=False.
    """
    is_resi = node.get("residential") == "residential"
    fraud = effective_fraud(node)
    fraud_ok = isinstance(fraud, (int, float)) and float(fraud) <= float(max_fraud)

    pur = node.get("purity") if isinstance(node.get("purity"), dict) else {}
    sources = pur.get("sources") if isinstance(pur.get("sources"), dict) else {}
    ipapi_src = sources.get("ipapi_is") if isinstance(sources.get("ipapi_is"), dict) else None

    if ipapi_src is not None and any(
        k in ipapi_src
        for k in ("proxy", "is_proxy", "vpn", "is_vpn", "tor", "is_tor", "abuser", "is_abuser")
    ):
        flags_checked = True
        ipapi_flags = {
            "is_proxy": bool(ipapi_src.get("proxy") or ipapi_src.get("is_proxy")),
            "is_vpn": bool(ipapi_src.get("vpn") or ipapi_src.get("is_vpn")),
            "is_tor": bool(ipapi_src.get("tor") or ipapi_src.get("is_tor")),
            "is_abuser": bool(ipapi_src.get("abuser") or ipapi_src.get("is_abuser")),
        }
        flags_clean = not any(ipapi_flags.values())
    else:
        flags_checked = False
        ipapi_flags = {}
        flags_clean = True

    is_pure = bool(is_resi and fraud_ok and flags_clean)
    return {
        "is_pure": is_pure,
        "flags_checked": flags_checked,
        "ipapi_flags": ipapi_flags,
    }


def quality_score(node: dict[str, Any]) -> int | None:
    """展示用 0-10 综合质量分 (Q0-Q10); 有多源合计分或 Scamalytics 分均可产出 Q 分."""
    fraud = effective_fraud(node)
    if not isinstance(fraud, (int, float)):
        return None
    return max(0, min(10, int(round(quality_score_100(node) / 10.0))))


def _is_reusable_cache(score: Any) -> bool:
    """仅复用 schema>=2 或已包含合计欺诈分 fraud 的缓存 (不再因存在 ipapi 字段而丢弃缓存)."""
    if not isinstance(score, dict) or score.get("purity") is None:
        return False
    if int(score.get("schema") or 0) >= PURITY_SCHEMA_VERSION:
        return True
    if isinstance(score.get("fraud"), (int, float)):
        return True
    return False


def _reclassify_from_purity(item: dict[str, Any], pur: dict[str, Any]) -> None:
    """将多源纯净度拿到的 ASN/org/rDNS/flags 回写 exit 并重新精准判定 residential."""
    exit_info = item.get("exit")
    if not isinstance(exit_info, dict):
        exit_info = {}
        item["exit"] = exit_info

    if pur.get("asn") and not exit_info.get("asn"):
        exit_info["asn"] = pur["asn"]
    if pur.get("org") and not exit_info.get("org"):
        exit_info["org"] = pur["org"]
    if pur.get("rdns") and not exit_info.get("rdns"):
        exit_info["rdns"] = pur["rdns"]

    sources = pur.get("sources") if isinstance(pur.get("sources"), dict) else {}
    flags: dict[str, Any] = {}
    for k in ("ip_api", "ipapi_is", "ipinfo"):
        if isinstance(sources.get(k), dict):
            flags[k] = sources[k]
    if exit_info.get("is_datacenter") is not None:
        flags["worker"] = {"datacenter": bool(exit_info.get("is_datacenter"))}

    item["residential"] = checker.classify_network(
        str(item.get("host") or ""),
        exit_info.get("org") or pur.get("org"),
        exit_info.get("is_datacenter"),
        asn=exit_info.get("asn") or pur.get("asn"),
        rdns=exit_info.get("rdns") or pur.get("rdns"),
        flags=flags or None,
    )


def annotate(
    results: list[dict[str, Any]], history: list[dict[str, Any]], cfg: Config
) -> int:
    """给成功节点附加多源纯净度、精准网络类型与综合体验评分 (支持 schema>=2 整包缓存)."""
    cached: dict[str, dict[str, Any]] = {}
    legacy_scam: dict[str, int] = {}

    for source_list in (history, results):
        for item in source_list:
            ip = (item.get("exit") or {}).get("ip")
            score = item.get("purity")
            if not ip or not isinstance(score, dict):
                continue
            ip_s = str(ip)
            if _is_reusable_cache(score):
                cached[ip_s] = score
            elif isinstance(score.get("scamalytics"), (int, float)):
                legacy_scam[ip_s] = int(round(float(score["scamalytics"])))

    fetched: dict[str, dict[str, Any]] = {}
    pending_items: dict[str, dict[str, Any]] = {}
    if cfg.purity_check:
        for item in results:
            if not item.get("success"):
                continue
            ip = (item.get("exit") or {}).get("ip")
            if not ip:
                continue
            ip_s = str(ip)
            if ip_s in cached or ip_s in pending_items:
                continue
            pending_items[ip_s] = item
            if len(pending_items) >= cfg.purity_max_new:
                break

        if pending_items:
            session = requests.Session()
            pending_ips = list(pending_items.keys())
            # 多 IP 时优先用 ip-api 官方免费 /batch 预查, 避免排队耗时与 429
            batch_ip_api = fetch_ip_api_batch(pending_ips, session, cfg.purity_timeout) if len(pending_ips) > 2 else {}
            ip_api_limiter = _RateLimiter(60.0 / max(1.0, cfg.ip_api_rpm))
            scam_limiter = _RateLimiter(0.35)
            ipapi_disabled = [False]

            def _worker(ip_s: str) -> dict[str, Any] | None:
                node = pending_items[ip_s]
                ex = node.get("exit") if isinstance(node.get("exit"), dict) else {}
                return score_ip(
                    ip_s,
                    session,
                    cfg.purity_timeout,
                    cfg,
                    host=str(node.get("host") or ""),
                    exit_org=ex.get("org"),
                    exit_asn=ex.get("asn"),
                    worker_is_datacenter=ex.get("is_datacenter"),
                    prefetched_ip_api=batch_ip_api.get(ip_s),
                    cached_scamalytics=legacy_scam.get(ip_s),
                    ip_api_limiter=ip_api_limiter,
                    scam_limiter=scam_limiter,
                    ipapi_disabled=ipapi_disabled,
                )

            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = {pool.submit(_worker, ip_s): ip_s for ip_s in pending_ips}
                for future in as_completed(futures):
                    ip_s = futures[future]
                    try:
                        score = future.result()
                    except Exception:
                        score = None
                    if score:
                        fetched[ip_s] = score
            session.close()

    merged = {**cached, **fetched}
    annotated = 0
    for item in results:
        if not item.get("success"):
            continue
        ip = (item.get("exit") or {}).get("ip")
        ip_s = str(ip) if ip else ""
        if ip_s and ip_s in merged:
            item["purity"] = merged[ip_s]
            _reclassify_from_purity(item, merged[ip_s])
            annotated += 1
        item["quality_100"] = quality_score_100(item)
        item["quality"] = quality_score(item)

    log.info(
        "多源纯净度与体验评分: 缓存复用 %d, 本轮新查 %d/%d, 已标注纯净度 %d 个节点",
        len(cached),
        len(fetched),
        len(pending_items),
        annotated,
    )
    return annotated
