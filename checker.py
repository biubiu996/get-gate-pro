"""检测 Worker 调用: 并发多样本全链检测、抖动评估、真实可用性过滤、网络类型判定.

核心修复 (解决"测速能通但实际用卡死"):
1. 默认 2 次全链 Worker 采样取中位数, 并记录抖动 jitter_ms, 剔除单次侥幸抽风节点
2. 彻底禁止用美国 GitHub Runner 的空握手 RTT 覆盖真实 Worker 全链延迟
3. 默认关闭 SSTP 空握手强行复活 Worker 失败节点 (SSTP_RESCUE=0), 杜绝僵尸节点混入订阅
4. 引入真实全链延迟上限与抖动上限门控, 同步汇总历史稳定率 (ok/seen)
"""

from __future__ import annotations

import re
import socket
import ssl
import statistics
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter

from config import Config
from logsetup import get

log = get("CLOUDFLARE WORKER")

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB", "LEASWEB",
    "CHOOPA", "CONTABO", "ORACLE", "IBM", "M247", "DATACAMP", "COGENT",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE", "SO-NET",
    "IIJ", "SEIKO", "CLEVER-NET", "KT CORPORATION", "SK BROADBAND", "LG DACOM",
    "LG POWERCOMM", "LG UPLUS", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
    "CHUNGHWA", "TRUE INTERNET", "AIS FIBRE", "3BB", "VNPT", "VIETTEL", "FPT",
]

RESULT_DEFAULTS: dict[str, Any] = {
    "protocol": "sstp",
    "status": "failed",
    "success": False,
    "latency_ms": None,
    "worker_latency_ms": None,
    "jitter_ms": None,
    "colo": None,
    "exit": None,
    "residential": "unknown",
    "error": None,
    "worker_error": False,
    "verified_by": "worker",
}


def make_session(concurrency: int) -> requests.Session:
    """创建共享 Session, 连接池大小与并发数对齐 (避免默认 10 条连接瓶颈)."""
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=concurrency, pool_maxsize=concurrency)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def _org_matches(org: str, keywords: Iterable[str]) -> bool:
    """按词边界匹配运营商关键词, 避免 OCN 命中 DOCN 之类的误伤."""
    for keyword in keywords:
        pattern = rf"(?<![A-Z0-9]){re.escape(keyword)}(?![A-Z0-9])"
        if re.search(pattern, org):
            return True
    return False


def classify_network(host: str, exit_org: str | None, is_datacenter: bool | None = None) -> str:
    """判定出口网络类型: datacenter / residential / unknown."""
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    org = (exit_org or "").upper()
    if org:
        if _org_matches(org, DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if _org_matches(org, RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    host = host.lower()
    if host.startswith("public-vpn"):
        return "datacenter"
    if re.match(r"^vpn\d{5,}", host) or re.match(r"^vpnv\d+", host):
        return "residential"
    return "unknown"


def _apply_exit(out: dict[str, Any], payload: dict[str, Any]) -> None:
    """把 Worker 返回的出口信息写入结果字典."""
    exit_info = payload.get("exit") or {}
    if not exit_info:
        out["residential"] = classify_network(out["host"], None, None)
        return
    asn = exit_info.get("asn") or {}
    org = asn.get("org") or asn.get("name") or ""
    out["exit"] = {
        "ip": exit_info.get("ip"),
        "country": exit_info.get("country"),
        "country_code": exit_info.get("country_code"),
        "city": exit_info.get("city"),
        "continent": exit_info.get("continent"),
        "asn": asn.get("asn"),
        "org": org,
        "type": asn.get("type"),
        "is_datacenter": exit_info.get("is_datacenter"),
    }
    out["residential"] = classify_network(out["host"], org, exit_info.get("is_datacenter"))


def check_one(node: dict[str, Any], session: requests.Session, cfg: Config) -> dict[str, Any]:
    """调用 Worker 多样本全链检测单个节点.

    要求连续满足 CHECK_SAMPLES 采样 (允许有限重试), 记录中位延迟与抖动,
    单次碰巧通过但二次抽风超时的节点会被准确识别.
    """
    url = cfg.worker_check_url + quote(f"{node['host']}:{node['port']}", safe="")
    out: dict[str, Any] = dict(node)
    out.update(RESULT_DEFAULTS)
    out["link"] = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
    out["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    samples: list[float] = []
    failures = 0
    max_rounds = cfg.check_samples + max(0, cfg.check_retries)
    for _ in range(max_rounds):
        t0 = time.perf_counter()
        try:
            resp = session.get(
                url, timeout=cfg.check_timeout, headers={"User-Agent": "Mozilla/5.0 (gate-checker/2.0)"}
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code != 200:
                failures += 1
                out["worker_error"] = True
                out["error"] = f"HTTP {resp.status_code}"
            else:
                payload = resp.json()
                out["colo"] = payload.get("colo")
                _apply_exit(out, payload)
                if payload.get("success"):
                    reported = float(payload.get("responseTime") or 0.0)
                    # 若 Worker 未返回有效 responseTime, 退回真实请求墙钟耗时
                    sample_ms = reported if reported > 0 else wall_ms
                    samples.append(sample_ms)
                    out["error"] = None
                    if len(samples) >= cfg.check_samples:
                        break
                else:
                    failures += 1
                    out["error"] = payload.get("error") or payload.get("message") or "check failed"
        except Exception as exc:
            failures += 1
            out["worker_error"] = True
            out["error"] = f"{type(exc).__name__}: {exc}"
        if failures > cfg.check_retries:
            break
        time.sleep(0.35)

    # 必须拿到足够样本才算稳定通过 (避免 2 次里挂 1 次的抽风节点浑水摸鱼)
    if len(samples) >= cfg.check_samples:
        med = round(statistics.median(samples))
        jitter = round(max(samples) - min(samples)) if len(samples) > 1 else 0
        out["success"] = True
        out["status"] = "success"
        out["latency_ms"] = med
        out["worker_latency_ms"] = med
        out["jitter_ms"] = jitter
        out["latency_samples"] = [round(value) for value in samples]
    else:
        out["success"] = False
        out["status"] = "failed"
        if samples and not out["error"]:
            out["error"] = f"unstable ({len(samples)}/{cfg.check_samples} samples)"
    return out


SSTP_PROBE_PATH = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"


def probe_sstp(host: str, port: int, timeout: float) -> tuple[float, bytes]:
    """直接对节点做 TLS + SSTP_DUPLEX_POST 握手, 返回 (耗时毫秒, 应答前 64 字节)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    started = time.perf_counter()
    with socket.create_connection((host, int(port)), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            request = (
                f"SSTP_DUPLEX_POST {SSTP_PROBE_PATH} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Content-Length: 18446744073709551615\r\n\r\n"
            )
            tls.sendall(request.encode())
            return (time.perf_counter() - started) * 1000.0, tls.recv(64)


def probe_latencies(results: list[dict[str, Any]], cfg: Config) -> None:
    """可选独立 SSTP 握手诊断 (仅记录 probe_latency_ms, 绝不覆盖真实 Worker 延迟)."""
    if not cfg.sstp_probe or not results:
        return

    def _one(item: dict[str, Any]) -> int | None:
        try:
            elapsed_ms, response = probe_sstp(item["host"], item["port"], cfg.sstp_probe_timeout)
        except Exception:
            return None
        if b"HTTP/" in response and b" 200" in response:
            return round(elapsed_ms)
        return None

    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {pool.submit(_one, item): item for item in results}
        for future in as_completed(futures):
            item = futures[future]
            probe_ms = future.result()
            if probe_ms is not None:
                item["probe_latency_ms"] = probe_ms


def apply_probe_results(results: list[dict[str, Any]], cfg: Config) -> int:
    """安全应用探测结果: 绝不覆盖真实 Worker 延迟; 仅当显式开启 SSTP_RESCUE 时才兜底挽回."""
    rescued = 0
    for item in results:
        probe_ms = item.get("probe_latency_ms")
        if probe_ms is None:
            continue
        if item.get("success"):
            # 保留真实 Worker 全链延迟, 不被 Runner 本地空握手污染!
            continue
        if not cfg.sstp_rescue:
            continue
        item["success"] = True
        item["status"] = "success"
        item["latency_ms"] = probe_ms
        item["error"] = None
        item["verified_by"] = "sstp_probe"
        if item.get("residential") in (None, "unknown"):
            item["residential"] = classify_network(item["host"], None)
        rescued += 1
    return rescued


def filter_usable_results(
    results: list[dict[str, Any]], node_stats: dict[str, dict[str, Any]], cfg: Config
) -> dict[str, int]:
    """实测可用性硬门控: 剔除高延迟、高抖动、无出口 IP 的假活节点, 并附加历史稳定率."""
    dropped = {"high_latency": 0, "high_jitter": 0, "no_exit_ip": 0}
    for item in results:
        key = f"{str(item.get('host') or '').strip().lower()}:{int(item.get('port') or 0)}"
        rec = node_stats.get(key) or {}
        seen = int(rec.get("seen") or 0)
        ok = int(rec.get("ok") or 0)
        item["stability_rate"] = round(ok / seen, 3) if seen > 0 else None

        if not item.get("success"):
            continue

        lat = item.get("worker_latency_ms")
        if lat is None:
            lat = item.get("latency_ms")
        jitter = item.get("jitter_ms") or 0
        exit_ip = (item.get("exit") or {}).get("ip")

        if not cfg.sstp_rescue and not exit_ip:
            item["success"] = False
            item["status"] = "filtered"
            item["error"] = "no verified exit IP"
            dropped["no_exit_ip"] += 1
            continue
        if cfg.max_worker_latency_ms > 0 and isinstance(lat, (int, float)) and lat > cfg.max_worker_latency_ms:
            item["success"] = False
            item["status"] = "filtered"
            item["error"] = f"high latency ({lat}ms > {cfg.max_worker_latency_ms}ms)"
            dropped["high_latency"] += 1
            continue
        if cfg.max_jitter_ms > 0 and isinstance(jitter, (int, float)) and jitter > cfg.max_jitter_ms:
            item["success"] = False
            item["status"] = "filtered"
            item["error"] = f"high jitter ({jitter}ms > {cfg.max_jitter_ms}ms)"
            dropped["high_jitter"] += 1
            continue

    if any(dropped.values()):
        log.info(
            "可用性硬门控剔除: 高延迟(>%dms) %d, 高抖动(>%dms) %d, 无出口IP %d",
            cfg.max_worker_latency_ms,
            dropped["high_latency"],
            cfg.max_jitter_ms,
            dropped["high_jitter"],
            dropped["no_exit_ip"],
        )
    return dropped


def check_all(nodes: list[dict[str, Any]], session: requests.Session, cfg: Config) -> list[dict[str, Any]]:
    """并发检测全部候选节点."""
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = [pool.submit(check_one, node, session, cfg) for node in nodes]
        for future in as_completed(futures):
            results.append(future.result())
    return results


def check_from_upstream(
    upstream_url: str,
    live_nodes: list[dict[str, Any]],
    session: requests.Session,
    cfg: Config,
) -> list[dict[str, Any]]:
    """混合精炼模式: 拉取上游 Worker 校验产物, 剔除僵尸/恢复真实 worker_latency_ms,
    合并实时 VPN Gate 带宽/负载/在线时长, 并对候选做真实多样本 SSTP 存活复检."""
    resp = session.get(
        upstream_url, timeout=cfg.http_timeout, headers={"User-Agent": "Mozilla/5.0 (gate-checker/2.0)"}
    )
    resp.raise_for_status()
    payload = resp.json()
    raw_avail = payload.get("available") if isinstance(payload, dict) else []
    if not isinstance(raw_avail, list):
        return []

    live_by_key = {f"{str(n['host']).lower()}:{int(n['port'])}": n for n in live_nodes}
    live_by_host = {str(n["host"]).lower(): n for n in live_nodes}
    live_by_ip = {str(n["ip"]): n for n in live_nodes if n.get("ip")}
    candidates: list[dict[str, Any]] = []
    skipped_zombie = 0
    for item in raw_avail:
        if not isinstance(item, dict):
            continue
        # 严格剔除仅靠空握手复活的僵尸节点, 只保留真正经 Worker 校验有出口 IP 的节点!
        if item.get("verified_by") == "sstp_probe" or not (item.get("exit") or {}).get("ip"):
            skipped_zombie += 1
            continue
        host = str(item.get("host") or "").strip().lower()
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        if not host or not (1 <= port <= 65535):
            continue

        # 还原被旧版覆盖掉的真实 Worker 全链延迟!
        real_wlat = item.get("worker_latency_ms")
        if not isinstance(real_wlat, (int, float)) or real_wlat <= 0:
            real_wlat = item.get("latency_ms")

        rec = dict(item)
        rec["host"] = host
        rec["port"] = port
        rec["worker_latency_ms"] = int(round(float(real_wlat))) if isinstance(real_wlat, (int, float)) else None
        rec["latency_ms"] = rec["worker_latency_ms"]

        # 合并实时 VPN Gate 带宽 / 在线人数 / 在线时长元数据
        key = f"{host}:{port}"
        live = live_by_key.get(key) or live_by_host.get(host) or live_by_ip.get(str(item.get("ip") or ""))
        if live:
            for f in ("speed_mbps", "sessions", "uptime_min", "vpngate_score", "vpngate_ping_ms"):
                rec[f] = live.get(f, 0)
            rec["in_live_vpngate"] = True
        else:
            rec.setdefault("speed_mbps", 0.0)
            rec.setdefault("sessions", 0)
            rec.setdefault("uptime_min", 0)
            rec["in_live_vpngate"] = False

        # 预过滤: 若实测带宽/负载/延迟明显超标直接跳过复检
        spd = float(rec.get("speed_mbps") or 0.0)
        if cfg.min_speed_mbps > 0 and spd > 0 and spd < cfg.min_speed_mbps:
            continue
        if cfg.max_sessions > 0 and int(rec.get("sessions") or 0) > cfg.max_sessions:
            continue
        if cfg.max_worker_latency_ms > 0 and isinstance(rec["worker_latency_ms"], int) and rec["worker_latency_ms"] > cfg.max_worker_latency_ms:
            continue
        candidates.append(rec)

    # 按国家轮转挑选复检候选 (每国优先最干净/低延迟的节点, 彻底避免日韩占满配额把其他国家挤掉!)
    by_cc: dict[str, list[dict[str, Any]]] = {}
    for n in candidates:
        cc = str(n.get("country_code") or "?").upper()
        if cc == "CN":
            continue
        by_cc.setdefault(cc, []).append(n)

    def _cand_key(n: dict[str, Any]) -> tuple[Any, ...]:
        fraud = (n.get("purity") or {}).get("scamalytics")
        has_f = isinstance(fraud, (int, float))
        q = n.get("quality")
        has_q = isinstance(q, (int, float))
        return (
            0 if has_f else 1,
            int(fraud) if has_f else 100,
            0 if has_q else 1,
            -(int(round(float(q))) if has_q else -1),
            0 if n.get("residential") == "residential" else 1,
            int(n.get("worker_latency_ms") or 99999),
        )

    for items in by_cc.values():
        items.sort(key=_cand_key)

    ordered_ccs = sorted(by_cc.keys(), key=lambda c: (len(by_cc[c]), _cand_key(by_cc[c][0])))
    balanced: list[dict[str, Any]] = []
    limit = cfg.max_check_nodes if cfg.max_check_nodes > 0 else len(candidates)
    round_idx = 0
    while len(balanced) < limit:
        added = False
        for cc in ordered_ccs:
            bucket = by_cc[cc]
            if round_idx < len(bucket):
                balanced.append(bucket[round_idx])
                added = True
                if len(balanced) >= limit:
                    break
        if not added:
            break
        round_idx += 1
    candidates = balanced

    log.info(
        "上游精炼模式: 原始 %d -> 剔除僵尸 %d & 超标后留 %d, 开始现场 2 样本 SSTP 存活复检",
        len(raw_avail),
        skipped_zombie,
        len(candidates),
    )

    def _verify_live(item: dict[str, Any]) -> dict[str, Any]:
        samples: list[float] = []
        for _ in range(max(1, cfg.check_samples)):
            try:
                ms, resp_bytes = probe_sstp(item["host"], item["port"], cfg.sstp_probe_timeout)
                if b"HTTP/" in resp_bytes and b" 200" in resp_bytes:
                    samples.append(ms)
            except Exception:
                break
        if len(samples) >= max(1, cfg.check_samples):
            item["success"] = True
            item["status"] = "success"
            item["probe_latency_ms"] = round(statistics.median(samples))
            item["jitter_ms"] = round(max(samples) - min(samples)) if len(samples) > 1 else 0
            item["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        else:
            item["success"] = False
            item["status"] = "failed"
            item["error"] = "live SSTP recheck failed"
        return item

    verified: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = [pool.submit(_verify_live, item) for item in candidates]
        for fut in as_completed(futures):
            verified.append(fut.result())
    return verified
