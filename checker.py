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
from urllib.parse import quote, urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from config import Config
from logsetup import get
import state

log = get("CLOUDFLARE WORKER")

# 台湾确认住宅/宽带接入网 ASN (优先识别)
TW_RESI_ASNS: frozenset[int] = frozenset({
    3462,    # HiNet / Chunghwa Telecom (Data Communication Business Group)
    4780,    # SeedNet / Digital United (FarEasTone)
    9924,    # Taiwan Fixed Network (台固 / 台湾大哥大固网)
    24158,   # Taiwan Mobile (台湾大哥大)
    9674,    # FarEasTone (远传电信)
    9919,    # NCIC / Sparq (新世纪资通)
    9416,    # Asia Pacific Telecom (亚太电信)
    38841,   # Kbro (凯擘大宽频)
    17421,   # TFN / Home+ 中嘉宽频
    24154,   # Taiwan Broadband Communications (TBC 台湾宽频)
    18419,   # So-net Taiwan
    18049,   # Chief / TW Broadband ISP
    131627,  # TW Broadband / Cable
    17709,   # TWM / Home Broadband
    18182,   # So-net / TW ISP
    4782,    # Digital United / TW ISP
})

# 确认的住宅/接入网 ASN (仅数字, 比较前剥离 AS 前缀)
RESI_ASNS: frozenset[int] = frozenset(
    set(TW_RESI_ASNS)
    | {
        # 日本 (KDDI、NTT/OCN、Docomo、SoftBank、IIJ、So-net、BIGLOBE、J:COM、Nifty)
        2516, 4713, 9605, 17676, 17511, 2527, 2518, 17670, 4718,
        # 韩国 (KT、SK Broadband、LG Uplus/DACOM、SK Telecom、LG Powercomm)
        4766, 9318, 3786, 9644, 17858,
        # 香港 (HKBN、HKT/PCCW Netvigator、HGC)
        9269, 4760, 9304,
        # 菲律宾 (实测出现过: PLDT、Globe、Converge)
        9299, 4775, 132199, 17639,
        # 土耳其 (9121 Türk Telekom 已实测; 34984/15924/16135/12735 按公开资料补充, 未实测)
        9121, 34984, 15924, 16135, 12735,
        # 德国 (3320/3209/6805/8881/31334, 实测暂未见住宅出口, 先纳入白名单)
        3320, 3209, 6805, 8881, 31334,
        # 玻利维亚 (6568/27882/25620/26210, 实测暂未见住宅出口, 先纳入白名单)
        6568, 27882, 25620, 26210,
        # 北美/欧洲主流家宽补充
        7922, 701, 7018, 20115, 12322, 2856,
    }
)

# 明确机房 / 云厂商 / 研究学术网 / 广播网 ASN (直接判 datacenter, 绝不标住宅)
BAD_ASNS: frozenset[int] = frozenset({
    13335,   # Cloudflare
    209242,  # Cloudflare London / Spectrum
    9009,    # M247
    6939,    # Hurricane Electric
    1659,    # TANet (台湾学术网)
    2500,    # WIDE Project (日本研究网)
    2907,    # SINET (日本学术网)
    16509,   # AWS
    14618,   # AWS
    15169,   # Google
    396982,  # Google Cloud
    8075,    # Microsoft Azure
    14061,   # DigitalOcean
    16276,   # OVH
    24940,   # Hetzner
    20473,   # Choopa / Vultr
    63949,   # Akamai / Linode
    45102,   # Alibaba Cloud
    37963,   # Alibaba Cloud CN
    132203,  # Tencent Cloud
    135377,  # UCloud / Cloud
    136907,  # Huawei Cloud
    31898,   # Oracle Cloud
    30088,   # GTHost
    51167,   # Contabo
    60781,   # LeaseWeb
    212238,  # Datacamp
    21859,   # Zenlayer
    36352,   # ColoCrossing
    46606,   # Unified Layer
    174,     # Cogent
    54113,   # Fastly
})

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB", "LEASWEB",
    "CHOOPA", "CONTABO", "ORACLE", "IBM", "M247", "DATACAMP", "COGENT",
    "COLOCROSSING", "TANET", "SINET", "WIDE PROJECT", "SOFTETHER",
    "UNIVERSITY", "ACADEMIC", "RESEARCH", "HOSTING", "DATACENTER", "DATA CENTER",
]

RESIDENTIAL_ORG_KEYWORDS = [
    # 台湾运营商 (HiNet 正式 org 常为 Data Communication Business Group)
    "DATA COMMUNICATION BUSINESS GROUP", "CHUNGHWA TELECOM", "CHUNGHWA",
    "HINET", "SEEDNET", "DIGITAL UNITED", "FAR EASTONE", "FAREASTONE",
    "TAIWAN MOBILE", "TAIWAN FIXED", "TAIWAN BROADBAND", "KBRO",
    "ASIA PACIFIC TELECOM", "SO-NET TAIWAN",
    # 日本运营商
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE", "SO-NET",
    "IIJ", "SEIKO", "CLEVER-NET", "NIFTY",
    # 韩国运营商
    "KT CORPORATION", "KOREA TELECOM", "SK BROADBAND", "SK TELECOM",
    "LG DACOM", "LG POWERCOMM", "LG UPLUS",
    # 北美/欧/东南亚家宽
    "AT&T", "COMCAST", "XFINITY", "VERIZON", "CHARTER", "SPECTRUM",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
    "TRUE INTERNET", "AIS FIBRE", "3BB", "VNPT", "VIETTEL", "FPT",
]

_ASN_RE = re.compile(r"(?:AS)?(\d{1,10})", re.I)

_RESI_RDNS_PATTERNS = (
    re.compile(r"(?:^|\.)dynamic-ip\.hinet\.net$", re.I),
    re.compile(r"(?:^|\.)hinet-ip\.hinet\.net$", re.I),
    re.compile(r"(?:^|\.)(?:dynamic|adsl|fttb|xdsl|ppp|dhcp)[^.]*\.hinet\.net$", re.I),
    re.compile(r"(?:^|\.)seed\.net\.tw$", re.I),
    re.compile(r"(?:^|\.)tfn\.net\.tw$", re.I),
    re.compile(r"(?:^|\.)(?:ocn|bbtec|home|dion|so-net|biglobe|plala)\.ne\.jp$", re.I),
    re.compile(r"(?:^|\.)(?:kornet|hananet|dacom)\.net$", re.I),
    re.compile(r"(?:^|\.)(?:comcast\.net|res\.rr\.com|fios\.verizon\.net)$", re.I),
)

_BAD_RDNS_PATTERNS = (
    re.compile(r"(?:^|\.)rev\.sbg\.ac\.at$", re.I),
    re.compile(r"(?:^|\.)(?:ac\.jp|ac\.kr|ac\.at|ac\.uk|edu\.tw|edu)$", re.I),
    re.compile(r"(?:^|\.)(?:softether|vpngate)\.", re.I),
    re.compile(
        r"(?:^|\.)(?:amazonaws\.com|googleusercontent\.com|vultrusercontent\.com|"
        r"linodeusercontent\.com|digitaloceanspaces\.com|ovh\.net|your-server\.de)$",
        re.I,
    ),
)

_RDNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns")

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


def parse_asn(raw: Any) -> int | None:
    """提取数字 ASN (支持 3462 / 'AS3462' / 'AS3462 Data Communication Business Group')."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw > 0 else None
    text = str(raw).strip()
    if not text:
        return None
    matched = _ASN_RE.match(text)
    if not matched:
        return None
    num = int(matched.group(1))
    return num if num > 0 else None


def lookup_rdns(ip: str, timeout: float = 1.5) -> str | None:
    """短超时反向 DNS (PTR) 查询, 失败或超时静默返回 None."""
    ip = (ip or "").strip()
    if not ip:
        return None
    future = _RDNS_POOL.submit(socket.gethostbyaddr, ip)
    try:
        host, _, _ = future.result(timeout=timeout)
        return str(host).strip().rstrip(".").lower() or None
    except Exception:
        return None


def _count_dc_votes(is_datacenter: bool | None, flags: dict[str, Any] | None) -> int:
    """统计有多少个独立数据源将节点标为 hosting / proxy / datacenter."""
    votes = 0
    has_worker_flag = False
    if isinstance(flags, dict):
        if isinstance(flags.get("dc_votes"), int):
            return int(flags["dc_votes"])
        for src_name, detail in flags.items():
            if not isinstance(detail, dict):
                continue
            if src_name == "worker":
                has_worker_flag = True
            if any(
                detail.get(k) is True
                for k in ("hosting", "datacenter", "is_datacenter", "proxy", "is_proxy", "vpn", "is_vpn")
            ):
                votes += 1
            elif str(detail.get("type") or "").lower() in ("hosting", "datacenter", "education"):
                votes += 1
    if is_datacenter is True and not has_worker_flag:
        votes += 1
    return votes


def classify_network(
    host: str,
    exit_org: str | None = None,
    is_datacenter: bool | None = None,
    *,
    asn: Any = None,
    rdns: str | None = None,
    flags: dict[str, Any] | None = None,
) -> str:
    """按严格多信号优先级判定出口网络类型: datacenter / residential / unknown.

    判定顺序:
      1. ASN 命中 BAD_ASNS -> datacenter
      2. >=2 个独立免费源标 hosting/proxy/datacenter -> datacenter (覆盖 ISP 名称)
      3. host 为 public-vpn* -> datacenter
      4. rDNS 命中研究/学术/云主机模式 -> datacenter
      5. ASN 命中 RESI_ASNS -> residential
      6. rDNS 命中 HiNet/主流家宽动态域名模式 -> residential
      7. org/isp 关键词匹配 (机房关键词优先于住宅关键词)
      8. 单个 is_datacenter=True -> datacenter; 单个 is_datacenter=False 仅为弱信号不得单独判住宅
      9. 不再将 vpn12345/vpnv* 主机名一律当家宽 -> 其余返回 unknown
    """
    asn_num = parse_asn(asn)
    if asn_num is None and isinstance(flags, dict):
        for detail in flags.values():
            if isinstance(detail, dict):
                asn_num = parse_asn(detail.get("asn") or detail.get("as"))
                if asn_num is not None:
                    break

    # 1. 黑名单 ASN (云厂商/学术研究网/广播网)
    if asn_num is not None and asn_num in BAD_ASNS:
        return "datacenter"

    # 2. 多源一致标为 hosting/proxy/datacenter (即使 org 看起来像 ISP 也以多源一致为准)
    dc_votes = _count_dc_votes(is_datacenter, flags)
    if dc_votes >= 2:
        return "datacenter"

    # 3. VPN Gate public-vpn* 公共中继一律视为机房
    host_l = (host or "").strip().lower()
    if host_l.startswith("public-vpn"):
        return "datacenter"

    # 4. rDNS 命中学术研究网 / 云主机模式
    rdns_l = (rdns or "").strip().rstrip(".").lower()
    if rdns_l and any(pat.search(rdns_l) for pat in _BAD_RDNS_PATTERNS):
        return "datacenter"

    # 5. 白名单家宽 ASN
    if asn_num is not None and asn_num in RESI_ASNS:
        return "residential"

    # 6. rDNS 命中 HiNet / 主流家宽动态域名模式
    if rdns_l and any(pat.search(rdns_l) for pat in _RESI_RDNS_PATTERNS):
        return "residential"

    # 7. org / isp 关键词补充信号 (机房/研究网关键词优先)
    org_candidates: list[str] = []
    if exit_org:
        org_candidates.append(str(exit_org))
    if isinstance(flags, dict):
        for detail in flags.values():
            if isinstance(detail, dict):
                for key in ("org", "isp", "asname", "company"):
                    val = detail.get(key)
                    if val:
                        org_candidates.append(str(val))
    combined_org = " | ".join(org_candidates).upper()
    if combined_org:
        if _org_matches(combined_org, DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if _org_matches(combined_org, RESIDENTIAL_ORG_KEYWORDS):
            return "residential"

    # 8. 单源 is_datacenter=True 仍判 datacenter; 单源 is_datacenter=False 仅为弱信号不升住宅
    if dc_votes == 1:
        return "datacenter"

    # 9. 不再把 vpn12345 / vpnv* 当作住宅依据
    return "unknown"


def _apply_exit(out: dict[str, Any], payload: dict[str, Any]) -> None:
    """把 Worker 返回的出口信息写入结果字典并基于 ASN/org 做初步网络类型判定."""
    exit_info = payload.get("exit") or {}
    if not exit_info:
        out["residential"] = classify_network(out["host"], None, None)
        return
    asn_info = exit_info.get("asn") or {}
    asn_val = asn_info.get("asn") if isinstance(asn_info, dict) else asn_info
    org = (asn_info.get("org") or asn_info.get("name") or "") if isinstance(asn_info, dict) else ""
    out["exit"] = {
        "ip": exit_info.get("ip"),
        "country": exit_info.get("country"),
        "country_code": exit_info.get("country_code"),
        "city": exit_info.get("city"),
        "continent": exit_info.get("continent"),
        "asn": asn_val,
        "org": org,
        "type": asn_info.get("type") if isinstance(asn_info, dict) else None,
        "is_datacenter": exit_info.get("is_datacenter"),
    }
    out["residential"] = classify_network(
        out["host"],
        org,
        exit_info.get("is_datacenter"),
        asn=asn_val,
    )


def derive_worker_base_url(worker_check_url: str) -> str:
    """从旧 CHECK_WORKER (如 https://w.example/check?sstp=vpn:vpn@) 去掉 query 得到 CHECK_WORKER_BASE."""
    raw = (worker_check_url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        return ""
    path = (parts.path or "").rstrip("/")
    if path.lower().endswith("/check"):
        path = path[: -len("/check")]
    return urlunsplit((parts.scheme, parts.netloc, path, "", "")).rstrip("/")


def build_worker_check_url(
    worker_check_url: str,
    landing_url: str,
    host: str,
    port: int,
    *,
    worker_check_base: str = "",
) -> str:
    """按协议构建 CheckSocks5 Worker 检测 URL.

    - 默认 SSTP: 严格保持原格式 `worker_check_url + quote(host:port)` (兼容 `?sstp=vpn:vpn@` 与 `?sstp=`)
    - 其他 Worker 可拨协议 (socks5/http/https/turn): 使用 `{CHECK_WORKER_BASE}/check?{proto}={rest}`
      (若 CHECK_WORKER_BASE 未显式配置, 自动从 CHECK_WORKER 去掉 query 推导; 不破坏 SSTP 原逻辑).
    """
    raw_link = (landing_url or "").strip()
    if "://" in raw_link:
        scheme, _, rest = raw_link.partition("://")
        scheme_l = scheme.lower()
        if scheme_l in ("socks5", "http", "https", "turn"):
            base_raw = (worker_check_base or "").strip().rstrip("/") or derive_worker_base_url(worker_check_url)
            if base_raw:
                endpoint = base_raw if base_raw.lower().endswith("/check") else f"{base_raw}/check"
            else:
                parts = urlsplit(worker_check_url)
                endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path or "/check", "", ""))
            return f"{endpoint}?{scheme_l}={quote(rest, safe='')}"
    return worker_check_url + quote(f"{host}:{port}", safe="")


def check_one(node: dict[str, Any], session: requests.Session, cfg: Config) -> dict[str, Any]:
    """调用 Worker 多样本全链检测单个节点 (支持 SSTP 及 socks5/http/https/turn).

    要求连续满足 CHECK_SAMPLES 采样 (允许有限重试), 记录中位延迟与抖动,
    单次碰巧通过但二次抽风超时的节点会被准确识别.
    """
    proto = str(node.get("protocol") or "sstp").strip().lower() or "sstp"
    landing_url = str(node.get("link") or "").strip() or f"sstp://vpn:vpn@{node['host']}:{node['port']}"
    url = build_worker_check_url(
        cfg.worker_check_url,
        landing_url,
        str(node["host"]),
        int(node["port"]),
        worker_check_base=getattr(cfg, "worker_check_base", ""),
    )
    out: dict[str, Any] = dict(node)
    out.update(RESULT_DEFAULTS)
    out["protocol"] = proto
    out["link"] = landing_url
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
            exit_info = item.get("exit") if isinstance(item.get("exit"), dict) else {}
            item["residential"] = classify_network(
                item["host"],
                exit_info.get("org"),
                exit_info.get("is_datacenter"),
                asn=exit_info.get("asn"),
                rdns=exit_info.get("rdns"),
            )
        rescued += 1
    return rescued


def filter_usable_results(
    results: list[dict[str, Any]], node_stats: dict[str, dict[str, Any]], cfg: Config
) -> dict[str, int]:
    """实测可用性硬门控: 剔除高延迟、高抖动、无出口 IP 的假活节点, 并附加历史稳定率."""
    dropped = {"high_latency": 0, "high_jitter": 0, "no_exit_ip": 0}
    win_hours = int(getattr(cfg, "stability_window_hours", 72) or 72)
    for item in results:
        stab = state.summarize_stability(node_stats, item, window_hours=win_hours)
        item["stability_rate"] = stab["stability_rate"]
        item["uptime_24h"] = stab["uptime_24h"]
        item["uptime_72h"] = stab["uptime_72h"]
        item["samples_72h"] = stab["samples_72h"]
        item["latency_std_72h"] = stab["latency_std_72h"]
        item["streak_ok"] = stab["streak_ok"]
        item["stability_score"] = stab["stability_score"]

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
        # 用新版 ASN/关键词/严格规则重新做初步判定 (避免沿用旧上游把 vpn12345 盲标住宅)
        exit_info = rec.get("exit") if isinstance(rec.get("exit"), dict) else {}
        rec["residential"] = classify_network(
            host,
            exit_info.get("org"),
            exit_info.get("is_datacenter"),
            asn=exit_info.get("asn"),
            rdns=exit_info.get("rdns"),
        )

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
        pur = n.get("purity") or {}
        fraud = pur.get("fraud")
        if not isinstance(fraud, (int, float)):
            fraud = pur.get("scamalytics")
        has_f = isinstance(fraud, (int, float))
        q = n.get("quality")
        has_q = isinstance(q, (int, float))
        return (
            0 if has_f else 1,
            int(round(float(fraud))) if has_f else 100,
            0 if has_q else 1,
            -(int(round(float(q))) if has_q else -1),
            0 if n.get("residential") == "residential" else 1,
            int(n.get("worker_latency_ms") or 99999),
        )

    for items in by_cc.values():
        items.sort(key=_cand_key)

    prefer_rank = {c.upper(): idx for idx, c in enumerate(cfg.prefer_countries or [])}
    ordered_ccs = sorted(
        by_cc.keys(),
        key=lambda c: (
            0 if c in prefer_rank else 1,
            prefer_rank.get(c, 999),
            len(by_cc[c]),
            _cand_key(by_cc[c][0]),
        ),
    )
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
