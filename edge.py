"""优选入口: 本机实测最高优先 (CloudflareSpeedTest) + 多源交叉对照公共 API + 静态兜底 + CF 网段校验.

三层优先级设计:
  Tier 1 (最高优先): 本机实测源 (LOCAL_CF_IPS / LOCAL_CF_CSV [XIU2 result.csv] / LOCAL_CF_IPS_URL)
                     严格保持本机实测排序, 绝不被 GitHub 海外 Runner 延迟覆盖或挤掉!
  Tier 2 (候选交叉): 公共优选 API (090227 / 030101 / ymyuuu / ZhiXuanWang / 微测网 / HostMonit / uouin)
                     按「被多少个独立源共同命中」交叉票数降序排前, 再做真 CF 网段 + TCP/TLS 测活
  Tier 3 (静态兜底): edge_hosts.txt 静态优选域名
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from config import Config, split_list
from logsetup import get

log = get("OPTIMAL API")
log_pool = get("EDGE POOL")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
_PORT_RE = re.compile(r"^\d{1,5}$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_JSON_KEYS = ("ip", "host", "address", "server", "hostname", "ip_address")
_CF_CHALLENGE_MARKERS = ("just a moment", "cf-chl", "challenges.cloudflare.com", "attention required!")
_HOSTMONIT_API = "api.hostmonit.com/get_optimization_ip"
_HOSTMONIT_PUBLIC_KEY = "iDetkOys"

# Cloudflare 官方公开 IPv4 Anycast 网段 (https://www.cloudflare.com/ips-v4)
CLOUDFLARE_IPV4_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    )
)

CLOUDFLARE_IPV6_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)


class EdgePoolError(RuntimeError):
    """入口池为空, 无法生成节点."""


def safe_url(url: str) -> str:
    """日志用地址: 去掉 query/fragment, 避免 key=... 进公开日志."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def is_cloudflare_ip(ip_str: str) -> bool:
    """校验 IP 是否真正归属 Cloudflare Anycast 网段 (剔除 Akamai/Fastly/假优选)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    nets = CLOUDFLARE_IPV4_NETS if ip.version == 4 else CLOUDFLARE_IPV6_NETS
    return any(ip in net for net in nets)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """IPv4/IPv6 统一过滤: 未指定/私网/回环/组播/保留/链路本地."""
    return not (
        ip.is_unspecified
        or ip.is_private
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_link_local
    )


def normalize_endpoint(token: str) -> str | None:
    """校验并规范单个端点: ip / ip:port / [ipv6]:port / 域名:port.

    非法、内网、CIDR、非 Cloudflare 裸 IP、越界端口一律返回 None.
    """
    token = token.strip().strip("\"'`").rstrip(".")
    if not token or "/" in token or len(token) > 260:
        return None

    host, port = token, "443"
    if token.startswith("["):
        matched = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?", token)
        if not matched:
            return None
        host, port = matched.group(1), matched.group(2) or "443"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        if not _is_public_ip(ip) or not is_cloudflare_ip(host):
            return None
        host = f"[{host}]"
    else:
        if token.count(":") > 1:
            return None
        if token.count(":") == 1:
            host, port = token.split(":")
            if port and not _PORT_RE.match(port):
                return None
            port = port or "443"
        try:
            ip = ipaddress.ip_address(host)
            if not _is_public_ip(ip) or not is_cloudflare_ip(host):
                return None
        except ValueError:
            if not _HOSTNAME_RE.match(host) or host != host.lower():
                return None

    if not (1 <= int(port) <= 65535):
        return None
    return f"{host}:{port}"


def parse_cfst_csv(text: str, max_loss: float = 0.10) -> list[str]:
    """解析 XIU2/CloudflareSpeedTest 导出的 result.csv (也兼容纯 IP 列表).

    XIU2 默认列: IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s)
    仅保留真 Cloudflare Anycast IP 且丢包率 <= max_loss, 保持原实测排名顺序.
    """
    raw = (text or "").strip()
    if not raw:
        return []

    found: list[str] = []
    seen: set[str] = set()
    reader = csv.reader(io.StringIO(raw))
    for row in reader:
        if not row:
            continue
        first = row[0].split("#", 1)[0].strip()
        if not first:
            continue
        ep = normalize_endpoint(first)
        if not ep:
            continue
        # 若存在丢包率列 (第 4 列, 如 0.00 或 0.00%), 过滤高丢包 IP
        if len(row) >= 4:
            loss_raw = row[3].strip().rstrip("%")
            try:
                loss_val = float(loss_raw)
                if "%" in row[3]:
                    loss_val /= 100.0
                if loss_val > max_loss:
                    continue
            except ValueError:
                pass
        if ep not in seen:
            seen.add(ep)
            found.append(ep)
    return found


def _collect_json_endpoints(obj: object, out: list[str]) -> None:
    """递归提取 JSON 中的 ip/host/address 字段或字符串端点."""
    if isinstance(obj, dict):
        for key in _JSON_KEYS:
            value = obj.get(key)
            if isinstance(value, str):
                endpoint = normalize_endpoint(value)
                if endpoint:
                    out.append(endpoint)
        for value in obj.values():
            if isinstance(value, (dict, list)):
                _collect_json_endpoints(value, out)
    elif isinstance(obj, list):
        for value in obj:
            if isinstance(value, str):
                endpoint = normalize_endpoint(value)
                if endpoint:
                    out.append(endpoint)
            elif isinstance(value, (dict, list)):
                _collect_json_endpoints(value, out)


def parse_optimal_payload(text: str) -> list[str]:
    """解析优选 API 返回内容 (兼容纯文本、JSON 以及 uouin/微测网/ip.164746 等 HTML 表格)."""
    text = (text or "").strip()
    if not text:
        return []

    if text[0] in "{[":
        try:
            found: list[str] = []
            _collect_json_endpoints(json.loads(text), found)
            return found
        except (json.JSONDecodeError, ValueError):
            pass

    if text.lstrip().startswith("<"):
        lowered = text[:4000].lower()
        if any(marker in lowered for marker in _CF_CHALLENGE_MARKERS):
            return []
        # HTML 表格页仅安全提取通过 Cloudflare CIDR 校验的裸 IPv4, 避免误抓 HTML 标签/脚本域名
        found = []
        seen: set[str] = set()
        for ip in _IPV4_RE.findall(text):
            ep = normalize_endpoint(ip)
            if ep and ep not in seen:
                seen.add(ep)
                found.append(ep)
        return found

    found = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        for token in re.split(r"[,\s]+", line):
            endpoint = normalize_endpoint(token)
            if endpoint:
                found.append(endpoint)
    return found


def _make_session(size: int) -> requests.Session:
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=size, pool_maxsize=size)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def _fetch_one(url: str, timeout: float, session: requests.Session) -> list[str]:
    headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}
    if _HOSTMONIT_API in url.lower():
        resp = session.post(url, json={"key": _HOSTMONIT_PUBLIC_KEY}, timeout=timeout, headers=headers)
    else:
        resp = session.get(url, timeout=timeout, headers=headers)
    if resp.status_code != 200:
        log.info("API 返回状态码异常 (%s): %s", resp.status_code, safe_url(url))
        return []
    return parse_optimal_payload(resp.text)


def fetch_optimal_api_endpoints_with_votes(apis: list[str], timeout: float) -> tuple[list[str], dict[str, int]]:
    """并发拉取所有公共优选 API, 统计每个真 CF IP 被多少个独立源共同命中并按交叉票数排序."""
    urls = [url for url in apis if url]
    if not urls:
        return [], {}

    results: list[list[str]] = [[] for _ in urls]
    session = _make_session(max(1, min(10, len(urls))))
    with ThreadPoolExecutor(max_workers=max(1, min(10, len(urls)))) as pool:
        futures = {}
        for index, url in enumerate(urls):
            log.info("请求优选 API: %s", safe_url(url))
            futures[pool.submit(_fetch_one, url, timeout, session)] = (index, url)
        for future in as_completed(futures):
            index, url = futures[future]
            try:
                results[index] = future.result()
            except Exception as exc:
                log.info("拉取优选 API 失败 (%s): %s: %s", safe_url(url), type(exc).__name__, exc)
    session.close()

    votes: Counter[str] = Counter()
    first_order: dict[str, int] = {}
    seq = 0
    for found in results:
        # 单个源内部去重, 保证每源至多投 1 票
        unique_in_src = list(dict.fromkeys(found))
        added = 0
        for endpoint in unique_in_src:
            votes[endpoint] += 1
            if endpoint not in first_order:
                first_order[endpoint] = seq
                seq += 1
                added += 1
        log.info("解析到 %d 个 CF 端点, 去重后新增 %d 个", len(unique_in_src), added)

    # 按跨源命中票数降序排列 (>=2 源共同命中的高质量入口优先排在最前)
    ranked = sorted(first_order.keys(), key=lambda ep: (-votes[ep], first_order[ep]))
    multi_hit = sum(1 for ep in ranked if votes[ep] >= 2)
    if ranked:
        log.info("公共源交叉对照: 共 %d 个真 CF 端点, 其中 >=2 源共同命中 %d 个", len(ranked), multi_hit)
    return ranked, dict(votes)


def fetch_optimal_api_endpoints(apis: list[str], timeout: float) -> list[str]:
    """向后兼容包装: 返回按跨源交叉票数排序的优选 API 端点列表."""
    ranked, _ = fetch_optimal_api_endpoints_with_votes(apis, timeout)
    return ranked


def load_local_measured_edges(cfg: Config) -> list[str]:
    """加载本机实测最高优先级 CF 入口 (LOCAL_CF_IPS -> LOCAL_CF_CSV -> LOCAL_CF_IPS_URL).

    支持 XIU2/CloudflareSpeedTest 的 result.csv 和逗号/换行分隔 IP 列表, 严格保持实测顺序.
    """
    raw_endpoints: list[str] = []

    # 1. 环境变量直接列表 LOCAL_CF_IPS (最适合 GitHub Actions Variables)
    for token in cfg.local_cf_ips:
        ep = normalize_endpoint(token)
        if ep:
            raw_endpoints.append(ep)

    # 2. 本地 XIU2 result.csv 或纯文本文件
    csv_path = (cfg.local_cf_csv or "").strip()
    if csv_path and os.path.exists(csv_path):
        try:
            with open(csv_path, "r", encoding="utf-8-sig") as fh:
                raw_endpoints.extend(parse_cfst_csv(fh.read(), max_loss=cfg.local_cf_max_loss))
        except Exception as exc:
            log_pool.info("读取本机实测文件失败 (%s): %s", csv_path, exc)

    # 3. 可选私密远程 URL (如托管的 result.csv / local_cf_ips.txt)
    if cfg.local_cf_ips_url:
        try:
            resp = requests.get(
                cfg.local_cf_ips_url,
                timeout=cfg.optimal_api_timeout,
                headers={"User-Agent": "Mozilla/5.0"},
            )
            if resp.status_code == 200:
                raw_endpoints.extend(parse_cfst_csv(resp.text, max_loss=cfg.local_cf_max_loss))
        except Exception as exc:
            log_pool.info("拉取 LOCAL_CF_IPS_URL 失败: %s: %s", type(exc).__name__, exc)

    deduped = list(dict.fromkeys(raw_endpoints))
    if deduped:
        log_pool.info("载入本机实测最高优先 CF 入口: %d 个 (优先于公共源, 保持实测顺序)", len(deduped))
    return deduped


def _split_host_port(endpoint: str) -> tuple[str, int]:
    if endpoint.startswith("["):
        matched = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", endpoint)
        if matched:
            return matched.group(1), int(matched.group(2) or 443)
    host, sep, port = endpoint.rpartition(":")
    if sep and port.isdigit():
        return host, int(port)
    return endpoint, 443


def probe_edge_endpoint(endpoint: str, timeout: float) -> tuple[str, float] | None:
    """解析入口并校验是否真实落入 Cloudflare 网段, 同时测量 TCP+TLS 握手耗时."""
    host, port = _split_host_port(endpoint)
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except Exception:
        return None
    if not infos:
        return None

    cf_ip = None
    for info in infos:
        ip_str = info[4][0]
        if is_cloudflare_ip(ip_str):
            cf_ip = ip_str
            break
    if not cf_ip:
        return None  # 非 Cloudflare IP (如 Akamai/死域名), 剔除!

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.perf_counter()
    try:
        with socket.create_connection((cf_ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host if not _is_ip_literal(host) else "cloudflare.com"):
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return endpoint, elapsed_ms
    except Exception:
        return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_and_select_edges(candidates: list[str], cfg: Config, limit: int | None = None) -> list[str]:
    """并发校验候选入口 (真 CF IP + TCP/TLS 存活), 按延迟排序并精简至 Top limit."""
    cap = cfg.max_edge_hosts if limit is None else max(0, int(limit))
    if cap == 0:
        return []
    if not cfg.edge_probe or not candidates:
        return candidates[:cap]

    to_probe = candidates[:60]
    verified: list[tuple[float, int, str]] = []
    with ThreadPoolExecutor(max_workers=min(20, max(1, len(to_probe)))) as pool:
        futures = {
            pool.submit(probe_edge_endpoint, ep, cfg.edge_probe_timeout): idx
            for idx, ep in enumerate(to_probe)
        }
        for future in as_completed(futures):
            idx = futures[future]
            res = future.result()
            if res is None:
                continue
            ep, ms = res
            if ms <= cfg.edge_max_latency_ms:
                verified.append((ms, idx, ep))

    verified.sort(key=lambda x: (x[0], x[1]))
    selected = [ep for _, _, ep in verified[:cap]]
    if selected:
        top_preview = ", ".join(f"{ep}({ms:.0f}ms)" for ms, _, ep in verified[:5])
        log_pool.info(
            "入口测活优选: 探测 %d -> 真CF存活 %d -> 精选 Top %d [%s]",
            len(to_probe),
            len(verified),
            len(selected),
            top_preview,
        )
        return selected

    log_pool.info("入口测活未命中 (可能受运行环境网络限制), 回退前 %d 个候选入口", cap)
    return candidates[:cap]


def static_hosts(cfg: Config) -> list[str]:
    """静态优选域名: HOSTS_ENTRY / EDGE_HOSTS 覆盖, 再追加 EDGE_HOSTS_EXTRA."""
    base = split_list(cfg.hosts_entry) if cfg.hosts_entry else list(cfg.edge_hosts)
    return base + list(cfg.edge_hosts_extra)


def build_edge_pool(cfg: Config) -> list[str]:
    """三层优先级构建优选入口池:
    1. 本机实测源 (LOCAL_CF_IPS / LOCAL_CF_CSV / LOCAL_CF_IPS_URL) 锁定排最前, 绝不被海外 Runner 重排
    2. 公共优选 API 多源交叉对照候选 (按共同命中票数优先)
    3. 静态优选域名兜底
    """
    local_edges = load_local_measured_edges(cfg)
    if len(local_edges) >= cfg.max_edge_hosts:
        selected = local_edges[: cfg.max_edge_hosts]
        log_pool.info("本机实测入口已满额 (%d/%d), 直接采用本机实测优先列表", len(selected), cfg.max_edge_hosts)
        return selected

    hosts = [ep for raw in static_hosts(cfg) if (ep := normalize_endpoint(raw))]
    api_hosts, _ = fetch_optimal_api_endpoints_with_votes(cfg.optimal_apis, cfg.optimal_api_timeout)

    local_set = set(local_edges)
    # 公共 API (交叉票数排序) 排在静态域名之前供测活精选, 避免静态域名占满探测预算
    public_candidates: list[str] = []
    seen: set[str] = set(local_set)
    for host in api_hosts + hosts:
        if not host or host in seen:
            continue
        seen.add(host)
        public_candidates.append(host)

    log_pool.info(
        "汇总入口地址池: 本机实测 %d 个, 公共 API %d 个, 静态域名 %d 个, 补位候选 %d 个",
        len(local_edges),
        len(api_hosts),
        len(hosts),
        len(public_candidates),
    )
    if not local_edges and not public_candidates:
        raise EdgePoolError("优选入口池为空: 静态域名与优选 API 均未提供有效入口, 无法生成 nodes.txt")

    remaining = max(0, cfg.max_edge_hosts - len(local_edges))
    extra_selected = probe_and_select_edges(public_candidates, cfg, limit=remaining) if remaining > 0 else []
    return local_edges + extra_selected
