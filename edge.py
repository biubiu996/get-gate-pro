"""优选入口: 静态优选域名 + 优选 API 端点合并 + Cloudflare 网段校验 + TCP/TLS 测活优选."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import time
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
_JSON_KEYS = ("ip", "host", "address", "server", "hostname", "ip_address")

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
    """解析优选 API 返回内容 (兼容纯文本与 JSON)."""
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
        return []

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
    resp = session.get(url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0"})
    if resp.status_code != 200:
        log.info("API 返回状态码异常 (%s): %s", resp.status_code, safe_url(url))
        return []
    return parse_optimal_payload(resp.text)


def fetch_optimal_api_endpoints(apis: list[str], timeout: float) -> list[str]:
    """并发拉取所有优选 API, 按配置顺序合并去重."""
    urls = [url for url in apis if url]
    if not urls:
        return []

    results: list[list[str]] = [[] for _ in urls]
    session = _make_session(max(1, min(8, len(urls))))
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(urls)))) as pool:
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

    endpoints: list[str] = []
    seen: set[str] = set()
    for found in results:
        added = 0
        for endpoint in found:
            if endpoint in seen:
                continue
            seen.add(endpoint)
            endpoints.append(endpoint)
            added += 1
        log.info("解析到 %d 个 CF 端点, 去重后新增 %d 个", len(found), added)
    return endpoints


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


def probe_and_select_edges(candidates: list[str], cfg: Config) -> list[str]:
    """并发校验候选入口 (真 CF IP + TCP/TLS 存活), 按延迟排序并精简至 Top N."""
    if not cfg.edge_probe or not candidates:
        return candidates[: cfg.max_edge_hosts]

    # 限制最多探测 60 个候选 (静态域名优先 + API 前段), 保证速度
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
    selected = [ep for _, _, ep in verified[: cfg.max_edge_hosts]]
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

    log_pool.info("入口测活未命中 (可能受运行环境网络限制), 回退前 %d 个静态入口", cfg.max_edge_hosts)
    return candidates[: cfg.max_edge_hosts]


def static_hosts(cfg: Config) -> list[str]:
    """静态优选域名: HOSTS_ENTRY / EDGE_HOSTS 覆盖, 再追加 EDGE_HOSTS_EXTRA."""
    base = split_list(cfg.hosts_entry) if cfg.hosts_entry else list(cfg.edge_hosts)
    return base + list(cfg.edge_hosts_extra)


def build_edge_pool(cfg: Config) -> list[str]:
    """合并静态优选域名与优选 API 端点, 校验 CF 网段并精简排序."""
    hosts = [ep for raw in static_hosts(cfg) if (ep := normalize_endpoint(raw))]
    api_hosts = fetch_optimal_api_endpoints(cfg.optimal_apis, cfg.optimal_api_timeout)

    combined: list[str] = []
    seen: set[str] = set()
    for host in hosts + api_hosts:
        if not host or host in seen:
            continue
        seen.add(host)
        combined.append(host)

    log_pool.info(
        "汇总入口地址池: 静态域名 %d 个, API 获取 %d 个, 去重合并 %d 个",
        len(hosts),
        len(api_hosts),
        len(combined),
    )
    if not combined:
        raise EdgePoolError("优选入口池为空: 静态域名与优选 API 均未提供有效入口, 无法生成 nodes.txt")

    return probe_and_select_edges(combined, cfg)
