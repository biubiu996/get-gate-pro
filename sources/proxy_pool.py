"""全球免费 Worker 落地池采集与全链验证器 (sources/proxy_pool.py).

架构约束:
  1. 严格保持纯 edgetunnel 链路: 客户端 -> CF 优选入口 -> Worker -> $socks5:// | $http:// | $https:// 落地
  2. 默认关闭 (`ENABLE_RESI_POOL=0`), 关闭时输出与原流水线逐字节一致
  3. Worker 落地来源 (按"纯净 + 长期可用"排序, 每源独立开关, 60s 超时, 单源失败不影响整体):
     - proxifly 国家文件 (`ENABLE_PROXIFLY=1`, 默认开)
     - monosans proxies.json (`ENABLE_MONOSANS=1`, 默认开)
     - proxyscrape v4 API (`ENABLE_PROXYSCRAPE=1`, 默认开)
     - trio666/proxy-checker (`ENABLE_TRIO666=0`, 默认关)
     - dpangestuw/Free-Proxy (`ENABLE_DPANGESTUW=0`, 默认关)
     - gfpcom/free-proxy-list http (`ENABLE_GFPCOM=0`, 默认关)
     - proxmint/free-proxy-list (`ENABLE_PROXMINT=1`, 默认开, 全量测不抽样)
  4. 目标国家 `POOL_COUNTRIES` 默认 `*` (全球); 每源抽样上限 `POOL_SAMPLE_CAP=700` 按 md5(协议://ip:port) 确定性排序
  5. 验证流程严格按序:
     (1) asyncio TCP 预筛 (4s, 并发 500)
     (2) 经代理请求 https://www.cloudflare.com/cdn-cgi/trace (严格 TLS 证书校验, >=30s, <=60 并发; 丢弃 Tor loc=T1; 证书异常拉黑 24h)
     (3) 调用自有 Worker `{CHECK_WORKER_BASE}/check?{proto}={host:port}` 全链复测 (以 Worker 返回出口 IP 为准)
     (4) 出口 IP 严格 ASN 白名单 + rDNS 加分 + purity.py 纯净度评分 (`POOL_MAX_FRAUD=30` + ipapi.is 标记) + 可选 AI 三站检测 (`SITE_CHECK=1`)
     (5) 连续 2 次 (间隔 >=10 分钟) 发布; `POOL_STICKY=1` 老节点不被普通新节点挤掉; `POOL_DROP_FAILS` 长寿节点容错;
         `POOL_COUNTRY_FILL=pure|fill` 控制纯净优先与国家点亮
"""

from __future__ import annotations

import asyncio
import base64
import bisect
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import ipaddress
import json
import os
import re
import ssl
import statistics
import struct
import tempfile
import time
from collections import defaultdict
from dataclasses import replace
from typing import Any

import certifi
import requests

import checker
import output
import purity
import state
from config import Config
from logsetup import get
from sources import vpntaiwan

log = get("RESI POOL")

ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"socks5", "http", "https"})
DEFAULT_COUNTRIES: tuple[str, ...] = ("TW", "JP", "KR", "HK", "SG", "PH", "TR", "DE", "BO")

PROXIFLY_COUNTRIES_API = "https://api.github.com/repos/proxifly/free-proxy-list/contents/proxies/countries"
PROXIFLY_TXT_TEMPLATE = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/{cc}/data.txt"
PROXIFLY_ALL_TXT_URL = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt"
MONOSANS_JSON_URL = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"
PROXYSCRAPE_V4_URL = (
    "https://api.proxyscrape.com/v4/free-proxy-list/get"
    "?request=display_proxies&proxy_format=protocolipport&format=json"
)
TRIO666_URLS: tuple[tuple[str, str], ...] = (
    ("socks5", "https://raw.githubusercontent.com/trio666/proxy-checker/main/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/trio666/proxy-checker/main/http.txt"),
)
DPANGESTUW_URLS: tuple[tuple[str, str], ...] = (
    ("socks5", "https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks5_proxies.txt"),
    ("http", "https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt"),
)
GFPCOM_HTTP_URL = "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/http.txt"
PROXMINT_URLS: tuple[tuple[str, str], ...] = (
    ("socks5", "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/http.txt"),
    ("https", "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/https.txt"),
)
IPDENY_ZONE_TEMPLATE = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"

_PROXY_LINE_RE = re.compile(
    r"^(?:([a-z0-9]+)://)?(?:([^:@\s]+):([^@\s]+)@)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$",
    re.I,
)
_BONUS_RDNS_PATTERNS = (
    re.compile(r"(?:^|\.)dynamic-ip\.hinet\.net$", re.I),
    re.compile(r"(?:^|\.)hinet-ip\.hinet\.net$", re.I),
    re.compile(r"(?:^|\.)ocn\.ne\.jp$", re.I),
    re.compile(r"(?:^|\.)pldt\.net$", re.I),
    re.compile(r"(?:^|\.)globe\.com\.ph$", re.I),
    re.compile(r"(?:^|\.)convergeict\.com$", re.I),
    re.compile(r"(?:^|\.)(?:ttnet|turktelekom)\.com\.tr$", re.I),
    re.compile(r"(?:^|\.)netvigator\.com$", re.I),
)
_GEO_BLOCK_PATTERNS = (
    re.compile(r"not\s+available\s+in\s+your\s+(?:country|region)", re.I),
    re.compile(r"isn'?t\s+available\s+in\s+your\s+(?:country|region)", re.I),
    re.compile(r"unsupported[_\s-]country", re.I),
    re.compile(r"services?\s+are\s+not\s+available\s+in\s+your\s+(?:country|region)", re.I),
)
_CF_CHALLENGE_PATTERNS = (
    re.compile(r"just\s+a\s+moment", re.I),
    re.compile(r"cf-mitigated", re.I),
    re.compile(r"challenges\.cloudflare\.com", re.I),
)

_AI_SITE_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("chatgpt", "chatgpt.com", "/"),
    ("gemini", "gemini.google.com", "/"),
    ("claude", "claude.ai", "/"),
)


def _is_global_ipv4(text: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(text)
        return bool(ip.is_global)
    except ValueError:
        return False


def proxy_key(protocol: str, ip: str, port: int, auth: str = "") -> str:
    """稳定匿名历史键 (按 协议://ip:port 哈希, 不暴露凭据)."""
    digest = hashlib.sha256(f"{protocol.lower()}|{ip.strip()}|{int(port)}|{auth}".encode("utf-8")).hexdigest()[:16]
    return f"rp:{digest}"


def sample_md5_key(item: dict[str, Any]) -> str:
    """确定性抽样排序键: md5(协议://ip:port), 保证每轮抽到同一批代理以统计历史可用率."""
    proto = str(item.get("protocol") or "").strip().lower()
    host = str(item.get("host") or "").strip()
    port = int(item.get("port") or 0)
    return hashlib.md5(f"{proto}://{host}:{port}".encode("utf-8")).hexdigest()


def sample_deterministic_md5(items: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
    """按 md5(协议://ip:port) 确定性排序取前 cap 个 (绝不使用随机数)."""
    if cap <= 0 or len(items) <= cap:
        return sorted(items, key=sample_md5_key)
    ordered = sorted(items, key=sample_md5_key)
    return ordered[:cap]


def has_rdns_bonus(rdns: str | None) -> bool:
    if not rdns:
        return False
    text = rdns.strip().rstrip(".").lower()
    return any(pat.search(text) for pat in _BONUS_RDNS_PATTERNS)


def _github_headers(cfg: Config) -> dict[str, str]:
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)",
        "Accept": "application/vnd.github+json",
    }
    if getattr(cfg, "github_token", ""):
        headers["Authorization"] = f"Bearer {cfg.github_token}"
    return headers


# ---------------------------------------------------------------------------
# 1. ipdeny 国家 CIDR 索引 (24h 文件缓存 + 二分查找 O(log N))
# ---------------------------------------------------------------------------


class CountryCidrIndex:
    """基于 ipdeny {cc}-aggregated.zone 的高速 IPv4 国家 CIDR 查找器."""

    def __init__(self, intervals: list[tuple[int, int, str]] | None = None) -> None:
        sorted_iv = sorted(intervals or [], key=lambda x: x[0])
        self._intervals: list[tuple[int, int, str]] = sorted_iv
        self._starts: list[int] = [x[0] for x in sorted_iv]

    def __len__(self) -> int:
        return len(self._intervals)

    @classmethod
    def from_zone_texts(cls, zones_by_cc: dict[str, str]) -> "CountryCidrIndex":
        intervals: list[tuple[int, int, str]] = []
        for cc, text in zones_by_cc.items():
            cc_u = cc.strip().upper()
            for raw in (text or "").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or "/" not in line:
                    continue
                try:
                    net = ipaddress.IPv4Network(line, strict=False)
                except ValueError:
                    continue
                intervals.append((int(net.network_address), int(net.broadcast_address), cc_u))
        return cls(intervals)

    def lookup(self, ip_str: str) -> str | None:
        try:
            ip_int = int(ipaddress.IPv4Address(ip_str))
        except ValueError:
            return None
        idx = bisect.bisect_right(self._starts, ip_int) - 1
        if idx < 0:
            return None
        start, end, cc = self._intervals[idx]
        if start <= ip_int <= end:
            return cc
        return None


def load_ipdeny_index(
    countries: list[str],
    session: requests.Session,
    *,
    cache_dir: str = "",
    ttl_hours: float = 24.0,
    timeout: float = 30.0,
) -> CountryCidrIndex:
    """加载目标国家 ipdeny aggregated.zone (本地临时目录缓存 24h, 单国失败跳过)."""
    if not countries:
        return CountryCidrIndex()
    base_dir = cache_dir.strip() or os.path.join(tempfile.gettempdir(), "get_gate_ipdeny")
    os.makedirs(base_dir, exist_ok=True)
    now = time.time()
    ttl_sec = ttl_hours * 3600.0
    zones: dict[str, str] = {}

    for cc in countries:
        cc_l = cc.strip().lower()
        cc_u = cc_l.upper()
        cache_path = os.path.join(base_dir, f"{cc_l}-aggregated.zone")
        text = ""
        if os.path.exists(cache_path):
            try:
                if (now - os.path.getmtime(cache_path)) < ttl_sec:
                    with open(cache_path, "r", encoding="utf-8") as fh:
                        text = fh.read()
            except Exception:
                text = ""
        if not text:
            url = IPDENY_ZONE_TEMPLATE.format(cc=cc_l)
            try:
                resp = session.get(url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (gate-checker/2.0)"})
                if resp.status_code == 200 and resp.text.strip():
                    text = resp.text
                    try:
                        with open(cache_path, "w", encoding="utf-8") as fh:
                            fh.write(text)
                    except Exception:
                        pass
            except Exception as exc:
                log.info("拉取 ipdeny %s CIDR 失败 (已跳过): %s", cc_u, exc)
                if os.path.exists(cache_path):
                    try:
                        with open(cache_path, "r", encoding="utf-8") as fh:
                            text = fh.read()
                    except Exception:
                        text = ""
        if text:
            zones[cc_u] = text

    index = CountryCidrIndex.from_zone_texts(zones)
    log.info("ipdeny CIDR 索引就绪: %d 国, %d 条网段", len(zones), len(index))
    return index


# ---------------------------------------------------------------------------
# 2. 6 源解析器 (严格只留 socks5 / http / https; 抽样按 md5 确定性排序)
# ---------------------------------------------------------------------------


def parse_proxy_txt_lines(
    lines: Any,
    *,
    source_name: str,
    default_scheme: str = "",
    declared_country: str = "",
    cidr_index: CountryCidrIndex | None = None,
    allowed_countries: set[str] | None = None,
) -> list[dict[str, Any]]:
    """通用文本代理列表解析器: 支持 `proto://[user:pass@]ip:port` 与裸 `ip:port`."""
    out: list[dict[str, Any]] = []
    default_l = default_scheme.strip().lower()
    decl_u = declared_country.strip().upper()

    for raw in lines:
        line = str(raw or "").strip()
        if not line or line.startswith("#"):
            continue
        matched = _PROXY_LINE_RE.match(line)
        if not matched:
            continue
        proto = (matched.group(1) or default_l).lower()
        if proto not in ALLOWED_PROTOCOLS:
            continue
        user = (matched.group(2) or "").strip()
        pwd = (matched.group(3) or "").strip()
        ip = matched.group(4).strip()
        port = int(matched.group(5))
        if not (1 <= port <= 65535) or not _is_global_ipv4(ip):
            continue

        label_cc = decl_u
        if not label_cc and cidr_index is not None and len(cidr_index) > 0:
            label_cc = cidr_index.lookup(ip) or ""
            if allowed_countries and not label_cc:
                continue
        if allowed_countries and label_cc and label_cc not in allowed_countries:
            continue

        landing_url = vpntaiwan.build_landing_url(proto, ip, port, user, pwd)
        if not landing_url:
            continue

        auth = f"{user}:{pwd}" if (user or pwd) else ""
        out.append(
            {
                "node_id": proxy_key(proto, ip, port, auth),
                "protocol": proto,
                "host": ip,
                "port": port,
                "username": user,
                "password": pwd,
                "link": landing_url,
                "ip": ip,
                "label_country": label_cc or "?",
                "pool_source": source_name,
            }
        )
    return out


def parse_monosans_json(
    payload: Any,
    *,
    allowed_countries: set[str] | None = None,
) -> list[dict[str, Any]]:
    """解析 monosans/proxy-list 的 proxies.json (只留 socks5/http/https)."""
    if not isinstance(payload, list):
        return []
    out: list[dict[str, Any]] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("protocol") or "").strip().lower()
        if proto not in ALLOWED_PROTOCOLS:
            continue
        host = str(row.get("host") or "").strip()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535) or not _is_global_ipv4(host):
            continue

        geo = row.get("geolocation") if isinstance(row.get("geolocation"), dict) else {}
        country_obj = geo.get("country") if isinstance(geo.get("country"), dict) else {}
        label_cc = str(country_obj.get("iso_code") or "").strip().upper()
        if allowed_countries and label_cc not in allowed_countries:
            continue

        user = str(row.get("username") or "").strip()
        pwd = str(row.get("password") or "").strip()
        landing_url = vpntaiwan.build_landing_url(proto, host, port, user, pwd)
        if not landing_url:
            continue

        asn_obj = row.get("asn") if isinstance(row.get("asn"), dict) else {}
        auth = f"{user}:{pwd}" if (user or pwd) else ""
        out.append(
            {
                "node_id": proxy_key(proto, host, port, auth),
                "protocol": proto,
                "host": host,
                "port": port,
                "username": user,
                "password": pwd,
                "link": landing_url,
                "ip": str(row.get("exit_ip") or host).strip(),
                "reported_exit_ip": str(row.get("exit_ip") or "").strip(),
                "reported_asn": checker.parse_asn(asn_obj.get("autonomous_system_number")),
                "reported_org": str(asn_obj.get("autonomous_system_organization") or "").strip(),
                "label_country": label_cc or "?",
                "pool_source": "monosans",
            }
        )
    return out


def parse_proxyscrape_v4_json(
    payload: Any,
    *,
    allowed_countries: set[str] | None = None,
) -> list[dict[str, Any]]:
    """解析 proxyscrape v4 JSON API (`proxies[]` 取 protocol/ip/port 与 ip_data.countryCode)."""
    if isinstance(payload, dict):
        rows = payload.get("proxies")
    elif isinstance(payload, list):
        rows = payload
    else:
        return []
    if not isinstance(rows, list):
        return []

    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("protocol") or "").strip().lower()
        if proto not in ALLOWED_PROTOCOLS:
            continue
        ip = str(row.get("ip") or "").strip()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535) or not _is_global_ipv4(ip):
            continue

        ip_data = row.get("ip_data") if isinstance(row.get("ip_data"), dict) else {}
        label_cc = str(ip_data.get("countryCode") or "").strip().upper()
        if allowed_countries and label_cc not in allowed_countries:
            continue

        landing_url = vpntaiwan.build_landing_url(proto, ip, port, "", "")
        if not landing_url:
            continue

        out.append(
            {
                "node_id": proxy_key(proto, ip, port),
                "protocol": proto,
                "host": ip,
                "port": port,
                "username": "",
                "password": "",
                "link": landing_url,
                "ip": ip,
                "reported_asn": checker.parse_asn(ip_data.get("as")),
                "reported_org": str(ip_data.get("org") or ip_data.get("isp") or "").strip(),
                "label_country": label_cc or "?",
                "pool_source": "proxyscrape",
            }
        )
    return out


def _stream_lines(url: str, session: requests.Session, timeout: float) -> list[str] | None:
    """带 60s 超时的安全流式拉取 (单源 404/超时返回 None 不中断流水线)."""
    try:
        with session.get(
            url,
            timeout=timeout,
            stream=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        ) as resp:
            if resp.status_code != 200:
                log.info("拉取源返回 HTTP %s (已跳过): %s", resp.status_code, url)
                return None
            return [line.decode("utf-8", errors="replace") for line in resp.iter_lines()]
    except Exception as exc:
        log.info("拉取源失败 (已跳过): %s (%s: %s)", url, type(exc).__name__, exc)
        return None


def _discover_proxifly_countries(cfg: Config, session: requests.Session, timeout: float) -> list[str]:
    """全球模式 (POOL_COUNTRIES=*) 下通过 GitHub contents API 列出 proxifly 国家目录并本地缓存 24h."""
    cache_dir = cfg.ipdeny_cache_dir.strip() or os.path.join(tempfile.gettempdir(), "get_gate_cache")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, "proxifly_countries.json")
    now = time.time()
    if os.path.exists(cache_path):
        try:
            if (now - os.path.getmtime(cache_path)) < 24 * 3600:
                cached = json.loads(open(cache_path, "r", encoding="utf-8").read())
                if isinstance(cached, list) and cached:
                    return [str(c).upper() for c in cached]
        except Exception:
            pass

    try:
        resp = session.get(PROXIFLY_COUNTRIES_API, timeout=min(30.0, timeout), headers=_github_headers(cfg))
        if resp.status_code == 200:
            entries = resp.json()
            if isinstance(entries, list):
                ccs = sorted(
                    {
                        str(ent.get("name") or "").strip().upper()
                        for ent in entries
                        if isinstance(ent, dict)
                        and ent.get("type") == "dir"
                        and len(str(ent.get("name") or "").strip()) == 2
                    }
                )
                if ccs:
                    try:
                        with open(cache_path, "w", encoding="utf-8") as fh:
                            json.dump(ccs, fh)
                    except Exception:
                        pass
                    return ccs
    except Exception as exc:
        log.info("列出 proxifly 国家目录失败 (%s), 将回退", exc)

    if os.path.exists(cache_path):
        try:
            cached = json.loads(open(cache_path, "r", encoding="utf-8").read())
            if isinstance(cached, list) and cached:
                return [str(c).upper() for c in cached]
        except Exception:
            pass
    return []


def fetch_all_sources(
    cfg: Config,
    session: requests.Session,
    cidr_index: CountryCidrIndex | None = None,
) -> list[dict[str, Any]]:
    """按开关拉取各源, 每源按 md5(协议://ip:port) 确定性抽样至 POOL_SAMPLE_CAP, 再按 (协议, ip, port) 去重."""
    target_countries = [c.upper() for c in (cfg.pool_countries or [])]
    allowed_set = set(target_countries)  # 空集合表示全球 '*'
    timeout = cfg.resi_pool_source_timeout
    sample_cap = cfg.pool_sample_cap

    need_cidr = bool(allowed_set) and (
        cfg.enable_proxmint or cfg.enable_trio666 or cfg.enable_dpangestuw or cfg.enable_gfpcom
    )
    if need_cidr and cidr_index is None:
        cidr_index = load_ipdeny_index(
            target_countries,
            session,
            cache_dir=cfg.ipdeny_cache_dir,
            timeout=min(30.0, timeout),
        )

    raw_items: list[dict[str, Any]] = []

    # 1. proxifly 国家文件 (默认开)
    if cfg.enable_proxifly:
        pf_items: list[dict[str, Any]] = []
        pf_ccs = target_countries or _discover_proxifly_countries(cfg, session, timeout)
        if pf_ccs:
            def _fetch_pf_cc(cc: str) -> list[dict[str, Any]]:
                lines = _stream_lines(PROXIFLY_TXT_TEMPLATE.format(cc=cc), session, timeout)
                if not lines:
                    return []
                return parse_proxy_txt_lines(
                    lines,
                    source_name="proxifly",
                    declared_country=cc,
                    allowed_countries=allowed_set or None,
                )

            with ThreadPoolExecutor(max_workers=min(12, max(1, len(pf_ccs)))) as ex:
                for chunk in ex.map(_fetch_pf_cc, pf_ccs):
                    pf_items.extend(chunk)
        else:
            # 仅当 GitHub 目录列表不可用时回退 all/data.txt
            lines = _stream_lines(PROXIFLY_ALL_TXT_URL, session, timeout)
            if lines:
                pf_items.extend(
                    parse_proxy_txt_lines(
                        lines,
                        source_name="proxifly",
                        allowed_countries=allowed_set or None,
                    )
                )
        raw_items.extend(sample_deterministic_md5(pf_items, sample_cap))

    # 2. monosans proxies.json (默认开)
    if cfg.enable_monosans:
        try:
            resp = session.get(
                MONOSANS_JSON_URL,
                timeout=timeout,
                headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
            )
            if resp.status_code == 200:
                mono_items = parse_monosans_json(resp.json(), allowed_countries=allowed_set or None)
                raw_items.extend(sample_deterministic_md5(mono_items, sample_cap))
            else:
                log.info("monosans 返回 HTTP %s (已跳过)", resp.status_code)
        except Exception as exc:
            log.info("拉取 monosans 失败 (已跳过): %s: %s", type(exc).__name__, exc)

    # 3. proxyscrape v4 API (默认开)
    if cfg.enable_proxyscrape:
        try:
            resp = session.get(
                PROXYSCRAPE_V4_URL,
                timeout=timeout,
                headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
            )
            if resp.status_code == 200:
                ps_items = parse_proxyscrape_v4_json(resp.json(), allowed_countries=allowed_set or None)
                raw_items.extend(sample_deterministic_md5(ps_items, sample_cap))
            else:
                log.info("proxyscrape 返回 HTTP %s (已跳过)", resp.status_code)
        except Exception as exc:
            log.info("拉取 proxyscrape 失败 (已跳过): %s: %s", type(exc).__name__, exc)

    # 4. trio666/proxy-checker (默认关, ENABLE_TRIO666=1 开启)
    if cfg.enable_trio666:
        trio_items: list[dict[str, Any]] = []
        for default_proto, url in TRIO666_URLS:
            lines = _stream_lines(url, session, timeout)
            if lines:
                trio_items.extend(
                    parse_proxy_txt_lines(
                        lines,
                        source_name="trio666",
                        default_scheme=default_proto,
                        cidr_index=cidr_index if allowed_set else None,
                        allowed_countries=allowed_set or None,
                    )
                )
        raw_items.extend(sample_deterministic_md5(trio_items, sample_cap))

    # 5. dpangestuw/Free-Proxy (默认关, ENABLE_DPANGESTUW=1 开启)
    if cfg.enable_dpangestuw:
        dp_items: list[dict[str, Any]] = []
        for default_proto, url in DPANGESTUW_URLS:
            lines = _stream_lines(url, session, timeout)
            if lines:
                dp_items.extend(
                    parse_proxy_txt_lines(
                        lines,
                        source_name="dpangestuw",
                        default_scheme=default_proto,
                        cidr_index=cidr_index if allowed_set else None,
                        allowed_countries=allowed_set or None,
                    )
                )
        raw_items.extend(sample_deterministic_md5(dp_items, sample_cap))

    # 6. gfpcom/free-proxy-list wiki http.txt (默认关, ENABLE_GFPCOM=1 开启)
    if cfg.enable_gfpcom:
        lines = _stream_lines(GFPCOM_HTTP_URL, session, timeout)
        if lines:
            gfp_items = parse_proxy_txt_lines(
                lines,
                source_name="gfpcom",
                default_scheme="http",
                cidr_index=cidr_index if allowed_set else None,
                allowed_countries=allowed_set or None,
            )
            raw_items.extend(sample_deterministic_md5(gfp_items, sample_cap))

    # 7. proxmint/free-proxy-list (默认开 ENABLE_PROXMINT=1, 约 590 条全量测, 不抽样)
    if cfg.enable_proxmint:
        pm_items: list[dict[str, Any]] = []
        for default_proto, url in PROXMINT_URLS:
            lines = _stream_lines(url, session, timeout)
            if lines:
                pm_items.extend(
                    parse_proxy_txt_lines(
                        lines,
                        source_name="proxmint",
                        default_scheme=default_proto,
                        cidr_index=cidr_index if allowed_set else None,
                        allowed_countries=allowed_set or None,
                    )
                )
        raw_items.extend(pm_items)

    # 按 (协议, ip, port) 去重, 优先保留标签准确率更高的源记录
    source_rank = {
        "monosans": 0,
        "proxyscrape": 1,
        "proxifly": 2,
        "proxmint": 3,
        "dpangestuw": 4,
        "trio666": 5,
        "gfpcom": 6,
    }
    raw_items.sort(key=lambda x: (source_rank.get(str(x.get("pool_source") or ""), 9), sample_md5_key(x)))
    deduped: dict[tuple[str, str, int], dict[str, Any]] = {}
    for item in raw_items:
        key = (str(item["protocol"]), str(item["host"]), int(item["port"]))
        if key not in deduped:
            deduped[key] = item
    return list(deduped.values())


# ---------------------------------------------------------------------------
# 3. Asyncio 阶段 1 (TCP 预筛) + 阶段 2 (严格 TLS 证书校验出口测试) + AI 三站检测
# ---------------------------------------------------------------------------


def _strict_ssl_context() -> ssl.SSLContext:
    """严格 TLS 证书校验上下文 (绝不对公开代理做 MITM 例外)."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


async def _tcp_check_one(ip: str, port: int, timeout: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            return True
        except Exception:
            return False
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                except Exception:
                    try:
                        writer.transport.abort()
                    except Exception:
                        pass


async def tcp_prefilter_async(
    candidates: list[dict[str, Any]],
    *,
    timeout: float = 4.0,
    concurrency: int = 500,
) -> list[dict[str, Any]]:
    """阶段 1: asyncio 直连 ip:port 预筛 (超时 4s, 并发 500)."""
    if not candidates:
        return []
    sem = asyncio.Semaphore(max(1, concurrency))
    tasks = [_tcp_check_one(c["host"], int(c["port"]), timeout, sem) for c in candidates]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [c for c, ok in zip(candidates, results) if ok is True]


async def _read_http_headers(reader: asyncio.StreamReader, timeout: float) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        if not chunk:
            break
        buf += chunk
    return buf


async def _socks5_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: str,
    password: str,
    timeout: float,
) -> None:
    """RFC1928 SOCKS5 握手 + 远端域名解析 CONNECT (ATYP=0x03)."""
    if username and password:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    greeting = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if greeting[0] != 0x05:
        raise OSError("not socks5")
    method = greeting[1]
    if method == 0x02:
        u_b = username.encode("utf-8")
        p_b = password.encode("utf-8")
        writer.write(bytes([0x01, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if auth_resp[1] != 0x00:
            raise OSError("socks5 auth failed")
    elif method != 0x00:
        raise OSError(f"socks5 unsupported auth method {method}")

    host_b = target_host.encode("ascii")
    req = bytes([0x05, 0x01, 0x00, 0x03, len(host_b)]) + host_b + struct.pack("!H", target_port)
    writer.write(req)
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    head = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if head[0] != 0x05 or head[1] != 0x00:
        raise OSError(f"socks5 connect failed rep={head[1]}")
    atyp = head[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(18), timeout=timeout)


async def _http_tunnel_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: str,
    password: str,
    timeout: float,
) -> None:
    """HTTP/HTTPS Proxy CONNECT 隧道建立."""
    lines = [
        f"CONNECT {target_host}:{target_port} HTTP/1.1",
        f"Host: {target_host}:{target_port}",
        "Proxy-Connection: keep-alive",
    ]
    if username and password:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    writer.write(req)
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    head = await _read_http_headers(reader, timeout)
    first_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
    if " 200" not in first_line:
        raise OSError(f"proxy CONNECT rejected: {first_line[:60]}")


async def https_get_via_proxy(
    proxy: dict[str, Any],
    target_host: str,
    target_path: str,
    *,
    timeout: float = 30.0,
    max_body_bytes: int = 32768,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """经代理 (socks5/http/https) 对目标 HTTPS 站点执行严格证书校验 GET.

    返回 {"ok": bool, "status": int, "body": str, "cert_error": bool, "error": str}.
    任何目标站 TLS 证书验证失败 (ssl.SSLCertVerificationError) 都会返回 cert_error=True 触发拉黑!
    """
    proto = str(proxy.get("protocol") or "").lower()
    host = str(proxy["host"])
    port = int(proxy["port"])
    user = str(proxy.get("username") or "")
    pwd = str(proxy.get("password") or "")
    ctx = ssl_ctx or _strict_ssl_context()

    deadline = time.monotonic() + timeout
    writer = None

    def _left() -> float:
        rem = deadline - time.monotonic()
        if rem <= 0.1:
            raise asyncio.TimeoutError()
        return rem

    try:
        if proto == "https":
            outer_ctx = ssl.create_default_context(cafile=certifi.where())
            outer_ctx.check_hostname = False
            outer_ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=outer_ctx),
                timeout=_left(),
            )
            await _http_tunnel_connect(reader, writer, target_host, 443, user, pwd, _left())
        elif proto == "http":
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=_left())
            await _http_tunnel_connect(reader, writer, target_host, 443, user, pwd, _left())
        elif proto == "socks5":
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=_left())
            await _socks5_connect(reader, writer, target_host, 443, user, pwd, _left())
        else:
            return {"ok": False, "status": 0, "body": "", "cert_error": False, "error": f"unsupported proto {proto}"}

        await asyncio.wait_for(
            writer.start_tls(
                ctx,
                server_hostname=target_host,
                ssl_handshake_timeout=min(15.0, _left()),
                ssl_shutdown_timeout=0.5,
            ),
            timeout=_left(),
        )

        http_req = (
            f"GET {target_path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36\r\n"
            "Accept: text/html,text/plain,*/*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(http_req)
        await asyncio.wait_for(writer.drain(), timeout=_left())

        chunks: list[bytes] = []
        total = 0
        while total < max_body_bytes:
            try:
                part = await asyncio.wait_for(reader.read(4096), timeout=_left())
            except asyncio.TimeoutError:
                break
            if not part:
                break
            chunks.append(part)
            total += len(part)
        raw = b"".join(chunks)
        header_bytes, _, body_bytes = raw.partition(b"\r\n\r\n")
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        m_code = re.search(r"\s(\d{3})\b", status_line)
        status = int(m_code.group(1)) if m_code else 0
        header_text = header_bytes.decode("latin1", errors="ignore")
        body_text = body_bytes.decode("utf-8", errors="replace")
        return {
            "ok": status > 0,
            "status": status,
            "headers": header_text,
            "body": body_text,
            "cert_error": False,
            "error": "",
        }
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "status": 0, "body": "", "cert_error": True, "error": f"TLS cert error: {exc}"}
    except ssl.SSLError as exc:
        is_cert = "CERTIFICATE_VERIFY_FAILED" in str(exc).upper() or "HOSTNAME MISMATCH" in str(exc).upper()
        return {"ok": False, "status": 0, "body": "", "cert_error": is_cert, "error": f"SSL error: {exc}"}
    except Exception as exc:
        return {"ok": False, "status": 0, "body": "", "cert_error": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
            except Exception:
                try:
                    writer.transport.abort()
                except Exception:
                    pass


def parse_cf_trace(body: str) -> tuple[str | None, str | None]:
    """解析 https://www.cloudflare.com/cdn-cgi/trace 的 ip= 与 loc= (loc=T1 为 Tor 出口, 调用方丢弃)."""
    ip_val: str | None = None
    loc_val: str | None = None
    for line in (body or "").splitlines():
        if line.startswith("ip="):
            cand = line.split("=", 1)[1].strip()
            if _is_global_ipv4(cand):
                ip_val = cand
        elif line.startswith("loc="):
            loc_val = line.split("=", 1)[1].strip().upper()
    return ip_val, loc_val


def is_tor_exit_loc(loc: str | None) -> bool:
    return (loc or "").strip().upper() == "T1"


async def exit_test_batch_async(
    candidates: list[dict[str, Any]],
    *,
    timeout: float = 30.0,
    concurrency: int = 50,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """阶段 2: 经代理并发请求 cloudflare.com/cdn-cgi/trace (严格证书校验, >=30s, <=60 并发, 丢弃 loc=T1).

    返回 (passed_candidates, cert_error_candidates).
    """
    if not candidates:
        return [], []
    sem = asyncio.Semaphore(max(1, min(60, concurrency)))
    ctx = _strict_ssl_context()

    async def _one(cand: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        async with sem:
            res = await https_get_via_proxy(
                cand,
                "www.cloudflare.com",
                "/cdn-cgi/trace",
                timeout=timeout,
                max_body_bytes=4096,
                ssl_ctx=ctx,
            )
            return cand, res

    pairs = await asyncio.gather(*(_one(c) for c in candidates), return_exceptions=True)
    passed: list[dict[str, Any]] = []
    cert_bad: list[dict[str, Any]] = []
    for item in pairs:
        if isinstance(item, Exception):
            continue
        cand, res = item
        if res.get("cert_error"):
            cert_bad.append(cand)
            continue
        if res.get("status") == 200:
            trace_ip, trace_loc = parse_cf_trace(res.get("body", ""))
            if is_tor_exit_loc(trace_loc):
                continue
            if trace_ip:
                enriched = dict(cand)
                enriched["trace_exit_ip"] = trace_ip
                enriched["trace_exit_loc"] = trace_loc or ""
                passed.append(enriched)
    return passed, cert_bad


def evaluate_ai_site_response(status: int, headers: str, body: str) -> dict[str, Any]:
    """判定 AI 首页响应: Cloudflare 挑战页不算封区 (只记录), 明确封区文案才判 blocked=True."""
    combined = f"{headers}\n{body}"
    is_cf_challenge = bool(
        status in (403, 503) and any(pat.search(combined) for pat in _CF_CHALLENGE_PATTERNS)
    )
    is_blocked = (not is_cf_challenge) and any(pat.search(body) for pat in _GEO_BLOCK_PATTERNS)
    return {
        "status": int(status),
        "cf_challenge": is_cf_challenge,
        "blocked": is_blocked,
    }


async def check_ai_sites_batch_async(
    nodes: list[dict[str, Any]],
    *,
    timeout: float = 20.0,
    concurrency: int = 12,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """可选 AI 三站首页检测 (不登录, 严格证书校验, 对所有国家统一执行; 仅淘汰明确封区或证书异常节点)."""
    if not nodes:
        return [], []
    sem = asyncio.Semaphore(max(1, concurrency))
    ctx = _strict_ssl_context()

    async def _check_node(node: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], bool, bool]:
        async with sem:
            results: dict[str, Any] = {}
            any_blocked = False
            any_cert_err = False
            for name, host, path in _AI_SITE_TARGETS:
                res = await https_get_via_proxy(
                    node,
                    host,
                    path,
                    timeout=timeout,
                    max_body_bytes=32768,
                    ssl_ctx=ctx,
                )
                if res.get("cert_error"):
                    any_cert_err = True
                    results[name] = {"status": 0, "cf_challenge": False, "blocked": False, "cert_error": True}
                    break
                ev = evaluate_ai_site_response(res.get("status", 0), res.get("headers", ""), res.get("body", ""))
                results[name] = ev
                if ev["blocked"]:
                    any_blocked = True
            return node, results, any_blocked, any_cert_err

    checked = await asyncio.gather(*(_check_node(n) for n in nodes), return_exceptions=True)
    kept: list[dict[str, Any]] = []
    cert_bad: list[dict[str, Any]] = []
    for row in checked:
        if isinstance(row, Exception):
            continue
        node, site_res, blocked, cert_err = row
        node["site_check"] = site_res
        if cert_err:
            cert_bad.append(node)
        elif not blocked:
            kept.append(node)
    return kept, cert_bad


# ---------------------------------------------------------------------------
# 4. 开放代理家宽判定辅助与全球 Worker 落地池主流程
# ---------------------------------------------------------------------------


def _has_true_hosting_or_abuser(item: dict[str, Any], exit_rdns: str | None) -> tuple[bool, bool]:
    """区分公开家宽代理的 proxy=True 与真正的机房/托管/滥用标记."""
    exit_info = item.get("exit") if isinstance(item.get("exit"), dict) else {}
    pur = item.get("purity") if isinstance(item.get("purity"), dict) else {}
    sources = pur.get("sources") if isinstance(pur.get("sources"), dict) else {}

    has_hosting = bool(exit_info.get("is_datacenter"))
    has_abuser = False
    for k in ("ip_api", "ipapi_is", "ipinfo"):
        src = sources.get(k)
        if not isinstance(src, dict):
            continue
        if src.get("hosting") is True or src.get("datacenter") is True:
            has_hosting = True
        if str(src.get("type") or "").lower() in ("hosting", "datacenter", "education"):
            has_hosting = True
        if src.get("abuser") is True:
            has_abuser = True
        ab_score = src.get("abuser_score")
        if isinstance(ab_score, (int, float)) and ab_score >= 0.05:
            has_abuser = True

    rdns_l = (exit_rdns or "").strip().rstrip(".").lower()
    if rdns_l and any(pat.search(rdns_l) for pat in checker._BAD_RDNS_PATTERNS):
        has_hosting = True
    return has_hosting, has_abuser


def reconcile_open_residential_proxy(
    item: dict[str, Any],
    exit_asn: int | None,
    exit_rdns: str | None,
    extra_bad_asns: frozenset[int] = frozenset(),
) -> bool:
    """开放家宽代理 (如菲律宾 PLDT AS9299) 仅因 proxy=True 触发多源 dc_votes 时纠偏为 residential.

    注: 最终是否属于'纯净节点'仍严格由 purity.evaluate_pure_node(node, max_fraud=POOL_MAX_FRAUD)
    独立校验 ipapi.is 的 is_proxy / is_vpn / is_tor / is_abuser 标记!
    """
    if not vpntaiwan.is_residential_whitelist_asn(exit_asn, extra_bad_asns):
        return False
    has_hosting, has_abuser = _has_true_hosting_or_abuser(item, exit_rdns)
    if has_hosting:
        return False

    item["residential"] = "residential"
    pur = item.get("purity")
    if isinstance(pur, dict) and not has_abuser:
        sources = pur.get("sources") if isinstance(pur.get("sources"), dict) else {}
        proxy_flagged = any(
            isinstance(sources.get(k), dict) and bool(sources[k].get("proxy"))
            for k in ("ip_api", "ipapi_is", "ipinfo")
        )
        scam = pur.get("scamalytics")
        if pur.get("network_type") == "datacenter" or proxy_flagged:
            base_signal = 24.0
            combined = (0.60 * float(scam) + 0.40 * base_signal) if isinstance(scam, (int, float)) else base_signal
            fraud_int = max(0, min(100, int(round(combined))))
            pur["fraud"] = fraud_int
            pur["purity"] = max(0, min(100, 100 - fraud_int))
            pur["network_type"] = "residential"
    item["quality_100"] = purity.quality_score_100(item)
    item["quality"] = purity.quality_score(item)
    return True


def _classify_pool_exit(
    item: dict[str, Any],
    exit_asn: int | None,
    exit_rdns: str | None,
    extra_bad_asns: frozenset[int],
) -> str:
    """严格白名单家宽判定 (不再'非机房即家宽'):
    - 命中 BAD_ASNS / extra_bad_asns / 机房 rDNS / 明确 hosting -> datacenter
    - 命中 RESI_ASNS (且无 hosting) 或家宽 rDNS 加分模式 -> residential
    - 其余 -> unknown
    """
    if exit_asn is not None and (exit_asn in checker.BAD_ASNS or exit_asn in extra_bad_asns):
        return "datacenter"
    has_hosting, _ = _has_true_hosting_or_abuser(item, exit_rdns)
    if has_hosting:
        return "datacenter"
    if vpntaiwan.is_residential_whitelist_asn(exit_asn, extra_bad_asns):
        reconcile_open_residential_proxy(item, exit_asn, exit_rdns, extra_bad_asns)
        return "residential"
    if has_rdns_bonus(exit_rdns):
        return "residential"
    exit_info = item.get("exit") if isinstance(item.get("exit"), dict) else {}
    pur = item.get("purity") if isinstance(item.get("purity"), dict) else {}
    cls = checker.classify_network(
        "",
        exit_info.get("org") or pur.get("org"),
        exit_info.get("is_datacenter"),
        asn=exit_asn,
        rdns=exit_rdns,
        flags=pur.get("sources") if isinstance(pur.get("sources"), dict) else None,
    )
    if cls == "datacenter":
        return "datacenter"
    return "unknown"


def collect_and_verify(
    cfg: Config,
    session: requests.Session,
    previous_state: dict[str, Any] | None = None,
    previous_published_nodes: list[dict[str, Any]] | None = None,
    *,
    now: int | None = None,
    cidr_index: CountryCidrIndex | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """全球免费 Worker 落地池主入口.

    - ENABLE_RESI_POOL=0 时直接返回 ([], prev) 零侵入
    - 任一源失败不影响整体; 本轮发布为 0 时保留上一轮有效节点不清空
    """
    prev = dict(previous_state) if isinstance(previous_state, dict) else {}
    history: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("history") or {}).items() if isinstance(v, dict)
    }
    ts_now = int(time.time()) if now is None else int(now)

    if not cfg.enable_resi_pool:
        return [], prev

    worker_base = cfg.worker_check_base or checker.derive_worker_base_url(cfg.worker_check_url)
    if not worker_base:
        log.info("ENABLE_RESI_POOL=1 但未配置 CHECK_WORKER / CHECK_WORKER_BASE, 跳过本轮验证")
        return list(previous_published_nodes or []), prev

    target_countries = [c.upper() for c in (cfg.pool_countries or [])]
    allowed_cc = set(target_countries)  # 空表示全球 '*'

    prev_pub_by_id: dict[str, dict[str, Any]] = {
        str(n.get("node_id") or ""): dict(n)
        for n in (previous_published_nodes or [])
        if isinstance(n, dict) and n.get("node_id")
    }

    # 1. 拉取全部已启用源并合并上一轮已发布 / 待二次确认的活跃节点
    fetched = fetch_all_sources(cfg, session, cidr_index=cidr_index)
    by_nid: dict[str, dict[str, Any]] = {str(c["node_id"]): c for c in fetched}

    prev_tracked = list(previous_published_nodes or []) + [
        c for c in (prev.get("pending") or []) if isinstance(c, dict) and c.get("node_id") and c.get("link")
    ]
    for old_node in prev_tracked:
        nid = str(old_node.get("node_id") or "")
        if nid and nid not in by_nid and _is_global_ipv4(str(old_node.get("host") or "")):
            by_nid[nid] = {
                "node_id": nid,
                "protocol": str(old_node.get("protocol") or "http"),
                "host": str(old_node["host"]),
                "port": int(old_node["port"]),
                "username": str(old_node.get("username") or ""),
                "password": str(old_node.get("password") or ""),
                "link": str(old_node["link"]),
                "ip": str(old_node["host"]),
                "label_country": str(old_node.get("label_country") or old_node.get("country_code") or "?").upper(),
                "pool_source": str(old_node.get("pool_source") or "carried"),
            }

    # 过滤 24h 黑名单内落地
    candidates: list[dict[str, Any]] = []
    blacklisted_skip = 0
    for cand in by_nid.values():
        if state.is_resi_pool_blacklisted(history.get(cand["node_id"]), ts_now):
            blacklisted_skip += 1
            continue
        candidates.append(cand)

    # 统计矩阵: (source, country) -> counters
    matrix: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {
            "candidates": 0,
            "tcp_open": 0,
            "exit_ok": 0,
            "worker_ok": 0,
            "resi": 0,
            "pure": 0,
            "label_match": 0,
            "published": 0,
        }
    )
    for c in candidates:
        matrix[(c["pool_source"], c["label_country"])]["candidates"] += 1

    # 2. 阶段 1: asyncio TCP 预筛 (4s, 并发 500)
    tcp_open = asyncio.run(
        tcp_prefilter_async(
            candidates,
            timeout=cfg.resi_pool_tcp_timeout,
            concurrency=cfg.resi_pool_tcp_concurrency,
        )
    )
    tcp_open_ids = {c["node_id"] for c in tcp_open}
    for c in tcp_open:
        matrix[(c["pool_source"], c["label_country"])]["tcp_open"] += 1

    # 3. 阶段 2: 经代理请求 cloudflare.com/cdn-cgi/trace (严格证书校验, >=30s, <=60 并发, 丢弃 loc=T1)
    exit_passed, cert_bad_trace = asyncio.run(
        exit_test_batch_async(
            tcp_open,
            timeout=cfg.resi_pool_exit_timeout,
            concurrency=cfg.resi_pool_exit_concurrency,
        )
    )
    cert_bad_ids = {c["node_id"] for c in cert_bad_trace}
    for c in cert_bad_trace:
        state.record_resi_pool_outcome(
            history,
            c["node_id"],
            ok=False,
            now=ts_now,
            cert_error=True,
            min_confirm_gap_sec=cfg.resi_pool_min_confirm_gap_sec,
            window_hours=cfg.stability_window_hours,
            drop_fails=cfg.pool_drop_fails,
        )
    for c in exit_passed:
        matrix[(c["pool_source"], c["label_country"])]["exit_ok"] += 1

    # 4. 阶段 3: Worker 全链复测 (`{CHECK_WORKER_BASE}/check?{proto}={host:port}`)
    worker_cfg = replace(
        cfg,
        check_samples=1,
        check_retries=max(1, cfg.check_retries),
        check_timeout=max(cfg.check_timeout, 25.0),
        max_worker_latency_ms=max(cfg.max_worker_latency_ms, 10000),
        max_jitter_ms=0,
        purity_max_new=max(cfg.purity_max_new, 160),
    )
    worker_results = checker.check_all(exit_passed, session, worker_cfg) if exit_passed else []
    checker.filter_usable_results(worker_results, {}, worker_cfg)

    # 优先对白名单家宽 ASN / ASN 缺失节点标注纯净度; fill 模式也给其他通过 Worker 的候选补标纯净度
    purity_targets: list[dict[str, Any]] = []
    fill_purity_targets: list[dict[str, Any]] = []
    for item in worker_results:
        if not item.get("success"):
            continue
        ex = item.get("exit") or {}
        if not ex.get("ip"):
            continue
        ex_cc = str(ex.get("country_code") or item.get("trace_exit_loc") or "").strip().upper()
        if ex_cc in ("CN", "T1"):
            continue
        ex_asn = checker.parse_asn(ex.get("asn"))
        if ex_asn is None or vpntaiwan.is_residential_whitelist_asn(ex_asn, cfg.extra_bad_asns):
            purity_targets.append(item)
        elif cfg.pool_country_fill == "fill":
            fill_purity_targets.append(item)

    annotate_list = purity_targets + fill_purity_targets
    if annotate_list:
        purity.annotate(annotate_list, list(previous_published_nodes or []), worker_cfg)

    verified_candidates: list[dict[str, Any]] = []
    worker_ok_ids: set[str] = set()
    for item in worker_results:
        src = str(item.get("pool_source") or "?")
        lbl_cc = str(item.get("label_country") or "?").upper()
        if not item.get("success"):
            continue
        exit_info = item.get("exit") or {}
        exit_ip = str(exit_info.get("ip") or "").strip()
        if not exit_ip:
            continue
        exit_cc = str(exit_info.get("country_code") or item.get("trace_exit_loc") or "").strip().upper()
        if is_tor_exit_loc(exit_cc) or exit_cc == "CN":
            continue

        worker_ok_ids.add(item["node_id"])
        matrix[(src, lbl_cc)]["worker_ok"] += 1

        purity_info = item.get("purity") or {}
        exit_asn = checker.parse_asn(exit_info.get("asn") or purity_info.get("asn"))
        exit_rdns = purity_info.get("rdns") or checker.lookup_rdns(exit_ip, cfg.rdns_timeout)
        if not exit_cc and exit_asn in checker.TW_RESI_ASNS:
            exit_cc = "TW"
        if not exit_cc:
            ip_api_src = (purity_info.get("sources") or {}).get("ip_api") if isinstance(purity_info.get("sources"), dict) else None
            if isinstance(ip_api_src, dict):
                exit_cc = str(ip_api_src.get("country_code") or "").strip().upper()
        if not exit_cc or exit_cc in ("CN", "T1"):
            continue

        country_match = bool(exit_cc and lbl_cc and lbl_cc != "?" and exit_cc == lbl_cc)
        if country_match:
            matrix[(src, lbl_cc)]["label_match"] += 1

        if allowed_cc and exit_cc not in allowed_cc:
            continue

        # 严格家宽判定 (绝不"非机房即家宽", 云厂商直接 datacenter)
        net_kind = _classify_pool_exit(item, exit_asn, exit_rdns, cfg.extra_bad_asns)
        item["residential"] = net_kind
        item["quality_100"] = purity.quality_score_100(item)
        item["quality"] = purity.quality_score(item)

        pure_eval = purity.evaluate_pure_node(item, max_fraud=cfg.pool_max_fraud)
        is_pure = bool(pure_eval["is_pure"])
        flags_checked = bool(pure_eval["flags_checked"])
        ipapi_flags = dict(pure_eval["ipapi_flags"])
        fraud_val = purity.effective_fraud(item)

        if net_kind == "residential":
            matrix[(src, exit_cc)]["resi"] += 1
        if is_pure:
            matrix[(src, exit_cc)]["pure"] += 1

        # pure 模式下只留纯净节点; fill 模式下还允许 fraud <= MAX_FRAUD_SCORE 的非纯净节点进入候选
        if cfg.pool_country_fill != "fill":
            if not is_pure:
                continue
        else:
            if not is_pure:
                if cfg.max_fraud_score > 0 and isinstance(fraud_val, (int, float)) and fraud_val > cfg.max_fraud_score:
                    continue

        bonus = has_rdns_bonus(exit_rdns)
        item["country_code"] = exit_cc
        item["exit_country"] = exit_cc
        item["country"] = output.COUNTRY_ZH.get(exit_cc, exit_info.get("country") or exit_cc)
        item["exit_ip"] = exit_ip
        item["exit_asn"] = exit_asn
        item["exit_rdns"] = exit_rdns
        item["rdns_bonus"] = bonus
        item["label_country"] = lbl_cc
        item["country_match"] = country_match
        item["fraud"] = fraud_val
        item["is_pure"] = is_pure
        item["flags_checked"] = flags_checked
        item["ipapi_flags"] = ipapi_flags
        item["is_fill"] = False
        item["source"] = f"resi_pool:{src}"
        item["source_type"] = "resi_pool"
        item["source_label"] = "公开免费代理，非自有节点"
        item["public_subscription"] = True
        if bonus and isinstance(item.get("quality_100"), (int, float)):
            item["quality_100"] = min(100, int(item["quality_100"]) + 5)
        verified_candidates.append(item)

    # 5. 可选 AI 三站检测 (SITE_CHECK=1, 对所有国家统一执行, CF 挑战页只记录不淘汰, 明确封区才淘汰)
    if cfg.site_check and verified_candidates:
        verified_candidates, cert_bad_site = asyncio.run(
            check_ai_sites_batch_async(verified_candidates, timeout=cfg.site_check_timeout)
        )
        for c in cert_bad_site:
            cert_bad_ids.add(c["node_id"])
            state.record_resi_pool_outcome(
                history,
                c["node_id"],
                ok=False,
                now=ts_now,
                cert_error=True,
                min_confirm_gap_sec=cfg.resi_pool_min_confirm_gap_sec,
                window_hours=cfg.stability_window_hours,
                drop_fails=cfg.pool_drop_fails,
            )

    passed_by_id = {c["node_id"]: c for c in verified_candidates}

    # 6. 更新发布状态机 (连续 2 次且 >=10min 发布; 出口 IP 变化重置计时; POOL_DROP_FAILS 容错下线)
    tracked_ids = {str(c.get("node_id") or "") for c in prev_tracked if c.get("node_id")}
    to_record_ids = (set(passed_by_id.keys()) | tracked_ids | worker_ok_ids) - cert_bad_ids
    for nid in tracked_ids - tcp_open_ids - cert_bad_ids:
        to_record_ids.add(nid)

    published_all: list[dict[str, Any]] = []
    pending_next: list[dict[str, Any]] = []
    source_uptimes: dict[str, list[float]] = defaultdict(list)

    for nid in to_record_ids:
        node = passed_by_id.get(nid)
        ok_flag = node is not None
        ex_ip = str(node.get("exit_ip") or "") if node is not None else ""
        rec = state.record_resi_pool_outcome(
            history,
            nid,
            ok=ok_flag,
            now=ts_now,
            cert_error=False,
            exit_ip=ex_ip,
            min_confirm_gap_sec=cfg.resi_pool_min_confirm_gap_sec,
            window_hours=cfg.stability_window_hours,
            drop_fails=cfg.pool_drop_fails,
        )
        if node is not None:
            node["uptime_ratio"] = rec["uptime_ratio"]
            node["alive_hours"] = rec["alive_hours"]
            node["resi_pool_uptime_24"] = rec["uptime_ratio"]
            node["resi_pool_consecutive_ok"] = rec["consecutive_ok"]
            node["was_published"] = bool(rec.get("was_published"))
            source_uptimes[str(node.get("pool_source") or "?")].append(float(rec["uptime_ratio"]))
            if rec.get("published"):
                published_all.append(node)
            else:
                pending_next.append(
                    {
                        "node_id": nid,
                        "protocol": node["protocol"],
                        "host": node["host"],
                        "port": node["port"],
                        "link": node["link"] if cfg.secret_key or "@" not in node["link"] else "",
                        "label_country": node["label_country"],
                        "country_code": node["country_code"],
                        "pool_source": node["pool_source"],
                    }
                )
        elif rec.get("published") and nid in prev_pub_by_id:
            # 长寿老节点 (alive_hours >= 24) 首次单次失败宽限: 本轮暂保留
            grace_node = dict(prev_pub_by_id[nid])
            grace_node["uptime_ratio"] = rec["uptime_ratio"]
            grace_node["alive_hours"] = rec["alive_hours"]
            grace_node["resi_pool_uptime_24"] = rec["uptime_ratio"]
            grace_node["was_published"] = True
            grace_node["grace_retained"] = True
            published_all.append(grace_node)

    # 7. 纯净优先 + 老节点防挤占 (POOL_STICKY) + 国家点亮 (POOL_COUNTRY_FILL) + 上限截断
    selected, sel_stats = output.select_pool_nodes(
        published_all,
        max_per_country=cfg.resi_pool_max_per_country,
        max_total=cfg.resi_pool_max_total,
        fill_mode=cfg.pool_country_fill,
        fill_per_country=cfg.pool_fill_per_country,
        max_fraud_fill=cfg.max_fraud_score,
        sticky=cfg.pool_sticky,
        prefer_countries=cfg.prefer_countries,
    )
    for node in selected:
        cc = str(node.get("country_code") or "?").upper()
        matrix[(str(node.get("pool_source") or "?"), cc)]["published"] += 1

    # 若本轮产出为 0, 保留上一次有效的节点不清空
    carried_over = 0
    if not selected and previous_published_nodes:
        retained = []
        for old_n in previous_published_nodes:
            nid = str(old_n.get("node_id") or "")
            if nid in cert_bad_ids:
                continue
            if cfg.pool_country_fill == "pure" and old_n.get("is_pure") is False:
                continue
            retained.append(dict(old_n, carried_over=True))
        retained = retained[: max(1, cfg.resi_pool_max_total)]
        if retained:
            selected = retained
            carried_over = len(retained)
            log.info("本轮代理池新发布为 0, 保留上一轮有效的 %d 个节点 (不清空 nodes.txt)", carried_over)

    # 8. 完整验收日志: 来源 × 国家矩阵 + 各源纯净/可用率中位数/老节点保留与替换/fill 统计
    log.info(
        "全球 Worker 落地池总览 (mode=%s, sticky=%d, max_fraud=%d): 候选=%d (黑名单跳过=%d) | "
        "TCP开=%d | 出口通=%d (证书异常=%d) | Worker通=%d | 通过评估=%d | 待确认=%d | "
        "最终发布=%d (纯净=%d, fill=%d, 保留老节点=%d, 替换老节点=%d)%s",
        cfg.pool_country_fill,
        1 if cfg.pool_sticky else 0,
        cfg.pool_max_fraud,
        len(candidates),
        blacklisted_skip,
        len(tcp_open),
        len(exit_passed),
        len(cert_bad_ids),
        len(worker_ok_ids),
        len(verified_candidates),
        len(pending_next),
        len(selected),
        sel_stats["pure_count"],
        sel_stats["fill_count"],
        sel_stats["retained_old"],
        sel_stats["replaced_old"],
        f" (保留上轮 {carried_over})" if carried_over else "",
    )
    for (src, cc), m in sorted(matrix.items()):
        if not any(m.values()):
            continue
        match_rate = f"{(m['label_match'] / m['worker_ok'] * 100):.0f}%" if m["worker_ok"] > 0 else "-"
        log.info(
            "  [%s × %s] 候选=%d | TCP开=%d | 出口通=%d | Worker通=%d | 住宅=%d | 纯净=%d | 标签一致率=%s | 发布=%d",
            src,
            cc,
            m["candidates"],
            m["tcp_open"],
            m["exit_ok"],
            m["worker_ok"],
            m["resi"],
            m["pure"],
            match_rate,
            m["published"],
        )

    # 按来源汇总打印纯净数、uptime_ratio 中位数、老节点保留/替换、fill 节点数
    by_src_summary: dict[str, dict[str, Any]] = {}
    all_srcs = sorted({src for src, _ in matrix.keys()} | {str(n.get("pool_source") or "?") for n in selected})
    for src in all_srcs:
        pure_cnt = sum(m["pure"] for (s, _), m in matrix.items() if s == src)
        ups = source_uptimes.get(src) or []
        med_up = round(statistics.median(ups), 3) if ups else None
        src_sel = [n for n in selected if str(n.get("pool_source") or "?") == src]
        src_pub_all = [n for n in published_all if str(n.get("pool_source") or "?") == src]
        src_sel_ids = {str(n.get("node_id") or "") for n in src_sel}
        src_ret = sum(1 for n in src_sel if n.get("was_published"))
        src_rep = sum(1 for n in src_pub_all if n.get("was_published") and str(n.get("node_id") or "") not in src_sel_ids)
        src_fill = sum(1 for n in src_sel if n.get("is_fill"))
        by_src_summary[src] = {
            "pure": pure_cnt,
            "median_uptime_ratio": med_up,
            "retained_old": src_ret,
            "replaced_old": src_rep,
            "fill": src_fill,
            "published": len(src_sel),
        }
        log.info(
            "  [源汇总:%s] 纯净=%d | uptime中位数=%s | 老节点保留=%d / 被替换=%d | fill=%d | 发布=%d",
            src,
            pure_cnt,
            f"{med_up:.1%}" if med_up is not None else "-",
            src_ret,
            src_rep,
            src_fill,
            len(src_sel),
        )

    # 清理过期历史
    cutoff = ts_now - cfg.stats_ttl_days * 24 * 3600
    for k in [key for key, val in history.items() if int(val.get("last") or 0) < cutoff]:
        history.pop(k, None)

    new_state = {
        "last_run_ts": ts_now,
        "pending": [p for p in pending_next if p.get("link")][:120],
        "history": history,
        "summary": {
            "mode": cfg.pool_country_fill,
            "pure_published": sel_stats["pure_count"],
            "fill_published": sel_stats["fill_count"],
            "retained_old": sel_stats["retained_old"],
            "replaced_old": sel_stats["replaced_old"],
            "by_source": by_src_summary,
        },
    }
    return selected, new_state
