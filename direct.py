"""直连协议节点采集与本地 mihomo 真连检测引擎 (direct.py).

重要架构边界:
  - 直连节点 (VLESS / VMess / Trojan / SS / AnyTLS / Hysteria2 / SOCKS5 / HTTP(S)) 由客户端直连,
    绝不混入 nodes.txt / nodes-lite.txt / clash.yaml, 不经过 CF 入口和 Worker.
  - mihomo 仅作为 Actions/本机临时检测工具使用 (不开 TUN, 不改系统代理, 不用于链式代理, 绝不出现在订阅输出里).
  - 默认关闭 (ENABLE_DIRECT_NODES=0): 关闭时不下载、不启动 mihomo, 不生成 nodes-direct.txt.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import statistics
import struct
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

import certifi
import requests
import yaml

import checker
import output
import purity
import state
from config import Config
from logsetup import get

log = get("DIRECT")

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(
    {"vless", "vmess", "trojan", "ss", "anytls", "hysteria2", "hy2", "socks5", "http", "https"}
)
_UNSUPPORTED_LOG_SCHEMES: frozenset[str] = frozenset({"wireguard", "wg", "hysteria", "hy", "ssr", "tuic"})

_BAD_PROXY_IDX_RE = re.compile(
    r"(?:proxies\[(\d+)\]|proxy\s+\[?(\d+)\]?|proxy\s+['\"\[]?p(\d+)['\"\]]?|listener\s+['\"\[]?l(\d+)['\"\]]?)",
    re.I,
)
_VPNTW_FILE_RE = re.compile(r"^([0-4])-(\d{8})\.(txt|yaml)$", re.I)

DIRECT_NIREVIL_URL = "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime"
DIRECT_ERMAOZI_URL = "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"
DIRECT_4N0NYMOU3_URL = "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/main/configs/proxy_configs.txt"
DIRECT_ROOSTERKID_URL = "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt"
DIRECT_SOLISPIRIT_API = "https://api.github.com/repos/SoliSpirit/v2ray-configs/contents/Countries"
DIRECT_SOLISPIRIT_RAW = "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/{filename}"
DIRECT_AU1RXX_BASE = "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output"
DIRECT_AU1RXX_MANIFEST_URL = f"{DIRECT_AU1RXX_BASE}/manifest.json"
DIRECT_AU1RXX_TOP_URL = f"{DIRECT_AU1RXX_BASE}/v2ray-base64.txt"
DIRECT_AU1RXX_ALL_VERIFIED_URL = f"{DIRECT_AU1RXX_BASE}/all-verified/v2ray-base64-0001.txt"
DIRECT_AU1RXX_NETWORK_ISP_URL = f"{DIRECT_AU1RXX_BASE}/network/isp/v2ray-base64-0001.txt"
DIRECT_AU1RXX_COUNTRY_TEMPLATE = f"{DIRECT_AU1RXX_BASE}/country/{{cc}}/v2ray-base64-0001.txt"
# 缺口国 + TW (Au1rxx country-gap 全量测, 覆盖 TW 住宅与常规源稀缺国家如 CZ/IL/NO 等)
AU1RXX_DEFAULT_GAP_COUNTRIES: tuple[str, ...] = (
    "TW", "CZ", "IL", "NO", "HU", "SK", "UA", "MD", "BA", "MK", "NZ", "KG",
    "TJ", "TM", "AZ", "GE", "AM", "PK", "BD", "NP", "LK", "MM", "KH", "LA",
    "EC", "BO", "PY", "UY", "DK", "IS", "IE", "HR", "RS", "SI", "GR", "PT",
    "CY", "SA", "IQ", "NG", "PA", "CL", "AR", "MX", "LT", "LV",
)

_COUNTRY_NAME = {
    "TW": "Taiwan",
    "JP": "Japan",
    "KR": "Korea",
    "HK": "Hong Kong",
    "SG": "Singapore",
    "PH": "Philippines",
    "TR": "Turkey",
    "DE": "Germany",
    "BO": "Bolivia",
    "US": "United States",
    "GB": "United Kingdom",
    "NL": "Netherlands",
    "FR": "France",
    "IT": "Italy",
    "CA": "Canada",
    "AU": "Australia",
}


def _github_headers(cfg: Config) -> dict[str, str]:
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)",
        "Accept": "application/vnd.github+json",
    }
    if getattr(cfg, "github_token", ""):
        headers["Authorization"] = f"Bearer {cfg.github_token}"
    return headers


def _b64_decode_str(raw: str) -> str:
    text = (raw or "").strip().replace("-", "+").replace("_", "/")
    pad = "=" * (-len(text) % 4)
    return base64.b64decode(text + pad).decode("utf-8", errors="replace")


def _is_usable_server(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    if not h or " " in h or "/" in h:
        return False
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_unspecified or ip.is_loopback or ip.is_private or ip.is_multicast:
            return False
    except ValueError:
        if "." not in h:
            return False
    return True


def _qs_first(qs: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for k in keys:
        vals = qs.get(k)
        if vals and vals[0] != "":
            return vals[0]
    return default


def _split_alpn(raw: str) -> list[str]:
    return [x.strip() for x in (raw or "").split(",") if x.strip()]


# ---------------------------------------------------------------------------
# 1. 分享链接 <-> Mihomo proxy 字典转换 + 备注改写
# ---------------------------------------------------------------------------


def _safe_port(u: Any, default: int = 443) -> int:
    """安全读取 urlsplit().port (未加方括号的 IPv6 或非法端口返回 0 而不是抛 ValueError)."""
    try:
        return int(u.port or default)
    except ValueError:
        return 0


def link_to_clash(link: str) -> dict[str, Any] | None:
    """将分享链接解析为 Mihomo proxy 字典 (所有节点统一 skip-cert-verify: True).

    支持: vless / vmess / trojan / ss(无 plugin) / anytls / hysteria2(hy2) / socks5 / http / https.
    不支持 (wireguard / hysteria v1 / 带 plugin 的 ss / 无效地址) 返回 None.
    """
    raw = (link or "").strip()
    if "://" not in raw:
        return None
    scheme = raw.split("://", 1)[0].strip().lower()
    if scheme in _UNSUPPORTED_LOG_SCHEMES or scheme not in SUPPORTED_PROTOCOLS:
        return None

    try:
        if scheme == "vmess":
            return _parse_vmess(raw)
        if scheme == "ss":
            return _parse_ss(raw)
        if scheme == "vless":
            return _parse_vless(raw)
        if scheme == "trojan":
            return _parse_trojan(raw)
        if scheme == "anytls":
            return _parse_anytls(raw)
        if scheme in ("hysteria2", "hy2"):
            return _parse_hysteria2(raw)
        if scheme in ("socks5", "http", "https"):
            return _parse_socks_http(raw, scheme)
    except Exception:
        return None
    return None


def _parse_vless(link: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    uid = unquote(u.username or "").strip()
    host = (u.hostname or "").strip()
    port = _safe_port(u, 443)
    if not uid or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None
    qs = parse_qs(u.query, keep_blank_values=True)
    enc = _qs_first(qs, "encryption", default="none").lower()
    if enc and enc != "none":
        return None

    net_raw = _qs_first(qs, "type", "net", default="tcp").lower()
    if net_raw in ("raw", "none", ""):
        net = "tcp"
    elif net_raw == "splithttp":
        net = "xhttp"
    else:
        net = net_raw

    security = _qs_first(qs, "security", default="none").lower()
    sni = _qs_first(qs, "sni", "peer")
    host_hdr = _qs_first(qs, "host")
    path = unquote(_qs_first(qs, "path", default="/"))
    fp = _qs_first(qs, "fp", "fingerprint")
    flow = _qs_first(qs, "flow")
    pbk = _qs_first(qs, "pbk")
    sid = _qs_first(qs, "sid")
    service_name = unquote(_qs_first(qs, "serviceName", "service_name"))
    mode = _qs_first(qs, "mode")
    alpn = _split_alpn(unquote(_qs_first(qs, "alpn")))

    proxy: dict[str, Any] = {
        "type": "vless",
        "server": host,
        "port": int(port),
        "uuid": uid,
        "udp": True,
        "tls": security in ("tls", "reality"),
        "skip-cert-verify": True,
        "network": net,
    }
    if sni:
        proxy["servername"] = sni
    elif host_hdr and security in ("tls", "reality"):
        proxy["servername"] = host_hdr
    if fp:
        proxy["client-fingerprint"] = fp
    if flow:
        proxy["flow"] = flow
    if alpn:
        proxy["alpn"] = alpn
    if security == "reality":
        if not pbk:
            return None
        ropts: dict[str, Any] = {"public-key": pbk}
        if sid:
            ropts["short-id"] = sid
        proxy["reality-opts"] = ropts
        if not proxy.get("client-fingerprint"):
            proxy["client-fingerprint"] = "chrome"

    if net == "ws":
        ws_opts: dict[str, Any] = {"path": path or "/"}
        if host_hdr or sni:
            ws_opts["headers"] = {"Host": host_hdr or sni}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": service_name or path.lstrip("/")}
    elif net == "xhttp":
        xopts: dict[str, Any] = {"path": path or "/"}
        if host_hdr:
            xopts["host"] = host_hdr
        if mode:
            xopts["mode"] = mode
        proxy["xhttp-opts"] = xopts
    elif net == "httpupgrade":
        uopts: dict[str, Any] = {"path": path or "/"}
        if host_hdr:
            uopts["host"] = host_hdr
        proxy["httpupgrade-opts"] = uopts

    return proxy


def _parse_vmess(link: str) -> dict[str, Any] | None:
    body = link[len("vmess://") :].split("#", 1)[0].strip()
    if not body:
        return None
    try:
        data = json.loads(_b64_decode_str(body))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    host = str(data.get("add") or "").strip()
    uid = str(data.get("id") or "").strip()
    try:
        port = int(data.get("port") or 0)
        aid = int(data.get("aid") or 0)
    except (TypeError, ValueError):
        return None
    if not uid or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None

    net = str(data.get("net") or "tcp").strip().lower() or "tcp"
    tls_on = str(data.get("tls") or "").strip().lower() in ("tls", "1", "true")
    sni = str(data.get("sni") or "").strip()
    host_hdr = str(data.get("host") or "").strip()
    path = str(data.get("path") or "/").strip() or "/"
    cipher = str(data.get("scy") or data.get("cipher") or "auto").strip() or "auto"
    fp = str(data.get("fp") or "").strip()
    alpn = _split_alpn(str(data.get("alpn") or ""))

    proxy: dict[str, Any] = {
        "type": "vmess",
        "server": host,
        "port": port,
        "uuid": uid,
        "alterId": aid,
        "cipher": cipher,
        "udp": True,
        "tls": tls_on,
        "skip-cert-verify": True,
        "network": net,
    }
    if sni:
        proxy["servername"] = sni
    elif host_hdr and tls_on:
        proxy["servername"] = host_hdr
    if fp:
        proxy["client-fingerprint"] = fp
    if alpn:
        proxy["alpn"] = alpn

    if net == "ws":
        ws_opts: dict[str, Any] = {"path": path}
        if host_hdr or sni:
            ws_opts["headers"] = {"Host": host_hdr or sni}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": path.lstrip("/")}
    elif net == "h2":
        h2_opts: dict[str, Any] = {"path": path}
        if host_hdr:
            h2_opts["host"] = [host_hdr]
        proxy["h2-opts"] = h2_opts

    return proxy


def _parse_trojan(link: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    pwd = unquote(u.username or "").strip()
    if u.password is not None:
        pwd = f"{pwd}:{unquote(u.password)}"
    host = (u.hostname or "").strip()
    port = _safe_port(u, 443)
    if not pwd or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None
    qs = parse_qs(u.query, keep_blank_values=True)
    net = _qs_first(qs, "type", "net", default="tcp").lower()
    sni = _qs_first(qs, "sni", "peer")
    host_hdr = _qs_first(qs, "host")
    path = unquote(_qs_first(qs, "path", default="/"))
    service_name = unquote(_qs_first(qs, "serviceName", "service_name"))
    fp = _qs_first(qs, "fp")
    alpn = _split_alpn(unquote(_qs_first(qs, "alpn")))

    proxy: dict[str, Any] = {
        "type": "trojan",
        "server": host,
        "port": int(port),
        "password": pwd,
        "udp": True,
        "skip-cert-verify": True,
    }
    if sni:
        proxy["sni"] = sni
    if fp:
        proxy["client-fingerprint"] = fp
    if alpn:
        proxy["alpn"] = alpn
    if net == "ws":
        proxy["network"] = "ws"
        ws_opts: dict[str, Any] = {"path": path or "/"}
        if host_hdr or sni:
            ws_opts["headers"] = {"Host": host_hdr or sni}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": service_name or path.lstrip("/")}
    return proxy


def _parse_ss(link: str) -> dict[str, Any] | None:
    # 剔除 fragment 并分离 query
    no_frag = link[len("ss://") :].split("#", 1)[0].strip()
    main_part, sep_q, query_str = no_frag.partition("?")
    if sep_q:
        qs = parse_qs(query_str, keep_blank_values=True)
        # 带 plugin 的 ss 一律跳过
        if _qs_first(qs, "plugin"):
            return None

    main_part = main_part.rstrip("/")
    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in main_part:
        # SIP002: base64(method:pass)@host:port 或 明文 method:pass@host:port
        userinfo, _, hostport = main_part.rpartition("@")
        userinfo_unq = unquote(userinfo)
        if ":" in userinfo_unq and not _looks_like_b64_cred(userinfo_unq):
            method, _, password = userinfo_unq.partition(":")
        else:
            try:
                decoded_ui = _b64_decode_str(userinfo_unq)
            except Exception:
                return None
            if ":" not in decoded_ui:
                return None
            method, _, password = decoded_ui.partition(":")
        host, port = _split_host_port(hostport)
    else:
        # Legacy: base64(method:pass@host:port)
        try:
            decoded = _b64_decode_str(main_part)
        except Exception:
            return None
        if "@" not in decoded:
            return None
        cred, _, hostport = decoded.rpartition("@")
        if ":" not in cred:
            return None
        method, _, password = cred.partition(":")
        host, port = _split_host_port(hostport)

    method = method.strip()
    password = password.strip()
    if not method or not password or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None
    return {
        "type": "ss",
        "server": host,
        "port": int(port),
        "cipher": method,
        "password": password,
        "udp": True,
        "skip-cert-verify": True,
    }


def _looks_like_b64_cred(text: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", text)) and ":" not in text


def _split_host_port(hostport: str) -> tuple[str, int]:
    hp = (hostport or "").strip().split("/", 1)[0]
    if hp.startswith("[") and "]:" in hp:
        h, _, p = hp.rpartition("]:")
        return h.lstrip("["), int(p) if p.isdigit() else 0
    h, sep, p = hp.rpartition(":")
    if sep and p.isdigit():
        return h, int(p)
    return hp, 0


def _parse_anytls(link: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    pwd = unquote(u.username or "").strip()
    if u.password is not None:
        pwd = f"{pwd}:{unquote(u.password)}"
    host = (u.hostname or "").strip()
    port = _safe_port(u, 443)
    if not pwd or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None
    qs = parse_qs(u.query, keep_blank_values=True)
    sni = _qs_first(qs, "sni", "peer")
    fp = _qs_first(qs, "fp")
    alpn = _split_alpn(unquote(_qs_first(qs, "alpn")))

    proxy: dict[str, Any] = {
        "type": "anytls",
        "server": host,
        "port": int(port),
        "password": pwd,
        "udp": True,
        "skip-cert-verify": True,
    }
    if sni:
        proxy["sni"] = sni
    if fp:
        proxy["client-fingerprint"] = fp
    if alpn:
        proxy["alpn"] = alpn
    return proxy


def _parse_hysteria2(link: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    pwd = unquote(u.username or "").strip()
    if u.password:
        pwd = f"{pwd}:{unquote(u.password)}"
    host = (u.hostname or "").strip()
    port = _safe_port(u, 443)
    if not pwd or not _is_usable_server(host) or not (1 <= port <= 65535):
        return None
    qs = parse_qs(u.query, keep_blank_values=True)
    sni = _qs_first(qs, "sni", "peer")
    obfs = _qs_first(qs, "obfs")
    obfs_pwd = unquote(_qs_first(qs, "obfs-password", "obfs_password"))
    mport = _qs_first(qs, "mport")
    alpn = _split_alpn(unquote(_qs_first(qs, "alpn")))

    proxy: dict[str, Any] = {
        "type": "hysteria2",
        "server": host,
        "port": int(port),
        "password": pwd,
        "udp": True,
        "skip-cert-verify": True,
    }
    if sni:
        proxy["sni"] = sni
    if mport:
        proxy["ports"] = mport
    if obfs and obfs.lower() != "none":
        proxy["obfs"] = obfs
        if obfs_pwd:
            proxy["obfs-password"] = obfs_pwd
    if alpn:
        proxy["alpn"] = alpn
    return proxy


def _parse_socks_http(link: str, scheme: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    host = (u.hostname or "").strip()
    default_port = 443 if scheme == "https" else (1080 if scheme == "socks5" else 80)
    port = _safe_port(u, default_port)
    if not _is_usable_server(host) or not (1 <= port <= 65535):
        return None

    user = unquote(u.username or "").strip()
    pwd = unquote(u.password or "").strip()
    if user and not pwd:
        # 兼容 base64(user:pass) 写法
        try:
            dec = _b64_decode_str(user)
            if ":" in dec:
                user, _, pwd = dec.partition(":")
        except Exception:
            pass

    qs = parse_qs(u.query, keep_blank_values=True)
    sni = _qs_first(qs, "sni")
    proxy: dict[str, Any] = {
        "type": "socks5" if scheme == "socks5" else "http",
        "server": host,
        "port": int(port),
        "skip-cert-verify": True,
    }
    if scheme == "https":
        proxy["tls"] = True
        if sni:
            proxy["sni"] = sni
    if user:
        proxy["username"] = user
    if pwd:
        proxy["password"] = pwd
    return proxy


def clash_proxy_to_link(proxy: dict[str, Any]) -> str | None:
    """将 vpntaiwan 0-*.yaml 的 Clash proxy 字典转为标准分享链接 (便于统一按链接发布)."""
    if not isinstance(proxy, dict):
        return None
    ptype = str(proxy.get("type") or "").strip().lower()
    host = str(proxy.get("server") or "").strip()
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if not _is_usable_server(host) or not (1 <= port <= 65535):
        return None

    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host

    if ptype == "anytls":
        pwd = quote(str(proxy.get("password") or ""), safe="")
        if not pwd:
            return None
        params = ["insecure=1"]
        if proxy.get("sni"):
            params.append(f"sni={quote(str(proxy['sni']), safe='')}")
        if proxy.get("client-fingerprint"):
            params.append(f"fp={quote(str(proxy['client-fingerprint']), safe='')}")
        return f"anytls://{pwd}@{host_fmt}:{port}/?{'&'.join(params)}"

    if ptype == "trojan":
        pwd = quote(str(proxy.get("password") or ""), safe="")
        if not pwd:
            return None
        params = ["allowInsecure=1"]
        if proxy.get("sni"):
            params.append(f"sni={quote(str(proxy['sni']), safe='')}")
        net = str(proxy.get("network") or "tcp").lower()
        if net != "tcp":
            params.append(f"type={net}")
        return f"trojan://{pwd}@{host_fmt}:{port}?{'&'.join(params)}"

    if ptype in ("hysteria2", "hy2"):
        pwd = quote(str(proxy.get("password") or ""), safe="")
        if not pwd:
            return None
        params = ["insecure=1"]
        if proxy.get("sni"):
            params.append(f"sni={quote(str(proxy['sni']), safe='')}")
        if proxy.get("obfs"):
            params.append(f"obfs={quote(str(proxy['obfs']), safe='')}")
            if proxy.get("obfs-password"):
                params.append(f"obfs-password={quote(str(proxy['obfs-password']), safe='')}")
        return f"hysteria2://{pwd}@{host_fmt}:{port}?{'&'.join(params)}"

    if ptype == "ss":
        if proxy.get("plugin"):
            return None
        cipher = str(proxy.get("cipher") or "").strip()
        pwd = str(proxy.get("password") or "").strip()
        if not cipher or not pwd:
            return None
        cred_b64 = base64.urlsafe_b64encode(f"{cipher}:{pwd}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{cred_b64}@{host_fmt}:{port}"

    if ptype == "vless":
        uid = quote(str(proxy.get("uuid") or ""), safe="")
        if not uid:
            return None
        net = str(proxy.get("network") or "tcp").lower()
        params = [f"type={net}", "encryption=none"]
        if proxy.get("reality-opts"):
            ro = proxy["reality-opts"]
            params.append("security=reality")
            if ro.get("public-key"):
                params.append(f"pbk={quote(str(ro['public-key']), safe='')}")
            if ro.get("short-id"):
                params.append(f"sid={quote(str(ro['short-id']), safe='')}")
        elif proxy.get("tls"):
            params.append("security=tls")
        if proxy.get("servername"):
            params.append(f"sni={quote(str(proxy['servername']), safe='')}")
        if proxy.get("client-fingerprint"):
            params.append(f"fp={quote(str(proxy['client-fingerprint']), safe='')}")
        if proxy.get("flow"):
            params.append(f"flow={quote(str(proxy['flow']), safe='')}")
        ws = proxy.get("ws-opts") if isinstance(proxy.get("ws-opts"), dict) else {}
        if ws.get("path"):
            params.append(f"path={quote(str(ws['path']), safe='')}")
        hdrs = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        if hdrs.get("Host"):
            params.append(f"host={quote(str(hdrs['Host']), safe='')}")
        return f"vless://{uid}@{host_fmt}:{port}?{'&'.join(params)}"

    if ptype == "vmess":
        uid = str(proxy.get("uuid") or "").strip()
        if not uid:
            return None
        ws = proxy.get("ws-opts") if isinstance(proxy.get("ws-opts"), dict) else {}
        hdrs = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        obj = {
            "v": "2",
            "ps": "",
            "add": host,
            "port": str(port),
            "id": uid,
            "aid": str(int(proxy.get("alterId") or 0)),
            "scy": str(proxy.get("cipher") or "auto"),
            "net": str(proxy.get("network") or "tcp"),
            "type": "none",
            "host": str(hdrs.get("Host") or ""),
            "path": str(ws.get("path") or "/"),
            "tls": "tls" if proxy.get("tls") else "",
            "sni": str(proxy.get("servername") or ""),
        }
        b64 = base64.b64encode(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if ptype in ("socks5", "http", "https"):
        scheme = "https" if (ptype == "http" and proxy.get("tls")) else ptype
        user = str(proxy.get("username") or "").strip()
        pwd = str(proxy.get("password") or "").strip()
        auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}@" if (user and pwd) else ""
        return f"{scheme}://{auth}{host_fmt}:{port}"

    return None


def rewrite_link_remark(link: str, new_label: str) -> str:
    """只改写分享链接的备注部分, 其余部分逐字节保持不变.

    - vmess://: 修改 base64 JSON 里的 ps 字段
    - 其他协议 (vless/trojan/ss/anytls/hysteria2/hy2/socks5/http/https): 只改 #fragment 并做 URL 编码
    """
    raw = (link or "").strip()
    if raw.lower().startswith("vmess://"):
        body = raw[len("vmess://") :].split("#", 1)[0].strip()
        try:
            data = json.loads(_b64_decode_str(body))
            if isinstance(data, dict):
                data["ps"] = new_label
                encoded = base64.b64encode(
                    json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{encoded}"
        except Exception:
            pass
    base = raw.split("#", 1)[0]
    return f"{base}#{quote(new_label, safe='')}"


def direct_dedupe_key(proxy: dict[str, Any]) -> tuple[str, str, int, str]:
    proto = str(proxy.get("type") or "").lower()
    if proto == "http" and proxy.get("tls"):
        proto = "https"
    server = str(proxy.get("server") or "").strip().lower()
    port = int(proxy.get("port") or 0)
    cred = str(proxy.get("uuid") or proxy.get("password") or "")
    if not cred and proxy.get("username"):
        cred = f"{proxy.get('username')}:{proxy.get('password') or ''}"
    return (proto, server, port, cred)


def direct_node_id(proxy: dict[str, Any]) -> str:
    proto, server, port, cred = direct_dedupe_key(proxy)
    digest = hashlib.sha256(f"{proto}|{server}|{port}|{cred}".encode("utf-8")).hexdigest()[:16]
    return f"dir:{digest}"


def _proxy_transport(proxy: dict[str, Any]) -> str:
    net = str(proxy.get("network") or "tcp").lower()
    if proxy.get("reality-opts"):
        return f"{net}+reality"
    if proxy.get("tls"):
        return f"{net}+tls"
    return net


# ---------------------------------------------------------------------------
# 2. 直连来源抓取 (zmxoo / vpntaiwan / NiREvil / ermaozi / 4n0nymou3 / roosterkid / SoliSpirit / Au1rxx)
# ---------------------------------------------------------------------------


def _extract_links_from_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if "://" in line:
            out.append(line)
    return out


def _decode_maybe_base64_links(text: str) -> list[str]:
    raw = (text or "").strip()
    if not raw:
        return []
    plain = _extract_links_from_lines(raw)
    if plain:
        return plain
    try:
        # 剔除首行注释后再尝试 base64 解码
        payload_lines = [l.strip() for l in raw.splitlines() if l.strip() and not l.strip().startswith(("#", "//"))]
        decoded = _b64_decode_str("".join(payload_lines))
        return _extract_links_from_lines(decoded)
    except Exception:
        pass
    return []


def _fetch_simple_link_source(
    source_name: str,
    url: str,
    session: requests.Session,
    *,
    timeout: float = 45.0,
) -> list[tuple[str, str]]:
    """通用直连分享链接源拉取 (自动兼容明文与 Base64, 单源失败不影响整体)."""
    try:
        resp = session.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        )
        if resp.status_code != 200:
            log.info("%s 返回 HTTP %s (已跳过)", source_name, resp.status_code)
            return []
        text = resp.content.decode("utf-8", errors="replace")
        links = _decode_maybe_base64_links(text)
        log.info("%s 拉取到 %d 条原始分享链接", source_name, len(links))
        return [(source_name, ln) for ln in links]
    except Exception as exc:
        log.info("%s 拉取失败 (已跳过): %s: %s", source_name, type(exc).__name__, exc)
        return []


def fetch_zmxoo_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    """拉取 https://tian.zmxoo.xyz/linkapi, 返回 [(source_name, link), ...]."""
    return _fetch_simple_link_source("zmxoo", cfg.direct_zmxoo_url, session, timeout=30.0)


def fetch_nirevil_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    return _fetch_simple_link_source("nirevil", DIRECT_NIREVIL_URL, session, timeout=45.0)


def fetch_ermaozi_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    return _fetch_simple_link_source("ermaozi", DIRECT_ERMAOZI_URL, session, timeout=45.0)


def fetch_4n0nymou3_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    return _fetch_simple_link_source("4n0nymou3", DIRECT_4N0NYMOU3_URL, session, timeout=45.0)


def fetch_roosterkid_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    return _fetch_simple_link_source("roosterkid", DIRECT_ROOSTERKID_URL, session, timeout=45.0)


def fetch_solispirit_links(cfg: Config, session: requests.Session) -> list[tuple[str, str]]:
    """拉取 SoliSpirit/v2ray-configs/Countries/{Country}.txt (目录列表缓存 24h, 每国最多取 12 条)."""
    cache_dir = cfg.ipdeny_cache_dir.strip() or os.path.join(tempfile.gettempdir(), "get_gate_cache")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, "solispirit_countries.json")
    now = time.time()
    filenames: list[str] = []

    if os.path.exists(cache_path):
        try:
            if (now - os.path.getmtime(cache_path)) < 24 * 3600:
                cached = json.loads(open(cache_path, "r", encoding="utf-8").read())
                if isinstance(cached, list) and cached:
                    filenames = [str(x) for x in cached]
        except Exception:
            filenames = []

    if not filenames:
        try:
            resp = session.get(DIRECT_SOLISPIRIT_API, timeout=25, headers=_github_headers(cfg))
            if resp.status_code == 200:
                entries = resp.json()
                if isinstance(entries, list):
                    filenames = sorted(
                        str(ent.get("name"))
                        for ent in entries
                        if isinstance(ent, dict) and str(ent.get("name") or "").endswith(".txt")
                    )
                    if filenames:
                        try:
                            with open(cache_path, "w", encoding="utf-8") as fh:
                                json.dump(filenames, fh)
                        except Exception:
                            pass
            else:
                log.info("SoliSpirit 目录列出返回 HTTP %s (已跳过)", resp.status_code)
        except Exception as exc:
            log.info("SoliSpirit 目录列出失败 (已跳过): %s", exc)
            if os.path.exists(cache_path):
                try:
                    cached = json.loads(open(cache_path, "r", encoding="utf-8").read())
                    if isinstance(cached, list):
                        filenames = [str(x) for x in cached]
                except Exception:
                    pass

    if not filenames:
        return []

    per_cc = max(1, int(getattr(cfg, "direct_solispirit_per_country", 12) or 12))

    def _one_file(fname: str) -> list[tuple[str, str]]:
        url = DIRECT_SOLISPIRIT_RAW.format(filename=quote(fname, safe=""))
        try:
            r = session.get(url, timeout=20, headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"})
            if r.status_code != 200:
                return []
            lns = _decode_maybe_base64_links(r.content.decode("utf-8", errors="replace"))
            return [("solispirit", ln) for ln in lns[:per_cc]]
        except Exception:
            return []

    out: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for chunk in ex.map(_one_file, filenames):
            out.extend(chunk)
    log.info("SoliSpirit (%d 国文件, 每国<=%d) 拉取到 %d 条原始分享链接", len(filenames), per_cc, len(out))
    return out


def fetch_au1rxx_links(
    cfg: Config,
    session: requests.Session,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """拉取 Au1rxx/free-vpn-subscriptions 三份订阅:

    返回 (sampled_pairs, gap_pairs):
      - sampled_pairs: all-verified + network/isp 合并 (走 DIRECT_SAMPLE_CAP 确定性抽样)
      - gap_pairs: country-gap 缺口国 (含 TW/CZ/IL/NO 等, 全量检测不截断)
    """
    headers = {"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"}

    def _get_links(url: str, timeout: float = 30.0) -> list[str]:
        try:
            resp = session.get(url, timeout=timeout, headers=headers)
            if resp.status_code != 200:
                return []
            return _decode_maybe_base64_links(resp.content.decode("utf-8", errors="replace"))
        except Exception:
            return []

    # 1. all-verified + network/isp (走 DIRECT_SAMPLE_CAP)
    main_links: list[str] = []
    for url in (DIRECT_AU1RXX_TOP_URL, DIRECT_AU1RXX_ALL_VERIFIED_URL, DIRECT_AU1RXX_NETWORK_ISP_URL):
        main_links.extend(_get_links(url, timeout=35.0))

    # 2. country-gap (从 manifest.json 读取实际存在的缺口国, 并发拉取全量)
    want_gap = list(cfg.direct_au1rxx_gap_countries or AU1RXX_DEFAULT_GAP_COUNTRIES)
    available_ccs: set[str] | None = None
    try:
        m_resp = session.get(DIRECT_AU1RXX_MANIFEST_URL, timeout=20.0, headers=headers)
        if m_resp.status_code == 200:
            manifest = m_resp.json()
            cols = manifest.get("collections") if isinstance(manifest, dict) else None
            if isinstance(cols, dict):
                available_ccs = {
                    str(k).split("/", 1)[1].upper()
                    for k, v in cols.items()
                    if isinstance(k, str) and k.startswith("country/") and int(v or 0) > 0
                }
    except Exception:
        available_ccs = None

    if available_ccs is not None:
        gap_ccs = [cc for cc in want_gap if cc in available_ccs]
    else:
        gap_ccs = want_gap[:24]

    gap_links: list[str] = []
    if gap_ccs:
        def _fetch_cc(cc: str) -> list[str]:
            return _get_links(DIRECT_AU1RXX_COUNTRY_TEMPLATE.format(cc=cc), timeout=20.0)

        with ThreadPoolExecutor(max_workers=min(8, max(1, len(gap_ccs)))) as ex:
            for chunk in ex.map(_fetch_cc, gap_ccs):
                gap_links.extend(chunk)

    log.info(
        "au1rxx 拉取到原始分享链接: all-verified+network-isp=%d | country-gap(%d国)=%d",
        len(main_links),
        len(gap_ccs),
        len(gap_links),
    )
    return [("au1rxx", ln) for ln in main_links], [("au1rxx", ln) for ln in gap_links]


def _parse_yaml_proxy_blocks(text: str) -> list[dict[str, Any]]:
    """逐块解析 0-*.yaml 的 `- type:` 代理块 (容错部分坏块, 严格 safe_load)."""
    try:
        doc = yaml.safe_load(text)
        if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
            return [p for p in doc["proxies"] if isinstance(p, dict)]
    except Exception:
        pass

    blocks: list[dict[str, Any]] = []
    cur: list[str] = []
    for line in (text or "").splitlines():
        if re.match(r"^\s*-\s+type\s*:", line):
            if cur:
                try:
                    parsed = yaml.safe_load("\n".join(cur))
                    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                        blocks.append(parsed[0])
                except Exception:
                    pass
            cur = [line]
        elif cur:
            if line.startswith("  ") or line.startswith("\t") or not line.strip():
                cur.append(line)
            else:
                try:
                    parsed = yaml.safe_load("\n".join(cur))
                    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                        blocks.append(parsed[0])
                except Exception:
                    pass
                cur = []
    if cur:
        try:
            parsed = yaml.safe_load("\n".join(cur))
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                blocks.append(parsed[0])
        except Exception:
            pass
    return blocks


def fetch_vpntaiwan_direct_links(
    cfg: Config,
    session: requests.Session,
    *,
    today: datetime | None = None,
) -> list[tuple[str, str]]:
    """通过 GitHub contents API 列 uploads/{YYYY}/{MM} 取最新一天 (本月无则退上月).

    - 读 1..4-{YYYYMMDD}.txt
    - 0-*.txt 为空时改读 0-{YYYYMMDD}.yaml (- type: 块)
    - 不重复读 2-*.yaml
    """
    now_dt = today or datetime.now(timezone(timedelta(hours=8)))
    months = [(now_dt.year, now_dt.month)]
    prev_month_dt = now_dt.replace(day=1) - timedelta(days=1)
    months.append((prev_month_dt.year, prev_month_dt.month))

    latest_ymd = ""
    chosen_files: dict[tuple[int, str], str] = {}

    for yyyy, mm in months:
        api_url = f"https://api.github.com/repos/vpntaiwan/vpntaiwan.github.io/contents/uploads/{yyyy:04d}/{mm:02d}"
        try:
            resp = session.get(
                api_url,
                timeout=20,
                headers=_github_headers(cfg),
            )
            if resp.status_code != 200:
                continue
            entries = resp.json()
            if not isinstance(entries, list):
                continue
        except Exception as exc:
            log.info("vpntaiwan 目录列出失败 (%04d/%02d): %s", yyyy, mm, exc)
            continue

        by_date: dict[str, dict[tuple[int, str], str]] = defaultdict(dict)
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            name = str(ent.get("name") or "")
            m = _VPNTW_FILE_RE.match(name)
            if not m:
                continue
            idx = int(m.group(1))
            ymd = m.group(2)
            ext = m.group(3).lower()
            dl = str(ent.get("download_url") or "")
            if dl:
                by_date[ymd][(idx, ext)] = dl
        if by_date:
            latest_ymd = max(by_date.keys())
            chosen_files = by_date[latest_ymd]
            break

    if not chosen_files:
        log.info("vpntaiwan 未找到近两月直连订阅文件")
        return []

    links: list[tuple[str, str]] = []
    # 读 0..4-*.txt; 仅当 0-*.txt 为空时读 0-*.yaml; 绝不读 2-*.yaml
    for idx in range(5):
        txt_url = chosen_files.get((idx, "txt"))
        got_links: list[str] = []
        if txt_url:
            try:
                r = session.get(txt_url, timeout=20, headers={"User-Agent": "Mozilla/5.0"})
                if r.status_code == 200:
                    got_links = _decode_maybe_base64_links(r.content.decode("utf-8", errors="replace"))
            except Exception:
                pass
        if idx == 0 and not got_links:
            yml_url = chosen_files.get((0, "yaml"))
            if yml_url:
                try:
                    r = session.get(yml_url, timeout=25, headers={"User-Agent": "Mozilla/5.0"})
                    if r.status_code == 200:
                        for p in _parse_yaml_proxy_blocks(r.content.decode("utf-8", errors="replace")):
                            ln = clash_proxy_to_link(p)
                            if ln:
                                got_links.append(ln)
                except Exception:
                    pass
        links.extend(("vpntaiwan", ln) for ln in got_links)

    log.info("vpntaiwan (%s) 拉取到 %d 条原始分享链接", latest_ymd, len(links))
    return links


def sample_direct_source_items(items: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
    """按节点 key (node_id) 确定性排序取前 cap 个 (不要随机), 保证跨轮可算历史可用率."""
    ordered = sorted(items, key=lambda x: str(x.get("node_id") or ""))
    if cap > 0 and len(ordered) > cap:
        return ordered[:cap]
    return ordered


def collect_direct_candidates(
    cfg: Config,
    session: requests.Session,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """拉取全部已启用的直连源, 每源按节点 key 确定性抽样至 DIRECT_SAMPLE_CAP, 再全局去重."""
    source_fetchers: list[tuple[str, bool, Any]] = [
        ("zmxoo", cfg.enable_direct_zmxoo, fetch_zmxoo_links),
        ("vpntaiwan", cfg.enable_direct_vpntaiwan, fetch_vpntaiwan_direct_links),
        ("nirevil", cfg.enable_direct_nirevil, fetch_nirevil_links),
        ("ermaozi", cfg.enable_direct_ermaozi, fetch_ermaozi_links),
        ("4n0nymou3", cfg.enable_direct_4n0nymou3, fetch_4n0nymou3_links),
        ("roosterkid", cfg.enable_direct_roosterkid, fetch_roosterkid_links),
        ("solispirit", cfg.enable_direct_solispirit, fetch_solispirit_links),
    ]

    sample_cap = max(0, int(getattr(cfg, "direct_sample_cap", 350) or 350))
    global_seen: set[tuple[str, str, int, str]] = set()
    items: list[dict[str, Any]] = []
    skipped = Counter()

    def _parse_pairs(
        raw_pairs: list[tuple[str, str]],
        seen_keys: set[tuple[str, str, int, str]],
    ) -> list[dict[str, Any]]:
        parsed: list[dict[str, Any]] = []
        for src, link in raw_pairs:
            scheme = link.split("://", 1)[0].strip().lower() if "://" in link else "other"
            proxy = link_to_clash(link)
            if proxy is None:
                if scheme == "ss" and "plugin=" in link.lower():
                    skipped["ss_plugin"] += 1
                else:
                    skipped[scheme] += 1
                continue
            dkey = direct_dedupe_key(proxy)
            if dkey in seen_keys:
                continue
            seen_keys.add(dkey)
            parsed.append(
                {
                    "node_id": direct_node_id(proxy),
                    "direct_source": src,
                    "protocol": dkey[0],
                    "transport": _proxy_transport(proxy),
                    "host": str(proxy["server"]),
                    "port": int(proxy["port"]),
                    "link": link,
                    "proxy": proxy,
                }
            )
        return parsed

    for src_name, enabled, fetcher in source_fetchers:
        if not enabled:
            continue
        try:
            raw_pairs = fetcher(cfg, session)
        except Exception as exc:
            log.info("直连源 %s 抓取异常 (已跳过): %s: %s", src_name, type(exc).__name__, exc)
            continue

        src_items = _parse_pairs(raw_pairs, set())
        sampled = sample_direct_source_items(src_items, sample_cap)
        for item in sampled:
            dkey = direct_dedupe_key(item["proxy"])
            if dkey in global_seen:
                continue
            global_seen.add(dkey)
            items.append(item)

    # Au1rxx/free-vpn-subscriptions: country-gap 全量保留, all-verified + network-isp 合并去重后走 DIRECT_SAMPLE_CAP
    if getattr(cfg, "enable_direct_au1rxx", False):
        try:
            au_main_pairs, au_gap_pairs = fetch_au1rxx_links(cfg, session)
        except Exception as exc:
            log.info("直连源 au1rxx 抓取异常 (已跳过): %s: %s", type(exc).__name__, exc)
            au_main_pairs, au_gap_pairs = [], []
        au_seen: set[tuple[str, str, int, str]] = set()
        gap_items = _parse_pairs(au_gap_pairs, au_seen)
        main_items = _parse_pairs(au_main_pairs, au_seen)
        sampled_main = sample_direct_source_items(main_items, sample_cap)
        for item in gap_items + sampled_main:
            dkey = direct_dedupe_key(item["proxy"])
            if dkey in global_seen:
                continue
            global_seen.add(dkey)
            items.append(item)

    if skipped:
        log.info("直连协议跳过统计: %s", dict(skipped))
    return items, dict(skipped)


# ---------------------------------------------------------------------------
# 3. 本地 mihomo 管理、配置校验剔除、与并发 socks5h trace 实测
# ---------------------------------------------------------------------------


def ensure_mihomo_binary(cfg: Config) -> str | None:
    """定位或临时下载指定版本 mihomo (linux-amd64-compatible), 仅在 ENABLE_DIRECT_NODES=1 时调用."""
    candidates = [
        cfg.mihomo_bin,
        shutil.which("mihomo") or "",
        shutil.which("mihomo-smart") or "",
        "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo-smart",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path

    # Linux Actions 环境按固定 MIHOMO_VERSION 临时下载 MetaCubeX/mihomo linux-amd64-compatible
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "linux" and machine in ("x86_64", "amd64"):
        ver = cfg.mihomo_version or "v1.19.34"
        cache_dir = os.path.join(tempfile.gettempdir(), "get_gate_mihomo")
        os.makedirs(cache_dir, exist_ok=True)
        bin_path = os.path.join(cache_dir, f"mihomo-{ver}")
        if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
            return bin_path
        url = f"https://github.com/MetaCubeX/mihomo/releases/download/{ver}/mihomo-linux-amd64-compatible-{ver}.gz"
        log.info("临时下载检测工具 mihomo %s: %s", ver, url)
        try:
            resp = requests.get(url, timeout=90, stream=True, headers={"User-Agent": "Mozilla/5.0"})
            if resp.status_code != 200:
                log.warning("下载 mihomo 失败 (HTTP %s)", resp.status_code)
                return None
            gz_bytes = resp.content
            with open(bin_path, "wb") as fh:
                fh.write(gzip.decompress(gz_bytes))
            os.chmod(bin_path, os.stat(bin_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            return bin_path
        except Exception as exc:
            log.warning("下载/解压 mihomo 失败: %s", exc)
            return None

    log.warning("未找到可用的本地 mihomo 可执行文件 (可设 MIHOMO_BIN)")
    return None


def build_mihomo_config(items: list[dict[str, Any]], *, base_port: int = 20000) -> dict[str, Any]:
    """构建仅用于本地检测的 mihomo JSON 配置: mode=global, DoH DNS, 每节点独立 socks 监听."""
    proxies: list[dict[str, Any]] = []
    listeners: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        pname = f"p{idx}"
        pdict = dict(item["proxy"])
        pdict["name"] = pname
        pdict["skip-cert-verify"] = True
        proxies.append(pdict)
        listeners.append(
            {
                "name": f"l{idx}",
                "type": "socks",
                "listen": "127.0.0.1",
                "port": base_port + idx,
                "proxy": pname,
            }
        )
    return {
        "mode": "global",
        "allow-lan": False,
        "log-level": "error",
        "ipv6": False,
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "normal",
            "default-nameserver": ["1.1.1.1", "8.8.8.8"],
            "nameserver": ["https://1.1.1.1/dns-query"],
            "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
        },
        "proxies": proxies,
        "listeners": listeners,
    }


def _extract_bad_proxy_index(output_text: str, total: int) -> int | None:
    for m in _BAD_PROXY_IDX_RE.finditer(output_text or ""):
        for grp in m.groups():
            if grp is not None:
                idx = int(grp)
                if 0 <= idx < total:
                    return idx
    return None


def validate_and_prune_config(
    mihomo_bin: str,
    items: list[dict[str, Any]],
    workdir: str,
    *,
    base_port: int = 20000,
    max_retries: int = 60,
) -> tuple[list[dict[str, Any]], str, int]:
    """执行 `mihomo -t -f config.json`, 遇到报错 proxy N 时剔除对应节点并重试 (最多 60 次)."""
    cur = list(items)
    cfg_path = os.path.join(workdir, "direct_check.json")
    pruned = 0

    for _ in range(max_retries + 1):
        if not cur:
            return [], cfg_path, pruned
        cfg_obj = build_mihomo_config(cur, base_port=base_port)
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg_obj, fh, ensure_ascii=False)
        proc = subprocess.run(
            [mihomo_bin, "-t", "-d", workdir, "-f", cfg_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            return cur, cfg_path, pruned
        combined = f"{proc.stdout}\n{proc.stderr}"
        bad_idx = _extract_bad_proxy_index(combined, len(cur))
        if bad_idx is None:
            log.warning("mihomo -t 校验失败且无法定位具体 proxy 索引: %s", combined.strip()[:240])
            return [], cfg_path, pruned
        cur.pop(bad_idx)
        pruned += 1

    log.warning("mihomo -t 剔除 bad proxy 达到上限 (%d 次), 放弃本轮", max_retries)
    return [], cfg_path, pruned


async def _socks5h_trace_one(
    port: int,
    timeout: float,
    ssl_ctx: ssl.SSLContext,
) -> tuple[str | None, str | None, int | None]:
    """经本地 socks5h://127.0.0.1:port 请求 https://www.cloudflare.com/cdn-cgi/trace."""
    t0 = time.perf_counter()
    deadline = time.monotonic() + timeout
    writer = None

    def _left() -> float:
        rem = deadline - time.monotonic()
        if rem <= 0.1:
            raise asyncio.TimeoutError()
        return rem

    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=_left())
        # SOCKS5 no-auth greeting
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=_left())
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=_left())
        if resp != b"\x05\x00":
            return None, None, None
        # CONNECT domain ATYP=0x03 (socks5h 远端解析!)
        host_b = b"www.cloudflare.com"
        writer.write(bytes([0x05, 0x01, 0x00, 0x03, len(host_b)]) + host_b + struct.pack("!H", 443))
        await asyncio.wait_for(writer.drain(), timeout=_left())
        head = await asyncio.wait_for(reader.readexactly(4), timeout=_left())
        if head[0] != 0x05 or head[1] != 0x00:
            return None, None, None
        atyp = head[3]
        if atyp == 0x01:
            await asyncio.wait_for(reader.readexactly(6), timeout=_left())
        elif atyp == 0x03:
            ln = (await asyncio.wait_for(reader.readexactly(1), timeout=_left()))[0]
            await asyncio.wait_for(reader.readexactly(ln + 2), timeout=_left())
        elif atyp == 0x04:
            await asyncio.wait_for(reader.readexactly(18), timeout=_left())

        await asyncio.wait_for(
            writer.start_tls(
                ssl_ctx,
                server_hostname="www.cloudflare.com",
                ssl_handshake_timeout=min(10.0, _left()),
                ssl_shutdown_timeout=0.5,
            ),
            timeout=_left(),
        )
        req = (
            "GET /cdn-cgi/trace HTTP/1.1\r\n"
            "Host: www.cloudflare.com\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_left())

        chunks: list[bytes] = []
        total = 0
        while total < 4096:
            part = await asyncio.wait_for(reader.read(2048), timeout=_left())
            if not part:
                break
            chunks.append(part)
            total += len(part)
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000.0))
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        if "200" not in raw.split("\r\n", 1)[0]:
            return None, None, None
        body = raw.split("\r\n\r\n", 1)[-1]
        exit_ip: str | None = None
        exit_loc: str | None = None
        for line in body.splitlines():
            if line.startswith("ip="):
                cand = line.split("=", 1)[1].strip()
                try:
                    if ipaddress.ip_address(cand).is_global:
                        exit_ip = cand
                except ValueError:
                    pass
            elif line.startswith("loc="):
                exit_loc = line.split("=", 1)[1].strip().upper()
        if not exit_ip:
            return None, None, None
        return exit_ip, exit_loc, elapsed_ms
    except Exception:
        return None, None, None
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


def _find_free_port_range(count: int, preferred_start: int = 20000) -> int:
    """寻找一段连续空闲的本地监听端口 (优先 20000+, 仅在本机端口被占时自动顺延)."""
    needed = max(1, int(count))
    candidates = [preferred_start]
    for start in range(22000, 58000, max(1000, needed + 50)):
        if start != preferred_start:
            candidates.append(start)
    for start in candidates:
        if start + needed > 65000:
            continue
        sockets: list[socket.socket] = []
        ok = True
        try:
            for port in range(start, start + needed):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.bind(("127.0.0.1", port))
                    sockets.append(s)
                except OSError:
                    s.close()
                    ok = False
                    break
        finally:
            for s in sockets:
                try:
                    s.close()
                except Exception:
                    pass
        if ok:
            return start
    return preferred_start


def _wait_for_ports(ports: list[int], proc: subprocess.Popen[Any], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    check_ports = sorted({ports[0], ports[-1]}) if ports else []
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        all_ok = True
        for port in check_ports:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    pass
            except OSError:
                all_ok = False
                break
        if all_ok:
            return True
        time.sleep(0.1)
    return False


def _probe_mihomo_batch(
    mihomo_bin: str,
    items: list[dict[str, Any]],
    *,
    concurrency: int = 40,
    timeout: float = 25.0,
    base_port: int = 20000,
) -> list[dict[str, Any]]:
    """启动单个临时 mihomo 进程并发实测一批直连节点 (<=750), 结束后严格 terminate."""
    if not items:
        return []

    actual_base_port = _find_free_port_range(len(items), preferred_start=base_port)
    if actual_base_port != base_port:
        log.info("本地端口 %d+ 被占用, 自动改用空闲连续端口段 %d+", base_port, actual_base_port)

    with tempfile.TemporaryDirectory(prefix="get_gate_mihomo_") as workdir:
        valid_items, cfg_path, pruned = validate_and_prune_config(
            mihomo_bin, items, workdir, base_port=actual_base_port
        )
        if pruned:
            log.info("mihomo -t 校验剔除 %d 个不合法节点, 剩余 %d 个进入实测", pruned, len(valid_items))
        if not valid_items:
            return []

        proc = subprocess.Popen(
            [mihomo_bin, "-d", workdir, "-f", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ports = [actual_base_port + i for i in range(len(valid_items))]
            if not _wait_for_ports(ports, proc, timeout=12.0):
                log.warning("mihomo 本地检测端口 127.0.0.1:%d..%d 启动超时", ports[0], ports[-1])
                return []

            ssl_ctx = ssl.create_default_context(cafile=certifi.where())

            async def _run_all() -> list[tuple[str | None, str | None, int | None]]:
                sem = asyncio.Semaphore(max(1, concurrency))

                async def _one(p: int) -> tuple[str | None, str | None, int | None]:
                    async with sem:
                        try:
                            return await asyncio.wait_for(
                                _socks5h_trace_one(p, timeout, ssl_ctx),
                                timeout=timeout + 2.0,
                            )
                        except Exception:
                            return None, None, None

                return list(await asyncio.gather(*(_one(p) for p in ports)))

            traces = asyncio.run(_run_all())
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    results: list[dict[str, Any]] = []
    for item, (exit_ip, exit_loc, latency_ms) in zip(valid_items, traces):
        rec = dict(item)
        loc_u = (exit_loc or "").strip().upper()
        # 丢弃 Tor 出口 (loc=T1)
        if exit_ip and loc_u != "T1":
            rec["success"] = True
            rec["status"] = "success"
            rec["latency_ms"] = latency_ms
            rec["worker_latency_ms"] = latency_ms
            rec["exit"] = {
                "ip": exit_ip,
                "country_code": loc_u,
                "country": output.COUNTRY_ZH.get(loc_u, _COUNTRY_NAME.get(loc_u, loc_u)),
            }
            rec["country_code"] = loc_u
            rec["country"] = output.COUNTRY_ZH.get(loc_u, _COUNTRY_NAME.get(loc_u, loc_u))
        else:
            rec["success"] = False
            rec["status"] = "failed"
            rec["exit"] = None
        results.append(rec)
    return results


def probe_via_mihomo(
    mihomo_bin: str,
    items: list[dict[str, Any]],
    *,
    concurrency: int = 40,
    timeout: float = 25.0,
    base_port: int = 20000,
    batch_size: int = 700,
) -> list[dict[str, Any]]:
    """启动临时 mihomo 进程并发实测全部直连节点 (超 750 节点自动分批, 避免 FD 耗尽), 结束后严格 terminate."""
    if not items:
        return []
    if len(items) <= 750 or batch_size <= 0:
        return _probe_mihomo_batch(
            mihomo_bin, items, concurrency=concurrency, timeout=timeout, base_port=base_port
        )
    out: list[dict[str, Any]] = []
    for idx in range(0, len(items), batch_size):
        chunk = items[idx : idx + batch_size]
        log.info("mihomo 分批检测: 第 %d 批 (%d 个节点)", idx // batch_size + 1, len(chunk))
        out.extend(
            _probe_mihomo_batch(
                mihomo_bin, chunk, concurrency=concurrency, timeout=timeout, base_port=base_port
            )
        )
    return out


# ---------------------------------------------------------------------------
# 4. 直连节点端到端主流程 (收集 -> mihomo 真连 -> 现有质量评估 -> 统一第 3 节发布规则 -> 输出)
# ---------------------------------------------------------------------------


def encode_direct_subscription(lines: list[str], *, encode_b64: bool = True) -> str:
    """生成 nodes-direct.txt 内容: 默认采用标准订阅 Base64 编码 (参考主流机场/Shadowrocket/Clash provider 格式)."""
    plain = "\n".join(lines) + "\n"
    if not encode_b64:
        return plain
    return base64.b64encode(plain.encode("utf-8")).decode("ascii") + "\n"


def _normalize_carryover_text(prev_text: str, *, encode_b64: bool = True) -> str:
    """保留上一轮 nodes-direct.txt 时确保与当前编码策略一致 (旧明文自动升级为 Base64)."""
    raw = (prev_text or "").strip()
    if not raw:
        return ""
    if encode_b64:
        if "://" in raw:
            return base64.b64encode((raw + "\n").encode("utf-8")).decode("ascii") + "\n"
        return raw + "\n"
    if "://" not in raw:
        decoded_lines = _decode_maybe_base64_links(raw)
        if decoded_lines:
            return "\n".join(decoded_lines) + "\n"
    return raw + "\n"


def _round_robin_by_country(items: list[dict[str, Any]], prefer_countries: list[str] | None) -> list[dict[str, Any]]:
    """按国家轮转排列待标注纯净度的直连节点, 确保全球几十个国家都能获得 purity 额度."""
    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        cc = str(item.get("country_code") or "?").upper()
        by_cc[cc].append(item)
    for grp in by_cc.values():
        grp.sort(
            key=lambda r: (
                0 if r.get("direct_source") == "zmxoo" else 1,
                int(r.get("latency_ms") or 99999),
            )
        )
    ordered_ccs = sorted(by_cc.keys(), key=lambda c: (output._country_rank(c, prefer_countries), c))
    out: list[dict[str, Any]] = []
    r = 0
    while len(out) < len(items):
        added = False
        for cc in ordered_ccs:
            if r < len(by_cc[cc]):
                out.append(by_cc[cc][r])
                added = True
        if not added:
            break
        r += 1
    return out


def collect_and_verify(
    cfg: Config,
    session: requests.Session,
    previous_direct_state: dict[str, Any] | None = None,
    previous_direct_text: str = "",
    existing_counts: dict[tuple[str, str], int] | None = None,
    *,
    now: int | None = None,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """直连协议节点主入口 (沿用第 3 节统一发布规则: 纯净判定/POOL_MAX_FRAUD/排序/POOL_STICKY/POOL_DROP_FAILS/POOL_COUNTRY_FILL).

    返回 (nodes_direct_text, data_direct_section, new_direct_state).
    ENABLE_DIRECT_NODES=0 时立即返回 (None, None, prev), 不下载也不启动 mihomo.
    """
    prev = dict(previous_direct_state) if isinstance(previous_direct_state, dict) else {}
    history: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("history") or {}).items() if isinstance(v, dict)
    }
    prev_purity_cache: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("purity_cache") or {}).items() if isinstance(v, dict)
    }
    prev_meta_by_id: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (prev.get("last_meta") or {}).items() if isinstance(v, dict)
    }
    ts_now = int(time.time()) if now is None else int(now)

    if not cfg.enable_direct_nodes:
        return None, None, prev

    mihomo_bin = ensure_mihomo_binary(cfg)
    if not mihomo_bin:
        log.warning("未找到 mihomo, 跳过本轮直连节点检测 (保留上次 nodes-direct.txt)")
        return (previous_direct_text or None), None, prev

    candidates, skipped_proto = collect_direct_candidates(cfg, session)

    # 过滤 24h 黑名单内直连节点
    active: list[dict[str, Any]] = []
    blacklisted = 0
    for c in candidates:
        if state.is_resi_pool_blacklisted(history.get(c["node_id"]), ts_now):
            blacklisted += 1
            continue
        active.append(c)
    active_by_id = {c["node_id"]: c for c in active}

    if not active:
        log.info("直连节点候选为 0 (跳过黑名单=%d), 保留上次 nodes-direct.txt", blacklisted)
        return (previous_direct_text or None), {
            "stats": {
                "candidates": len(candidates),
                "mihomo_ok": 0,
                "residential": 0,
                "pure": 0,
                "fill": 0,
                "published": 0,
                "skipped_protocols": skipped_proto,
                "by_source": {},
                "by_protocol": {},
            },
            "nodes": [],
        }, {"last_run_ts": ts_now, "history": history, "purity_cache": prev_purity_cache, "last_meta": prev_meta_by_id}

    # 1. mihomo 本地真连获取真实出口 IP 与延迟
    probed = probe_via_mihomo(
        mihomo_bin,
        active,
        concurrency=cfg.direct_concurrency,
        timeout=cfg.direct_timeout,
    )

    # 2. 对所有 mihomo 通过的节点, 用出口 IP 走现有 purity.annotate + checker.classify_network + quality_score
    # 关键: 节点服务器 IP/域名和出口 IP 不同时一律以出口 IP 为准, 临时清空 host 防止服务器域名干扰纯净度判定!
    fill_mode = getattr(cfg, "direct_fill_mode", "pure" if cfg.direct_residential_only else "fill")
    if cfg.residential_only:
        fill_mode = "pure"

    mihomo_ok = [
        r for r in probed
        if r.get("success") and (r.get("exit") or {}).get("ip") and str(r.get("country_code") or "").upper() != "T1"
    ]
    if mihomo_ok:
        mihomo_ok = _round_robin_by_country(mihomo_ok, cfg.prefer_countries)
        cached_history_stubs = [
            {"exit": {"ip": ip_s}, "purity": pdict}
            for ip_s, pdict in prev_purity_cache.items()
            if isinstance(pdict, dict)
        ]
        direct_purity_cfg = replace(
            cfg,
            purity_max_new=max(cfg.purity_max_new, 200 if fill_mode == "fill" else 120),
        )
        saved_hosts = [item.get("host") for item in mihomo_ok]
        for item in mihomo_ok:
            item["host"] = ""
        try:
            purity.annotate(mihomo_ok, cached_history_stubs, direct_purity_cfg)
        finally:
            for item, orig_host in zip(mihomo_ok, saved_hosts):
                item["host"] = orig_host

        for item in mihomo_ok:
            pur = item.get("purity") or {}
            exit_info = item.get("exit") or {}
            exit_ip = str(exit_info.get("ip") or "").strip()
            if exit_ip and isinstance(pur, dict) and pur.get("purity") is not None:
                prev_purity_cache[exit_ip] = pur
            exit_asn = checker.parse_asn(pur.get("asn") or exit_info.get("asn"))
            exit_rdns = pur.get("rdns")
            exit_org = pur.get("org") or exit_info.get("org") or ""
            ip_api_src = (pur.get("sources") or {}).get("ip_api") if isinstance(pur.get("sources"), dict) else None
            exit_cc = str(
                exit_info.get("country_code")
                or (ip_api_src.get("country_code") if isinstance(ip_api_src, dict) else "")
                or ""
            ).strip().upper()
            if not exit_cc and exit_asn in checker.TW_RESI_ASNS:
                exit_cc = "TW"
            item["country_code"] = exit_cc or "?"
            item["country"] = output.COUNTRY_ZH.get(exit_cc, _COUNTRY_NAME.get(exit_cc, exit_cc or "未知"))
            exit_info["asn"] = exit_asn
            exit_info["org"] = exit_org
            exit_info["country_code"] = exit_cc
            item["exit_rdns"] = exit_rdns
            item["residential"] = checker.classify_network(
                "",
                exit_org,
                None,
                asn=exit_asn,
                rdns=exit_rdns,
                flags=pur.get("sources") if isinstance(pur.get("sources"), dict) else None,
            )
            item["quality_100"] = purity.quality_score_100(item)
            item["quality"] = purity.quality_score(item)

            pure_eval = purity.evaluate_pure_node(item, max_fraud=cfg.pool_max_fraud)
            item["is_pure"] = bool(pure_eval["is_pure"])
            item["flags_checked"] = bool(pure_eval["flags_checked"])
            item["ipapi_flags"] = dict(pure_eval["ipapi_flags"])
            item["is_fill"] = False

    # 3. 统计按源 / 按协议的通过率
    by_source: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "ok": 0, "residential": 0, "pure": 0})
    by_protocol: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "ok": 0, "residential": 0, "pure": 0})
    for item in probed:
        src = str(item.get("direct_source") or "?")
        proto = str(item.get("protocol") or "?")
        by_source[src]["total"] += 1
        by_protocol[proto]["total"] += 1
        if item.get("success"):
            by_source[src]["ok"] += 1
            by_protocol[proto]["ok"] += 1
            if item.get("residential") == "residential":
                by_source[src]["residential"] += 1
                by_protocol[proto]["residential"] += 1
            if item.get("is_pure"):
                by_source[src]["pure"] += 1
                by_protocol[proto]["pure"] += 1

    # 4. 硬过滤 + 第 3 节统一状态机 (连续 2 次发布 / 出口 IP 变则重置 / POOL_DROP_FAILS 容错下线 / 72h 可用率)
    qualified_by_id: dict[str, dict[str, Any]] = {}
    residential_total = 0
    pure_total = 0

    for item in mihomo_ok:
        if item.get("residential") == "residential":
            residential_total += 1
        if item.get("is_pure"):
            pure_total += 1
        cc = str(item.get("country_code") or "").upper()
        if not cc or cc in ("CN", "T1", "?"):
            continue
        fraud = purity.effective_fraud(item)
        if fill_mode != "fill":
            if not item.get("is_pure"):
                continue
        else:
            if not item.get("is_pure"):
                if cfg.max_fraud_score > 0 and isinstance(fraud, (int, float)) and fraud > cfg.max_fraud_score:
                    continue
        qualified_by_id[item["node_id"]] = item

    all_checked_ids = {item["node_id"] for item in probed}
    prev_active_ids = {
        nid for nid, rec in history.items() if rec.get("published") or int(rec.get("consecutive_ok") or 0) > 0
    }
    published_pool: list[dict[str, Any]] = []
    source_uptimes: dict[str, list[float]] = defaultdict(list)

    for nid in all_checked_ids | prev_active_ids:
        node = qualified_by_id.get(nid)
        ex_ip = str((node.get("exit") or {}).get("ip") or "") if node is not None else ""
        rec = state.record_resi_pool_outcome(
            history,
            nid,
            ok=(node is not None),
            now=ts_now,
            cert_error=False,
            exit_ip=ex_ip,
            min_confirm_gap_sec=cfg.direct_min_confirm_gap_sec,
            window_hours=cfg.stability_window_hours,
            drop_fails=cfg.pool_drop_fails,
        )
        if node is not None:
            node["uptime_ratio"] = rec["uptime_ratio"]
            node["alive_hours"] = rec["alive_hours"]
            node["direct_uptime_24"] = rec["uptime_ratio"]
            node["samples_72h"] = int(rec.get("seen") or 0)
            node["stability_score"] = int(round(float(rec["uptime_ratio"]) * 100.0))
            node["was_published"] = bool(rec.get("was_published"))
            source_uptimes[str(node.get("direct_source") or "?")].append(float(rec["uptime_ratio"]))
            if rec.get("published"):
                published_pool.append(node)
        elif rec.get("published") and nid in active_by_id and nid in prev_meta_by_id:
            # 长寿直连老节点 (alive_hours >= 24) 单次失败宽限: 使用内存中本轮拉到的链接 + 上轮非敏感元数据暂留
            meta = dict(prev_meta_by_id[nid])
            cand = active_by_id[nid]
            grace_node = {
                **cand,
                "country_code": meta.get("exit_country", "?"),
                "country": output.COUNTRY_ZH.get(str(meta.get("exit_country") or "?"), str(meta.get("exit_country") or "未知")),
                "residential": meta.get("residential", "unknown"),
                "is_pure": bool(meta.get("is_pure")),
                "flags_checked": bool(meta.get("flags_checked")),
                "ipapi_flags": dict(meta.get("ipapi_flags") or {}),
                "purity": {"fraud": meta.get("fraud"), "purity": (100 - meta["fraud"]) if isinstance(meta.get("fraud"), (int, float)) else None},
                "quality": meta.get("quality"),
                "latency_ms": meta.get("latency_ms"),
                "exit": {
                    "ip": meta.get("exit_ip"),
                    "asn": meta.get("asn"),
                    "org": meta.get("org"),
                    "country_code": meta.get("exit_country"),
                },
                "exit_rdns": meta.get("rdns"),
                "uptime_ratio": rec["uptime_ratio"],
                "alive_hours": rec["alive_hours"],
                "direct_uptime_24": rec["uptime_ratio"],
                "was_published": True,
                "grace_retained": True,
            }
            published_pool.append(grace_node)

    # 5. 第 3 节统一筛选: 纯净优先 + POOL_STICKY 老节点防挤占 + POOL_COUNTRY_FILL + 独立上限
    curated, sel_stats = output.select_pool_nodes(
        published_pool,
        max_per_country=cfg.max_nodes_per_country,
        max_total=cfg.max_total_nodes,
        fill_mode=fill_mode,
        fill_per_country=cfg.pool_fill_per_country,
        max_fraud_fill=cfg.max_fraud_score,
        sticky=cfg.pool_sticky,
        prefer_countries=cfg.prefer_countries,
    )

    # 6. 复用 output.format_node_label 接着 nodes.txt 的 (country_code, kind) 计数连续编号
    counters = dict(existing_counts or {})
    valid_kinds = {k for k, _ in output.NETWORK_BUCKETS}

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in curated:
        grouped[str(node.get("country_code") or "?").upper()].append(node)
    ordered_ccs = sorted(
        grouped.keys(),
        key=lambda c: (output._country_rank(c, cfg.prefer_countries), -len(grouped[c]), c),
    )

    direct_lines: list[str] = []
    direct_meta_nodes: list[dict[str, Any]] = []
    next_last_meta: dict[str, dict[str, Any]] = {}
    for cc in ordered_ccs:
        for node in sorted(grouped[cc], key=output.pool_node_sort_key):
            kind = node.get("residential") or "unknown"
            if kind not in valid_kinds:
                kind = "unknown"
            seq = counters.get((cc, kind), 0) + 1
            counters[(cc, kind)] = seq
            label = output.format_node_label(node, cc, seq)
            rewritten = rewrite_link_remark(node["link"], label)
            direct_lines.append(rewritten)

            exit_info = node.get("exit") or {}
            meta_row = {
                "label": label,
                "source": node.get("direct_source"),
                "protocol": node.get("protocol"),
                "transport": node.get("transport"),
                "exit_country": cc,
                "exit_ip": exit_info.get("ip"),
                "asn": exit_info.get("asn"),
                "org": exit_info.get("org"),
                "rdns": node.get("exit_rdns"),
                "residential": kind,
                "fraud": purity.effective_fraud(node),
                "quality": node.get("quality"),
                "latency_ms": node.get("latency_ms"),
                "uptime_24": node.get("uptime_ratio"),
                "uptime_ratio": node.get("uptime_ratio"),
                "alive_hours": node.get("alive_hours"),
                "is_pure": bool(node.get("is_pure")),
                "flags_checked": bool(node.get("flags_checked")),
                "ipapi_flags": dict(node.get("ipapi_flags") or {}),
                "is_fill": bool(node.get("is_fill")),
            }
            # data.json 绝不写入原始分享链接/凭据!
            direct_meta_nodes.append(meta_row)
            next_last_meta[str(node["node_id"])] = meta_row

    if direct_lines:
        direct_text: str | None = encode_direct_subscription(direct_lines, encode_b64=cfg.direct_sub_b64)
    elif previous_direct_text and previous_direct_text.strip():
        log.info("本轮直连节点发布为 0, 保留上一次的 nodes-direct.txt (不清空)")
        direct_text = _normalize_carryover_text(previous_direct_text, encode_b64=cfg.direct_sub_b64)
    else:
        direct_text = None

    # 清理过期历史与控制 purity_cache 体积 (最多保留 600 个最近 IP)
    cutoff = ts_now - cfg.stats_ttl_days * 24 * 3600
    for k in [key for key, val in history.items() if int(val.get("last") or 0) < cutoff]:
        history.pop(k, None)
    if len(prev_purity_cache) > 600:
        keep_keys = list(prev_purity_cache.keys())[-600:]
        prev_purity_cache = {k: prev_purity_cache[k] for k in keep_keys}

    # 按来源汇总打印纯净数、uptime_ratio 中位数、老节点保留/替换、fill 节点数
    by_src_summary: dict[str, dict[str, Any]] = {}
    cur_ids = {str(n.get("node_id") or "") for n in curated}
    for src in sorted(by_source.keys()):
        ups = source_uptimes.get(src) or []
        med_up = round(statistics.median(ups), 3) if ups else None
        src_cur = [n for n in curated if str(n.get("direct_source") or "?") == src]
        src_pub = [n for n in published_pool if str(n.get("direct_source") or "?") == src]
        src_ret = sum(1 for n in src_cur if n.get("was_published"))
        src_rep = sum(1 for n in src_pub if n.get("was_published") and str(n.get("node_id") or "") not in cur_ids)
        src_fill = sum(1 for n in src_cur if n.get("is_fill"))
        by_src_summary[src] = {
            "pure": by_source[src]["pure"],
            "median_uptime_ratio": med_up,
            "retained_old": src_ret,
            "replaced_old": src_rep,
            "fill": src_fill,
            "published": len(src_cur),
        }
        log.info(
            "  [直连源汇总:%s] 通过=%d/%d | 纯净=%d | uptime中位数=%s | 老节点保留=%d / 被替换=%d | fill=%d | 发布=%d",
            src,
            by_source[src]["ok"],
            by_source[src]["total"],
            by_source[src]["pure"],
            f"{med_up:.1%}" if med_up is not None else "-",
            src_ret,
            src_rep,
            src_fill,
            len(src_cur),
        )

    direct_section = {
        "stats": {
            "mode": fill_mode,
            "candidates": len(candidates),
            "mihomo_ok": len(mihomo_ok),
            "residential": residential_total,
            "pure": pure_total,
            "published": len(direct_lines),
            "published_pure": sel_stats["pure_count"],
            "published_fill": sel_stats["fill_count"],
            "retained_old": sel_stats["retained_old"],
            "replaced_old": sel_stats["replaced_old"],
            "skipped_protocols": skipped_proto,
            "by_source": dict(by_source),
            "by_source_summary": by_src_summary,
            "by_protocol": dict(by_protocol),
        },
        "nodes": direct_meta_nodes,
    }
    log.info(
        "直连节点汇总 (mode=%s, sticky=%d, max_fraud=%d): 候选=%d (黑名单跳过=%d) | mihomo通=%d | 住宅=%d | 纯净=%d | "
        "发布=%d (纯净=%d, fill=%d, 保留老节点=%d, 替换老节点=%d)",
        fill_mode,
        1 if cfg.pool_sticky else 0,
        cfg.pool_max_fraud,
        len(candidates),
        blacklisted,
        len(mihomo_ok),
        residential_total,
        pure_total,
        len(direct_lines),
        sel_stats["pure_count"],
        sel_stats["fill_count"],
        sel_stats["retained_old"],
        sel_stats["replaced_old"],
    )
    return direct_text, direct_section, {
        "last_run_ts": ts_now,
        "history": history,
        "purity_cache": prev_purity_cache,
        "last_meta": next_last_meta,
    }
