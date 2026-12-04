"""VPN Gate 数据源: 抓取、解析、保留带宽/负载/在线时长、预筛选 SSTP 节点并去重."""

from __future__ import annotations

import base64
import csv
import io
import re
from typing import Any, Iterable

import requests

from config import Config
from logsetup import get

log = get("VPN GATE")

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)
_HOST_RE = re.compile(r"^[a-z0-9.-]+\.opengw\.net$")
_COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
_UNSAFE_TEXT_RE = re.compile(r"[#$\r\n\x00-\x1f\x7f]")


def _sanitize_text(value: object, limit: int = 64) -> str:
    """清洗第三方文本字段, 防止换行/#/$ 注入订阅行."""
    return _UNSAFE_TEXT_RE.sub(" ", str(value or "")).strip()[:limit]


def _safe_int(value: object, default: int = 0) -> int:
    try:
        text = str(value or "").strip()
        if not text or text == "-":
            return default
        return int(float(text))
    except (TypeError, ValueError):
        return default


def _uptime_to_minutes(raw: object) -> int:
    """VPN Gate 官方 CSV 的 Uptime 单位为毫秒, 兼容秒级输入."""
    val = _safe_int(raw, 0)
    if val <= 0:
        return 0
    # 大于 100000 视为毫秒 (100 秒以上), 否则按秒兼容
    seconds = val / 1000.0 if val >= 60_000 else float(val)
    return int(round(seconds / 60.0))


class SourceError(RuntimeError):
    """数据源完全不可用."""


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    """优先官方 API, 失败回退 GitHub 镜像; 返回 (rows, source)."""
    try:
        log.info("获取官方 API: %s", cfg.vpngate_api)
        resp = session.get(
            cfg.vpngate_api,
            timeout=cfg.http_timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"},
        )
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log.info("主源(官方 API) 获取到 %d 个原始节点", len(rows))
            return rows, "vpngate.net/api/iphone"
        raise RuntimeError("官方 API 返回 0 行数据")
    except Exception as exc:
        log.info("官方 API 获取失败: %s", exc)

    try:
        log.info("回退镜像: %s", cfg.vpngate_mirror)
        resp = session.get(
            cfg.vpngate_mirror, timeout=cfg.http_timeout, headers={"User-Agent": "Mozilla/5.0"}
        )
        resp.raise_for_status()
        rows = parse_mirror_json(resp.json())
        if rows:
            log.info("回退源(镜像) 获取到 %d 个原始节点", len(rows))
            return rows, "github-mirror"
    except Exception as exc:
        log.info("回退镜像也失败: %s", exc)

    raise SourceError("VPN Gate 官方 API 与回退镜像均不可用, 数据源完全失败")


def parse_csv(text: str) -> list[dict[str, Any]]:
    """解析官方 API 的 CSV 文本, 保留 Score / Ping / Speed / NumVpnSessions / Uptime."""
    lines = [line for line in text.splitlines() if line.strip()]
    header_idx = None
    for index, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = index
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = lines[header_idx].lstrip("#").split(",")
    data_lines = lines[header_idx + 1 :]
    idx: dict[str, int] = {}
    wanted = (
        "hostname",
        "ip",
        "score",
        "ping",
        "speed",
        "countrylong",
        "countryshort",
        "numvpnsessions",
        "uptime",
        "openvpn_configdata_base64",
    )
    for column in wanted:
        for index, name in enumerate(header):
            if name.strip().lstrip("*").lower() == column:
                idx[column] = index
                break
    if "openvpn_configdata_base64" not in idx:
        for index, name in enumerate(header):
            if "base64" in name.lower():
                idx["openvpn_configdata_base64"] = index
                break

    def _get(fields: list[str], key: str, fallback: int | None = None) -> str:
        col = idx.get(key, fallback)
        if col is None or col < 0 or col >= len(fields):
            return ""
        return fields[col].strip()

    rows: list[dict[str, Any]] = []
    for line in data_lines:
        if line.startswith("*"):
            continue
        fields = next(csv.reader(io.StringIO(line)))
        if len(fields) < 7:
            continue
        host = _get(fields, "hostname", 0)
        ip = _get(fields, "ip", 1)
        if not host or not ip:
            continue
        speed_bps = _safe_int(_get(fields, "speed", 4), 0)
        rows.append(
            {
                "host": host,
                "ip": ip,
                "score": _safe_int(_get(fields, "score", 2), 0),
                "vpngate_ping_ms": _safe_int(_get(fields, "ping", 3), 0),
                "speed_bps": speed_bps,
                "speed_mbps": round(speed_bps / 1_000_000, 1) if speed_bps > 0 else 0.0,
                "country_long": _get(fields, "countrylong", 5),
                "country_short": _get(fields, "countryshort", 6),
                "sessions": _safe_int(_get(fields, "numvpnsessions", 7), 0),
                "uptime_min": _uptime_to_minutes(_get(fields, "uptime", 8)),
                "config_b64": _get(fields, "openvpn_configdata_base64", len(header) - 1),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    """解析 GitHub 镜像的 JSON 结构 (servers 数组或单对象)."""
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue
        speed_bps = _safe_int(server.get("speed") or server.get("Speed"), 0)
        rows.append(
            {
                "host": host,
                "ip": ip,
                "score": _safe_int(server.get("score") or server.get("Score"), 0),
                "vpngate_ping_ms": _safe_int(server.get("ping") or server.get("Ping"), 0),
                "speed_bps": speed_bps,
                "speed_mbps": round(speed_bps / 1_000_000, 1) if speed_bps > 0 else 0.0,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(server.get("countryshort") or server.get("country_short") or "").strip(),
                "sessions": _safe_int(
                    server.get("numvpnsessions") or server.get("NumVpnSessions") or server.get("sessions"), 0
                ),
                "uptime_min": _uptime_to_minutes(server.get("uptime") or server.get("Uptime")),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
            }
        )
    return rows


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """从 OpenVPN 配置中筛出带 TCP 入口的节点并保留完整性能元数据."""
    nodes: list[dict[str, Any]] = []
    for row in rows:
        config = ""
        if row.get("config_b64"):
            try:
                config = base64.b64decode(row["config_b64"], validate=False).decode("utf-8", "replace")
            except Exception:
                config = ""
        if not _PROTO_TCP_RE.search(config):
            continue
        ports: list[int] = []
        for matched in _REMOTE_RE.finditer(config):
            port = int(matched.group(2))
            if 1 <= port <= 65535 and port not in ports:
                ports.append(port)
        if not ports:
            continue
        host = str(row["host"]).strip().lower()
        if not host.endswith(".opengw.net"):
            host = f"{host}.opengw.net"
        if not _HOST_RE.fullmatch(host):
            continue
        country_code = str(row["country_short"]).strip().upper()
        if not _COUNTRY_CODE_RE.fullmatch(country_code):
            continue
        country = _sanitize_text(row.get("country_long")) or country_code
        for port in ports:
            nodes.append(
                {
                    "host": host,
                    "port": port,
                    "ip": row["ip"],
                    "country": country,
                    "country_code": country_code,
                    "speed_mbps": float(row.get("speed_mbps") or 0.0),
                    "vpngate_ping_ms": int(row.get("vpngate_ping_ms") or 0),
                    "sessions": int(row.get("sessions") or 0),
                    "uptime_min": int(row.get("uptime_min") or 0),
                    "vpngate_score": int(row.get("score") or 0),
                }
            )
    return nodes


def prefilter_and_rank_candidates(
    nodes: Iterable[dict[str, Any]], cfg: Config
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """在提交给 Worker 前先过滤明显低带宽/超载/短命节点, 并按实测潜力排序.

    避免把宝贵的 Worker 检测配额和客户端时间浪费在 0.5Mbps 或 100 人挤爆的家宽上.
    """
    kept: list[dict[str, Any]] = []
    dropped = {"low_speed": 0, "overloaded": 0, "short_uptime": 0}
    for node in nodes:
        speed = float(node.get("speed_mbps") or 0.0)
        sessions = int(node.get("sessions") or 0)
        uptime_min = int(node.get("uptime_min") or 0)

        # 仅在字段有效 (>0) 时应用硬门槛, 兼容缺乏元数据字段的历史记录
        if cfg.min_speed_mbps > 0 and speed > 0 and speed < cfg.min_speed_mbps:
            dropped["low_speed"] += 1
            continue
        if cfg.max_sessions > 0 and sessions > cfg.max_sessions:
            dropped["overloaded"] += 1
            continue
        if cfg.min_uptime_minutes > 0 and uptime_min > 0 and uptime_min < cfg.min_uptime_minutes:
            dropped["short_uptime"] += 1
            continue
        kept.append(node)

    # 优先检测高带宽、低拥挤、高 VPN Gate 评分节点
    kept.sort(
        key=lambda n: (
            -(float(n.get("speed_mbps") or 0.0)),
            int(n.get("sessions") or 0),
            -(int(n.get("vpngate_score") or 0)),
        )
    )
    if any(dropped.values()):
        log.info(
            "预筛选剔除低质量候选: 低带宽(<%sMbps) %d, 超载(>%d连接) %d, 短命(<%d分) %d -> 保留 %d",
            cfg.min_speed_mbps,
            dropped["low_speed"],
            cfg.max_sessions,
            dropped["overloaded"],
            cfg.min_uptime_minutes,
            dropped["short_uptime"],
            len(kept),
        )
    return kept, dropped


def dedupe(nodes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """按 (host, port) 去重, 保持先到优先并合并已有性能/历史字段."""
    by_key: dict[tuple[str, int], dict[str, Any]] = {}
    order: list[tuple[str, int]] = []
    for node in nodes:
        key = (str(node["host"]).lower(), int(node["port"]))
        if key not in by_key:
            by_key[key] = dict(node)
            order.append(key)
        else:
            # 补齐新抓节点或历史节点中缺失的元数据 (如 purity / speed_mbps)
            existing = by_key[key]
            for field in ("speed_mbps", "sessions", "uptime_min", "vpngate_score", "vpngate_ping_ms", "purity", "exit"):
                if not existing.get(field) and node.get(field):
                    existing[field] = node[field]
    return [by_key[k] for k in order]
