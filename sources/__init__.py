"""数据源包: 保持顶层 `import sources` 向后兼容, 同时提供 `sources.vpntaiwan`."""

from __future__ import annotations

from .vpngate_source import (
    SourceError,
    dedupe,
    fetch_vpngate,
    parse_csv,
    parse_mirror_json,
    prefilter_and_rank_candidates,
    to_sstp_nodes,
)

__all__ = [
    "SourceError",
    "dedupe",
    "fetch_vpngate",
    "parse_csv",
    "parse_mirror_json",
    "prefilter_and_rank_candidates",
    "to_sstp_nodes",
]
