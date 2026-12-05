"""配置加载: 只读取环境变量与数据文件, 不在 import 时执行解析.

优化重点:
- 引入实测体验硬门槛 (最小带宽/最大全链延迟/最大抖动/最大负载/最小时长)
- 引入输出总量与单国数量上限 (彻底解决 Clash 导入 250+ 节点卡顿问题)
- 引入优选入口 CF 网段校验与 TCP+TLS 测活上限
- 可选直接导出原生轻量 Mihomo/Clash 订阅 (clash.yaml), 避免第三方转换 2 万行规则膨胀
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Mapping
from urllib.parse import urlsplit, urlunsplit

DEFAULT_SITE_URL = "https://biubiu996.github.io/get-gate-pro"
SECRET_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_SECTION_RE = re.compile(r"^#\s*section\s*:\s*(ct|cu|cmcc|extra)\s*$", re.I)


class ConfigError(ValueError):
    """配置非法, 调用方应终止运行."""


@dataclass(frozen=True)
class Config:
    """一次运行所需的全部配置 (不可变)."""

    repo_dir: str
    public_dir: str
    template_html: str
    edge_hosts_file: str
    optimal_apis_file: str

    vpngate_api: str
    vpngate_mirror: str
    http_timeout: int

    worker_check_url: str = field(repr=False)
    upstream_data_url: str = field(repr=False)
    concurrency: int
    check_timeout: float
    max_check_nodes: int
    check_retries: int
    sstp_probe: bool
    sstp_rescue: bool
    sstp_probe_timeout: float
    check_samples: int
    purity_check: bool
    purity_timeout: float
    purity_max_new: int
    node_blacklist_fails: int
    blacklist_skip_hours: float
    stats_ttl_days: int
    stability_window_hours: int = 72

    # 实测体验硬门槛 (解决"CI 测得通, 实际用卡死"的核心筛选)
    # 注: CF Worker 实测的是跨太平洋完整 SSTP(TLS+PPP+HTTP) 全链耗时 (日韩 3000-4300ms, 东南亚/澳新 4500-5300ms)
    min_speed_mbps: float = 15.0
    max_worker_latency_ms: int = 5600
    max_jitter_ms: int = 1200
    max_sessions: int = 80
    min_uptime_minutes: int = 30
    max_fraud_score: int = 45

    # 输出规模控制 (兼顾国家丰富度、30+ 精选家宽与 Clash 轻量加载)
    max_nodes_per_country: int = 10
    max_total_nodes: int = 60
    lite_total_nodes: int = 30
    history_max_keep: int = 60

    # 家宽/地区偏好与多源纯净度免费接口配置
    residential_only: bool = False
    prefer_countries: list[str] = field(default_factory=lambda: ["TW", "JP", "KR"])
    ipinfo_token: str = field(default="", repr=False)
    ipapi_is_key: str = field(default="", repr=False)
    ip_api_rpm: float = 30.0
    rdns_timeout: float = 1.5

    # 优选入口校验与精简 (支持本机 CloudflareSpeedTest 实测最高优先级)
    local_cf_ips: list[str] = field(default_factory=list)
    local_cf_csv: str = ""
    local_cf_ips_url: str = field(default="", repr=False)
    local_cf_max_loss: float = 0.10
    optimal_apis: list[str] = field(default_factory=list)
    optimal_api_timeout: float = 12.0
    edge_probe: bool = True
    edge_probe_timeout: float = 3.0
    edge_max_latency_ms: int = 450
    max_edge_hosts: int = 12

    edge_hosts: list[str] = field(default_factory=list)
    edge_hosts_extra: list[str] = field(default_factory=list)
    edge_ports: list[int] = field(default_factory=lambda: [443])
    hosts_entry: str = ""

    # 可选: 原生轻量 Mihomo/Clash 订阅直出 (仅从 Secrets 读取, 绝不写进仓库)
    edt_domain: str = ""
    edt_uuid: str = field(default="", repr=False)
    edt_ws_path: str = "/"
    custom_direct_domains: list[str] = field(default_factory=list)

    # 可选: Mihomo dialer-proxy 固定落地 (仅从环境变量读取, 绝不硬编码)
    static_landing: str = field(default="", repr=False)
    static_landing_type: str = "socks5"
    static_landing_name: str = "🔗 固定落地"
    static_landing_user: str = field(default="", repr=False)
    static_landing_password: str = field(default="", repr=False)
    static_landing_cipher: str = "aes-256-gcm"

    # 可选: vpntaiwan 免费公开订阅 (默认关闭 ENABLE_VPNTAIWAN=0, 只收 Worker 可直拨的台湾/日韩家宽落地)
    enable_vpntaiwan: bool = False
    vpntaiwan_readme_url: str = "https://raw.githubusercontent.com/vpntaiwan/vpntaiwan.github.io/main/README.md"
    vpntaiwan_base_url: str = "https://vpntaiwan.github.io"
    vpntaiwan_fetch_interval_hours: float = 6.0
    vpntaiwan_timeout: float = 15.0
    vpntaiwan_max_bytes: int = 2 * 1024 * 1024
    vpntaiwan_max_fails: int = 3
    vpntaiwan_countries: list[str] = field(default_factory=lambda: ["TW", "JP", "KR"])
    extra_bad_asns: frozenset[int] = field(default_factory=frozenset)

    # 可选: 亚洲免费公开代理池 (proxifly + monosans, 默认关闭 ENABLE_ASIA_PROXIES=0, 必须走 CHECK_WORKER 连续2次验通)
    enable_asia_proxies: bool = False
    asia_proxies_countries: list[str] = field(default_factory=lambda: ["TW", "JP", "KR"])
    asia_proxies_max_per_country: int = 3
    asia_proxies_max_check: int = 40
    asia_proxies_max_fails: int = 3
    asia_proxies_timeout: float = 15.0
    asia_proxies_max_bytes: int = 4 * 1024 * 1024
    proxifly_base_url: str = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries"
    monosans_url: str = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"

    # 可选: 全球免费 Worker 落地池 (sources/proxy_pool.py, 默认关闭 ENABLE_RESI_POOL=0)
    worker_check_base: str = field(default="", repr=False)
    enable_resi_pool: bool = False
    enable_proxifly: bool = True
    enable_monosans: bool = True
    enable_proxyscrape: bool = True
    enable_trio666: bool = False
    enable_dpangestuw: bool = False
    enable_gfpcom: bool = False
    enable_proxmint: bool = True
    # POOL_COUNTRIES: 空列表表示 '*' (全球); 显式配置国家码列表时仅限目标国家
    pool_countries: list[str] = field(default_factory=list)
    resi_pool_countries: list[str] = field(default_factory=list)
    pool_sample_cap: int = 700
    pool_max_fraud: int = 30
    pool_sticky: bool = True
    # 0 表示自动: alive_hours >= 24 给 2 次连续失败容忍, 其余 1 次; 正整数表示显式覆盖
    pool_drop_fails: int = 0
    pool_country_fill: str = "pure"
    pool_fill_per_country: int = 1
    resi_pool_max_per_country: int = 3
    resi_pool_max_total: int = 40
    resi_pool_source_timeout: float = 60.0
    resi_pool_tcp_timeout: float = 4.0
    resi_pool_tcp_concurrency: int = 500
    resi_pool_exit_timeout: float = 30.0
    resi_pool_exit_concurrency: int = 50
    resi_pool_min_confirm_gap_sec: int = 600
    site_check: bool = False
    site_check_timeout: float = 20.0
    ipdeny_cache_dir: str = ""
    github_token: str = field(default="", repr=False)

    # 可选: 直连协议节点 (direct.py, 默认关闭 ENABLE_DIRECT_NODES=0, 独立输出 nodes-direct.txt)
    enable_direct_nodes: bool = False
    enable_direct_zmxoo: bool = True
    enable_direct_vpntaiwan: bool = True
    enable_direct_nirevil: bool = True
    enable_direct_ermaozi: bool = True
    enable_direct_4n0nymou3: bool = True
    enable_direct_roosterkid: bool = True
    enable_direct_solispirit: bool = False
    enable_direct_au1rxx: bool = True
    direct_au1rxx_gap_countries: list[str] = field(default_factory=list)
    direct_sample_cap: int = 350
    direct_solispirit_per_country: int = 12
    direct_residential_only: bool = True
    direct_fill_mode: str = "pure"
    mihomo_version: str = "v1.19.34"
    mihomo_bin: str = ""
    direct_concurrency: int = 40
    direct_timeout: float = 25.0
    direct_zmxoo_url: str = "https://tian.zmxoo.xyz/linkapi"
    direct_min_confirm_gap_sec: int = 600
    direct_sub_b64: bool = True
    previous_direct_url: str = ""

    # 可选: 额外 SSTP 来源 (sources/sstp_extra.py, 默认关闭 ENABLE_SSTP_EXTRA=0)
    enable_sstp_extra: bool = False
    enable_sstp_kaklaber: bool = True
    enable_sstp_f0rc3run: bool = False
    sstp_extra_source_timeout: float = 30.0
    sstp_extra_probe_timeout: float = 4.0
    sstp_extra_probe_concurrency: int = 80
    sstp_extra_max_check_per_country: int = 12

    secret_key: str = field(default="", repr=False)
    site_url: str = DEFAULT_SITE_URL
    nodes_url: str = ""
    previous_data_url: str = ""
    blacklist_url: str = ""
    blacklist_file: str = ""

    def validate(self) -> None:
        """校验必须项, 失败抛 ConfigError."""
        if not self.worker_check_url and not self.upstream_data_url:
            raise ConfigError(
                "未配置检测源: 请设置 CHECK_WORKER (Secret DOMAIN) 或 UPSTREAM_DATA_URL (Secret UPSTREAM_DATA_URL)"
            )
        if self.secret_key and not SECRET_KEY_RE.fullmatch(self.secret_key):
            raise ConfigError("SECRET_KEY 非法: 仅允许 A-Z a-z 0-9 _ -, 长度 16-64")


def split_list(*values: str) -> list[str]:
    """把逗号/空白分隔的配置拆成去重列表 (保持顺序)."""
    items: list[str] = []
    for value in values:
        for item in re.split(r"[\s,]+", value or ""):
            if item and item not in items:
                items.append(item)
    return items


def _parse_bool(raw: str, default: bool) -> bool:
    if not raw:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _parse_ports(raw: str) -> list[int]:
    """解析 EDGE_PORTS (逗号/空白分隔), 非法值忽略; 空则回退 443."""
    ports: list[int] = []
    for item in re.split(r"[\s,]+", raw or ""):
        if not item:
            continue
        try:
            port = int(item)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports or [443]


def read_list_file(path: str) -> list[str]:
    """读取一行一个的列表文件, 忽略空行与 # 注释."""
    items: list[str] = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                items.append(line)
    except FileNotFoundError:
        return []
    return items


def read_api_file(path: str) -> dict[str, list[str]]:
    """读取优选 API 文件, 支持 `# section: ct|cu|cmcc|extra` 分组."""
    sections: dict[str, list[str]] = {}
    current = "extra"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    matched = _SECTION_RE.match(line)
                    if matched:
                        current = matched.group(1).lower()
                    continue
                sections.setdefault(current, []).append(line)
    except FileNotFoundError:
        return {}
    return sections


def _env_value(env: Mapping[str, str], key: str, default: str = "") -> str:
    return (env.get(key) or default).strip()


def _derive_worker_base(worker_check_url: str) -> str:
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


def load_config(env: Mapping[str, str] | None = None, repo_dir: str | None = None) -> Config:
    """从环境变量与数据文件构建配置 (供 main 调用)."""
    env = os.environ if env is None else env
    repo_dir = repo_dir or os.path.dirname(os.path.abspath(__file__))

    edge_hosts_file = os.path.join(repo_dir, "edge_hosts.txt")
    optimal_apis_file = os.path.join(repo_dir, "optimal_apis.txt")

    default_hosts = read_list_file(edge_hosts_file)
    hosts_raw = env.get("EDGE_HOSTS")
    edge_hosts = split_list(hosts_raw) if hosts_raw is not None else default_hosts

    api_sections = read_api_file(optimal_apis_file)
    legacy_api = _env_value(env, "OPTIMAL_API")
    if legacy_api:
        optimal_apis = split_list(legacy_api)
    else:
        groups: list[str] = []
        for section in ("ct", "cu", "cmcc", "extra"):
            raw = env.get(f"OPTIMAL_API_{section.upper()}")
            groups.extend(split_list(raw) if raw is not None else api_sections.get(section, []))
        optimal_apis = split_list(",".join(groups))

    secret_key = _env_value(env, "SECRET_KEY")
    site_url = _env_value(env, "SITE_URL", DEFAULT_SITE_URL).rstrip("/")
    nodes_url = _env_value(env, "NODES_URL") or (
        f"{site_url}/{(secret_key + '/') if secret_key else ''}nodes.txt"
    )
    previous_data_url = _env_value(env, "PREVIOUS_DATA_URL") or (
        f"{site_url}/{(secret_key + '/') if secret_key else ''}data.json"
    )
    previous_direct_url = _env_value(env, "PREVIOUS_DIRECT_URL") or (
        f"{site_url}/{(secret_key + '/') if secret_key else ''}nodes-direct.txt"
    )

    prefer_raw = _env_value(env, "PREFER_COUNTRIES")
    if not prefer_raw:
        prefer_countries = ["TW", "JP", "KR"]
    elif prefer_raw.lower() in ("none", "off", "-"):
        prefer_countries = []
    else:
        prefer_countries = [c.upper() for c in split_list(prefer_raw)]

    vpntw_cc_raw = _env_value(env, "VPNTAIWAN_COUNTRIES")
    vpntaiwan_countries = [c.upper() for c in split_list(vpntw_cc_raw)] if vpntw_cc_raw else ["TW", "JP", "KR"]

    asia_cc_raw = _env_value(env, "ASIA_PROXIES_COUNTRIES")
    asia_proxies_countries = [c.upper() for c in split_list(asia_cc_raw)] if asia_cc_raw else ["TW", "JP", "KR"]

    pool_cc_raw = _env_value(env, "POOL_COUNTRIES") or _env_value(env, "RESI_POOL_COUNTRIES")
    if not pool_cc_raw or pool_cc_raw.strip().lower() in ("*", "all"):
        pool_countries: list[str] = []
    else:
        pool_countries = [c.upper() for c in split_list(pool_cc_raw) if c not in ("*", "ALL")]

    pool_country_fill_raw = _env_value(env, "POOL_COUNTRY_FILL", "pure").lower()
    pool_country_fill = "fill" if pool_country_fill_raw == "fill" else "pure"

    pool_drop_raw = _env_value(env, "POOL_DROP_FAILS")
    if not pool_drop_raw or pool_drop_raw.lower() == "auto":
        pool_drop_fails = 0
    else:
        try:
            pool_drop_fails = max(0, int(pool_drop_raw))
        except ValueError:
            pool_drop_fails = 0

    residential_only = _parse_bool(_env_value(env, "RESIDENTIAL_ONLY", "0"), False)
    direct_resi_raw = _env_value(env, "DIRECT_RESIDENTIAL_ONLY")
    if residential_only:
        direct_fill_mode = "pure"
    elif direct_resi_raw:
        direct_fill_mode = "pure" if _parse_bool(direct_resi_raw, True) else "fill"
    else:
        direct_fill_mode = pool_country_fill
    direct_residential_only = direct_fill_mode == "pure"

    worker_check_url = _env_value(env, "CHECK_WORKER")
    worker_check_base = _env_value(env, "CHECK_WORKER_BASE").rstrip("/") or _derive_worker_base(worker_check_url)

    extra_bad_asns_set: set[int] = set()
    for token in split_list(_env_value(env, "EXTRA_BAD_ASNS")):
        cleaned = token.upper().lstrip("AS")
        if cleaned.isdigit() and int(cleaned) > 0:
            extra_bad_asns_set.add(int(cleaned))

    au1rxx_gap_raw = _env_value(env, "DIRECT_AU1RXX_GAP_COUNTRIES")
    direct_au1rxx_gap_countries = [c.upper() for c in split_list(au1rxx_gap_raw)] if au1rxx_gap_raw else []

    return Config(
        repo_dir=repo_dir,
        public_dir=_env_value(env, "PUBLIC_DIR") or os.path.join(repo_dir, "public"),
        template_html=os.path.join(repo_dir, "web", "index.html"),
        edge_hosts_file=edge_hosts_file,
        optimal_apis_file=optimal_apis_file,
        vpngate_api=_env_value(env, "VPNGATE_API", "https://www.vpngate.net/api/iphone/"),
        vpngate_mirror=_env_value(
            env,
            "VPNGATE_MIRROR",
            "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json",
        ),
        http_timeout=int(_env_value(env, "HTTP_TIMEOUT", "45")),
        worker_check_url=worker_check_url,
        upstream_data_url=_env_value(env, "UPSTREAM_DATA_URL"),
        worker_check_base=worker_check_base,
        concurrency=max(1, int(_env_value(env, "CHECK_CONCURRENCY", "24"))),
        check_timeout=float(_env_value(env, "CHECK_TIMEOUT", "18")),
        max_check_nodes=int(_env_value(env, "MAX_CHECK_NODES", "200")),
        check_retries=max(0, int(_env_value(env, "CHECK_RETRIES", "1"))),
        sstp_probe=_parse_bool(_env_value(env, "SSTP_PROBE", "0"), False),
        sstp_rescue=_parse_bool(_env_value(env, "SSTP_RESCUE", "0"), False),
        sstp_probe_timeout=float(_env_value(env, "SSTP_PROBE_TIMEOUT", "6")),
        check_samples=min(5, max(1, int(_env_value(env, "CHECK_SAMPLES", "2")))),
        purity_check=_parse_bool(_env_value(env, "PURITY_CHECK", "1"), True),
        purity_timeout=float(_env_value(env, "PURITY_TIMEOUT", "10")),
        purity_max_new=max(0, int(_env_value(env, "PURITY_MAX_NEW", "80"))),
        node_blacklist_fails=max(0, int(_env_value(env, "NODE_BLACKLIST_FAILS", "4"))),
        blacklist_skip_hours=max(0.0, float(_env_value(env, "BLACKLIST_SKIP_HOURS", "24"))),
        stats_ttl_days=max(1, int(_env_value(env, "STATS_TTL_DAYS", "7"))),
        stability_window_hours=max(24, min(168, int(_env_value(env, "STABILITY_WINDOW_HOURS", "72")))),
        min_speed_mbps=max(0.0, float(_env_value(env, "MIN_SPEED_MBPS", "15"))),
        max_worker_latency_ms=max(0, int(_env_value(env, "MAX_WORKER_LATENCY_MS", "5600"))),
        max_jitter_ms=max(0, int(_env_value(env, "MAX_JITTER_MS", "1200"))),
        max_sessions=max(0, int(_env_value(env, "MAX_SESSIONS", "80"))),
        min_uptime_minutes=max(0, int(_env_value(env, "MIN_UPTIME_MINUTES", "30"))),
        max_fraud_score=max(0, int(_env_value(env, "MAX_FRAUD_SCORE", "45"))),
        max_nodes_per_country=max(0, int(_env_value(env, "MAX_NODES_PER_COUNTRY", "10"))),
        max_total_nodes=max(0, int(_env_value(env, "MAX_TOTAL_NODES", "60"))),
        lite_total_nodes=max(1, int(_env_value(env, "LITE_TOTAL_NODES", "30"))),
        history_max_keep=max(0, int(_env_value(env, "HISTORY_MAX_KEEP", "60"))),
        residential_only=residential_only,
        prefer_countries=prefer_countries,
        ipinfo_token=_env_value(env, "IPINFO_TOKEN"),
        ipapi_is_key=_env_value(env, "IPAPI_IS_KEY"),
        ip_api_rpm=max(1.0, min(45.0, float(_env_value(env, "IP_API_RPM", "30")))),
        rdns_timeout=max(0.3, min(5.0, float(_env_value(env, "RDNS_TIMEOUT", "1.5")))),
        local_cf_ips=split_list(_env_value(env, "LOCAL_CF_IPS")),
        local_cf_csv=_env_value(env, "LOCAL_CF_CSV"),
        local_cf_ips_url=_env_value(env, "LOCAL_CF_IPS_URL"),
        local_cf_max_loss=max(0.0, min(1.0, float(_env_value(env, "LOCAL_CF_MAX_LOSS", "0.10")))),
        optimal_apis=optimal_apis,
        optimal_api_timeout=float(_env_value(env, "OPTIMAL_API_TIMEOUT", "12")),
        edge_probe=_parse_bool(_env_value(env, "EDGE_PROBE", "1"), True),
        edge_probe_timeout=float(_env_value(env, "EDGE_PROBE_TIMEOUT", "3")),
        edge_max_latency_ms=max(50, int(_env_value(env, "EDGE_MAX_LATENCY_MS", "450"))),
        max_edge_hosts=max(1, int(_env_value(env, "MAX_EDGE_HOSTS", "12"))),
        edge_hosts=edge_hosts,
        edge_hosts_extra=split_list(_env_value(env, "EDGE_HOSTS_EXTRA")),
        edge_ports=_parse_ports(_env_value(env, "EDGE_PORTS", "443")),
        hosts_entry=_env_value(env, "HOSTS_ENTRY"),
        edt_domain=_env_value(env, "EDT_DOMAIN"),
        edt_uuid=_env_value(env, "EDT_UUID"),
        edt_ws_path=_env_value(env, "EDT_WS_PATH", "/") or "/",
        custom_direct_domains=split_list(_env_value(env, "CUSTOM_DIRECT_DOMAINS")),
        static_landing=_env_value(env, "STATIC_LANDING"),
        static_landing_type=_env_value(env, "STATIC_LANDING_TYPE", "socks5").lower() or "socks5",
        static_landing_name=_env_value(env, "STATIC_LANDING_NAME", "🔗 固定落地") or "🔗 固定落地",
        static_landing_user=_env_value(env, "STATIC_LANDING_USER"),
        static_landing_password=_env_value(env, "STATIC_LANDING_PASSWORD"),
        static_landing_cipher=_env_value(env, "STATIC_LANDING_CIPHER", "aes-256-gcm") or "aes-256-gcm",
        enable_vpntaiwan=_parse_bool(_env_value(env, "ENABLE_VPNTAIWAN", "0"), False),
        vpntaiwan_readme_url=_env_value(
            env,
            "VPNTAIWAN_README_URL",
            "https://raw.githubusercontent.com/vpntaiwan/vpntaiwan.github.io/main/README.md",
        ),
        vpntaiwan_base_url=_env_value(env, "VPNTAIWAN_BASE_URL", "https://vpntaiwan.github.io").rstrip("/"),
        vpntaiwan_fetch_interval_hours=max(0.0, min(48.0, float(_env_value(env, "VPNTAIWAN_FETCH_INTERVAL_HOURS", "6")))),
        vpntaiwan_timeout=max(3.0, float(_env_value(env, "VPNTAIWAN_TIMEOUT", "15"))),
        vpntaiwan_max_bytes=max(65536, int(_env_value(env, "VPNTAIWAN_MAX_BYTES", str(2 * 1024 * 1024)))),
        vpntaiwan_max_fails=max(1, int(_env_value(env, "VPNTAIWAN_MAX_FAILS", "3"))),
        vpntaiwan_countries=vpntaiwan_countries,
        extra_bad_asns=frozenset(extra_bad_asns_set),
        enable_asia_proxies=_parse_bool(_env_value(env, "ENABLE_ASIA_PROXIES", "0"), False),
        asia_proxies_countries=asia_proxies_countries,
        asia_proxies_max_per_country=max(1, min(10, int(_env_value(env, "ASIA_PROXIES_MAX_PER_COUNTRY", "3")))),
        asia_proxies_max_check=max(1, min(120, int(_env_value(env, "ASIA_PROXIES_MAX_CHECK", "40")))),
        asia_proxies_max_fails=max(1, int(_env_value(env, "ASIA_PROXIES_MAX_FAILS", "3"))),
        asia_proxies_timeout=max(3.0, float(_env_value(env, "ASIA_PROXIES_TIMEOUT", "15"))),
        asia_proxies_max_bytes=max(131072, int(_env_value(env, "ASIA_PROXIES_MAX_BYTES", str(4 * 1024 * 1024)))),
        proxifly_base_url=_env_value(
            env,
            "PROXIFLY_BASE_URL",
            "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries",
        ).rstrip("/"),
        monosans_url=_env_value(
            env,
            "MONOSANS_URL",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
        ),
        enable_resi_pool=_parse_bool(_env_value(env, "ENABLE_RESI_POOL", "0"), False),
        enable_proxifly=_parse_bool(_env_value(env, "ENABLE_PROXIFLY", "1"), True),
        enable_monosans=_parse_bool(_env_value(env, "ENABLE_MONOSANS", "1"), True),
        enable_proxyscrape=_parse_bool(_env_value(env, "ENABLE_PROXYSCRAPE", "1"), True),
        enable_trio666=_parse_bool(_env_value(env, "ENABLE_TRIO666", "0"), False),
        enable_dpangestuw=_parse_bool(_env_value(env, "ENABLE_DPANGESTUW", "0"), False),
        enable_gfpcom=_parse_bool(_env_value(env, "ENABLE_GFPCOM", "0"), False),
        enable_proxmint=_parse_bool(_env_value(env, "ENABLE_PROXMINT", "1"), True),
        pool_countries=pool_countries,
        resi_pool_countries=pool_countries,
        pool_sample_cap=max(50, int(_env_value(env, "POOL_SAMPLE_CAP", "700"))),
        pool_max_fraud=max(0, min(100, int(_env_value(env, "POOL_MAX_FRAUD", "30")))),
        pool_sticky=_parse_bool(_env_value(env, "POOL_STICKY", "1"), True),
        pool_drop_fails=pool_drop_fails,
        pool_country_fill=pool_country_fill,
        pool_fill_per_country=max(1, min(10, int(_env_value(env, "POOL_FILL_PER_COUNTRY", "1")))),
        resi_pool_max_per_country=max(1, min(20, int(_env_value(env, "RESI_POOL_MAX_PER_COUNTRY", "3")))),
        resi_pool_max_total=max(1, min(200, int(_env_value(env, "RESI_POOL_MAX_TOTAL", "40")))),
        resi_pool_source_timeout=max(5.0, float(_env_value(env, "RESI_POOL_SOURCE_TIMEOUT", "60"))),
        resi_pool_tcp_timeout=max(1.0, float(_env_value(env, "RESI_POOL_TCP_TIMEOUT", "4"))),
        resi_pool_tcp_concurrency=max(10, min(1000, int(_env_value(env, "RESI_POOL_TCP_CONCURRENCY", "500")))),
        resi_pool_exit_timeout=max(30.0, float(_env_value(env, "RESI_POOL_EXIT_TIMEOUT", "30"))),
        resi_pool_exit_concurrency=max(1, min(60, int(_env_value(env, "RESI_POOL_EXIT_CONCURRENCY", "50")))),
        resi_pool_min_confirm_gap_sec=max(0, int(_env_value(env, "RESI_POOL_MIN_CONFIRM_GAP_SEC", "600"))),
        site_check=_parse_bool(_env_value(env, "SITE_CHECK", "0"), False),
        site_check_timeout=max(5.0, float(_env_value(env, "SITE_CHECK_TIMEOUT", "20"))),
        ipdeny_cache_dir=_env_value(env, "IPDENY_CACHE_DIR"),
        github_token=_env_value(env, "GITHUB_TOKEN"),
        enable_direct_nodes=_parse_bool(_env_value(env, "ENABLE_DIRECT_NODES", "0"), False),
        enable_direct_zmxoo=_parse_bool(_env_value(env, "ENABLE_DIRECT_ZMXOO", "1"), True),
        enable_direct_vpntaiwan=_parse_bool(_env_value(env, "ENABLE_DIRECT_VPNTAIWAN", "1"), True),
        enable_direct_nirevil=_parse_bool(_env_value(env, "ENABLE_DIRECT_NIREVIL", "1"), True),
        enable_direct_ermaozi=_parse_bool(_env_value(env, "ENABLE_DIRECT_ERMAOZI", "1"), True),
        enable_direct_4n0nymou3=_parse_bool(_env_value(env, "ENABLE_DIRECT_4N0NYMOU3", "1"), True),
        enable_direct_roosterkid=_parse_bool(_env_value(env, "ENABLE_DIRECT_ROOSTERKID", "1"), True),
        enable_direct_solispirit=_parse_bool(_env_value(env, "ENABLE_DIRECT_SOLISPIRIT", "0"), False),
        enable_direct_au1rxx=_parse_bool(_env_value(env, "ENABLE_DIRECT_AU1RXX", "1"), True),
        direct_au1rxx_gap_countries=direct_au1rxx_gap_countries,
        direct_sample_cap=max(20, int(_env_value(env, "DIRECT_SAMPLE_CAP", "350"))),
        direct_solispirit_per_country=max(1, min(50, int(_env_value(env, "DIRECT_SOLISPIRIT_PER_COUNTRY", "12")))),
        direct_residential_only=direct_residential_only,
        direct_fill_mode=direct_fill_mode,
        mihomo_version=_env_value(env, "MIHOMO_VERSION", "v1.19.34") or "v1.19.34",
        mihomo_bin=_env_value(env, "MIHOMO_BIN"),
        direct_concurrency=max(1, min(80, int(_env_value(env, "DIRECT_CONCURRENCY", "40")))),
        direct_timeout=max(5.0, float(_env_value(env, "DIRECT_TIMEOUT", "25"))),
        direct_zmxoo_url=_env_value(env, "DIRECT_ZMXOO_URL", "https://tian.zmxoo.xyz/linkapi"),
        direct_min_confirm_gap_sec=max(0, int(_env_value(env, "DIRECT_MIN_CONFIRM_GAP_SEC", "600"))),
        direct_sub_b64=_parse_bool(_env_value(env, "DIRECT_SUB_B64", "1"), True),
        previous_direct_url=previous_direct_url,
        enable_sstp_extra=_parse_bool(_env_value(env, "ENABLE_SSTP_EXTRA", "0"), False),
        enable_sstp_kaklaber=_parse_bool(_env_value(env, "ENABLE_SSTP_KAKLABER", "1"), True),
        enable_sstp_f0rc3run=_parse_bool(_env_value(env, "ENABLE_SSTP_F0RC3RUN", "0"), False),
        sstp_extra_source_timeout=max(5.0, float(_env_value(env, "SSTP_EXTRA_SOURCE_TIMEOUT", "30"))),
        sstp_extra_probe_timeout=max(1.0, float(_env_value(env, "SSTP_EXTRA_PROBE_TIMEOUT", "4"))),
        sstp_extra_probe_concurrency=max(1, min(200, int(_env_value(env, "SSTP_EXTRA_PROBE_CONCURRENCY", "80")))),
        sstp_extra_max_check_per_country=max(0, int(_env_value(env, "SSTP_EXTRA_MAX_CHECK_PER_COUNTRY", "12"))),
        secret_key=secret_key,
        site_url=site_url,
        nodes_url=nodes_url,
        previous_data_url=previous_data_url,
        blacklist_url=_env_value(env, "BLACKLIST_URL"),
        blacklist_file=_env_value(env, "BLACKLIST_FILE") or os.path.join(repo_dir, "blacklist.txt"),
    )


def mask_secret(text: str, secret: str) -> str:
    """日志脱敏: 把密钥替换为 ****."""
    if not secret:
        return text
    return text.replace(secret, "****")
