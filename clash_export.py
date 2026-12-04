"""原生轻量 Mihomo (Clash Verge Rev / Clash Party) 订阅直出生成器.

解决痛点:
- 彻底替代第三方 SUBAPI (CM_Online_Full_MultiMode_CF) 生成 1.2MB / 19,848 行内联规则导致的导入卡死
- 彻底替代 100+ 节点 load-balance 导致的 300s 测活风暴与请求随机漂移 IP
- 使用 MetaCubeX 官方 .mrs 二进制规则集 + AWAvenue 去广告 + 微信/国内银行/营业厅四重直连
- 内置防 DNS 泄露分流策略 + store-fake-ip: false + 蜂窝/通用友好的 tun.mtu: 1400
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote, unquote, urlparse

from config import Config


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    return json.dumps(text, ensure_ascii=False)


def _dump_yaml(obj: Any, indent: int = 0) -> list[str]:
    """零第三方依赖的确定性 YAML 序列化器 (支持嵌套 dict/list, 兼容全部 Mihomo 内核)."""
    pad = " " * indent
    lines: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            if any(ch in key_str for ch in (":", "#", "{", "}", "[", "]", ",", "*", "+", " ", "!")):
                key_str = json.dumps(key_str, ensure_ascii=False)
            if isinstance(v, (dict, list)):
                if not v:
                    empty = "{}" if isinstance(v, dict) else "[]"
                    lines.append(f"{pad}{key_str}: {empty}")
                else:
                    lines.append(f"{pad}{key_str}:")
                    lines.extend(_dump_yaml(v, indent + 2))
            else:
                lines.append(f"{pad}{key_str}: {_yaml_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{pad}- {{}}")
                    continue
                first = True
                for k, v in item.items():
                    key_str = str(k)
                    if any(ch in key_str for ch in (":", "#", "{", "}", "[", "]", ",", "*", "+", " ", "!")):
                        key_str = json.dumps(key_str, ensure_ascii=False)
                    prefix = f"{pad}- " if first else f"{pad}  "
                    first = False
                    if isinstance(v, (dict, list)):
                        if not v:
                            empty = "{}" if isinstance(v, dict) else "[]"
                            lines.append(f"{prefix}{key_str}: {empty}")
                        else:
                            lines.append(f"{prefix}{key_str}:")
                            lines.extend(_dump_yaml(v, indent + 4))
                    else:
                        lines.append(f"{prefix}{key_str}: {_yaml_scalar(v)}")
            elif isinstance(item, list):
                lines.append(f"{pad}-")
                lines.extend(_dump_yaml(item, indent + 2))
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
    else:
        lines.append(f"{pad}{_yaml_scalar(obj)}")
    return lines


def _split_entry(entry: str) -> tuple[str, int]:
    if entry.startswith("[") and "]" in entry:
        host_part, _, port_part = entry.rpartition(":")
        if host_part.endswith("]") and port_part.isdigit():
            return host_part.strip("[]"), int(port_part)
        return entry.strip("[]"), 443
    host, sep, port = entry.rpartition(":")
    if sep and port.isdigit():
        return host, int(port)
    return entry, 443


# 不支持主流 AI (OpenAI/Claude/Gemini/Antigravity) 的受限地区
_AI_UNSUPPORTED = {"CN", "HK", "MO", "RU", "IR", "BY", "KP", "SY", "CU", "VE"}
# 不支持主流国际流媒体 (Netflix/Disney+/YouTube Premium) 的受限地区
_STREAMING_UNSUPPORTED = {"CN", "RU", "IR", "BY", "KP", "SY", "CU"}


def _build_static_landing_proxy(cfg: Config, dialer_proxy: str) -> dict[str, Any] | None:
    """按环境变量解析可选固定落地节点 (使用 Mihomo dialer-proxy 串联在中转节点之后).

    支持格式:
      - URI: socks5://[user:pass@]host:port / http://[user:pass@]host:port / ss://cipher:pass@host:port / trojan://pass@host:port
      - 简写: host:port (配合 STATIC_LANDING_TYPE / STATIC_LANDING_USER / STATIC_LANDING_PASSWORD / STATIC_LANDING_CIPHER)
    未设置 STATIC_LANDING 时返回 None (不改动原有节点与分组).
    """
    raw = (cfg.static_landing or "").strip()
    if not raw:
        return None

    scheme = (cfg.static_landing_type or "socks5").strip().lower()
    user = cfg.static_landing_user or ""
    password = cfg.static_landing_password or ""
    cipher = cfg.static_landing_cipher or "aes-256-gcm"

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme:
            scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme in ("https", "trojan") else 1080 if scheme == "socks5" else 8080)
        if parsed.username is not None:
            if scheme == "ss":
                cipher = unquote(parsed.username)
            elif scheme == "trojan" and parsed.password is None:
                password = unquote(parsed.username)
            else:
                user = unquote(parsed.username)
        if parsed.password is not None:
            password = unquote(parsed.password)
    else:
        host, port = _split_entry(raw)

    if not host:
        return None

    proxy: dict[str, Any] = {
        "name": cfg.static_landing_name or "🔗 固定落地",
        "server": host,
        "port": int(port),
        "dialer-proxy": dialer_proxy,
    }
    if scheme in ("socks", "socks5"):
        proxy["type"] = "socks5"
        proxy["udp"] = True
        if user:
            proxy["username"] = user
        if password:
            proxy["password"] = password
    elif scheme in ("http", "https"):
        proxy["type"] = "http"
        if scheme == "https":
            proxy["tls"] = True
        if user:
            proxy["username"] = user
        if password:
            proxy["password"] = password
    elif scheme in ("ss", "shadowsocks"):
        proxy["type"] = "ss"
        proxy["cipher"] = cipher
        proxy["password"] = password
        proxy["udp"] = True
    elif scheme == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = password
        proxy["udp"] = True
        proxy["sni"] = host
    else:
        proxy["type"] = scheme
        if user:
            proxy["username"] = user
        if password:
            proxy["password"] = password
    return proxy


def build_clash_config(entries: list[dict[str, Any]], cfg: Config) -> dict[str, Any]:
    """构建精简高性能 Mihomo/Clash 配置字典."""
    proxies: list[dict[str, Any]] = []
    by_region: dict[str, list[str]] = {}
    all_names: list[str] = []
    ai_names: list[str] = []
    streaming_names: list[str] = []

    base_path = cfg.edt_ws_path if cfg.edt_ws_path.startswith("/") else f"/{cfg.edt_ws_path}"
    for item in entries:
        server, port = _split_entry(item["entry"])
        label = item["label"]
        landing_url = item.get("landing_url") or item["sstp"]
        sstp_encoded = quote(landing_url, safe="")
        sep = "&" if "?" in base_path else "?"
        ws_path = f"{base_path}{sep}proxyip={sstp_encoded}" if "proxyip=" not in base_path else base_path
        proxies.append(
            {
                "name": label,
                "type": "vless",
                "server": server,
                "port": port,
                "uuid": cfg.edt_uuid,
                "network": "ws",
                "tls": True,
                "udp": False,
                "servername": cfg.edt_domain,
                "client-fingerprint": "chrome",
                "ws-opts": {
                    "path": ws_path,
                    "headers": {"Host": cfg.edt_domain},
                },
            }
        )
        all_names.append(label)
        code = str(item.get("country_code") or "OTHER").upper()
        by_region.setdefault(code, []).append(label)
        if code not in _AI_UNSUPPORTED:
            ai_names.append(label)
        if code not in _STREAMING_UNSUPPORTED:
            streaming_names.append(label)

    # 按区域组建轻量 url-test (禁止 load-balance 漂移 IP, lazy: true 避免后台风暴!)
    region_groups: list[dict[str, Any]] = []
    region_group_names: list[str] = []
    region_defs = [
        ("🇯🇵 日本优选", ("JP",)),
        ("🇰🇷 韩国优选", ("KR",)),
        ("🇸🇬 新加坡/台湾", ("SG", "TW")),
        ("🇺🇸 美国/北美", ("US", "CA", "MX")),
        ("🇪🇺 欧洲优选", ("GB", "UK", "DE", "FR", "NL", "IT", "CH", "SE", "RO", "LV", "UA")),
        ("🌏 东南亚/澳新", ("TH", "VN", "ID", "MY", "PH", "AU", "NZ", "AE")),
    ]
    for gname, codes in region_defs:
        members: list[str] = []
        for c in codes:
            members.extend(by_region.get(c, []))
        if members:
            region_groups.append(
                {
                    "name": gname,
                    "type": "url-test",
                    "url": "https://cp.cloudflare.com/generate_204",
                    "interval": 600,
                    "tolerance": 80,
                    "lazy": True,
                    "proxies": members,
                }
            )
            region_group_names.append(gname)

    trusted_names = [item["label"] for item in entries if not item.get("public_subscription")]
    trusted_set = set(trusted_names)
    asia_ai_members = [n for c in ("TW", "JP", "SG", "KR") for n in by_region.get(c, []) if n in trusted_set]
    if not asia_ai_members:
        asia_ai_members = [n for c in ("TW", "JP", "SG", "KR") for n in by_region.get(c, [])]
    trusted_ai = [n for n in ai_names if n in trusted_set]
    auto_members = (asia_ai_members or trusted_ai or ai_names or all_names)[:15]
    dns_members = (asia_ai_members or trusted_ai or ai_names or all_names)[:6]
    ai_region_names = [g for g in ("🇺🇸 美国/北美", "🇯🇵 日本优选", "🇰🇷 韩国优选", "🇸🇬 新加坡/台湾", "🇪🇺 欧洲优选", "🌏 东南亚/澳新") if g in region_group_names]

    # 可选: 固定落地链式代理 (本机 -> 🌉 住宅中转 [优先日韩台住宅] -> 🔗 固定落地)
    landing_group_extra: list[dict[str, Any]] = []
    landing_name: str | None = None
    if cfg.static_landing:
        transit_group_name = "🌉 住宅中转"
        pref_resi = [
            item["label"]
            for item in entries
            if str(item.get("country_code") or "").upper() in ("JP", "KR", "TW")
            and (item.get("node") or {}).get("residential") == "residential"
        ]
        transit_members = (pref_resi or asia_ai_members or ai_names or all_names)[:12]
        landing_proxy = _build_static_landing_proxy(cfg, transit_group_name)
        if landing_proxy and transit_members:
            proxies.append(landing_proxy)
            landing_name = str(landing_proxy["name"])
            landing_group_extra.append(
                {
                    "name": transit_group_name,
                    "type": "url-test",
                    "url": "https://cp.cloudflare.com/generate_204",
                    "interval": 600,
                    "tolerance": 80,
                    "lazy": True,
                    "proxies": transit_members,
                }
            )

    main_proxies = ["⚡ 自动优选"] + ([landing_name] if landing_name else []) + region_group_names + ["🎯 全球直连"] + all_names
    ai_proxies = ([landing_name] if landing_name else []) + ai_region_names + ["⚡ 自动优选"] + (ai_names or all_names)[:15]

    proxy_groups: list[dict[str, Any]] = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": main_proxies,
        },
        {
            "name": "⚡ 自动优选",
            "type": "url-test",
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": 600,
            "tolerance": 80,
            "lazy": False,
            "proxies": auto_members,
        },
        {
            "name": "🤖 AI & Antigravity",
            "type": "select",
            "proxies": ai_proxies,
        },
        *landing_group_extra,
        {
            "name": "💻 GitHub & 开发",
            "type": "select",
            "proxies": ["⚡ 自动优选", "🚀 节点选择", "🎯 全球直连"] + region_group_names,
        },
        {
            "name": "🍎 Apple 服务",
            "type": "select",
            "proxies": ["🎯 全球直连", "🚀 节点选择", "⚡ 自动优选"],
        },
        {
            "name": "📺 国际流媒体",
            "type": "select",
            "proxies": ["⚡ 自动优选"] + region_group_names + (streaming_names or all_names)[:20],
        },
        {
            "name": "📱 Telegram & Discord",
            "type": "select",
            "proxies": ["⚡ 自动优选", "🚀 节点选择"] + region_group_names,
        },
        *region_groups,
        {"name": "🎯 全球直连", "type": "select", "proxies": ["DIRECT"]},
        {"name": "🛡️ 广告拦截", "type": "select", "proxies": ["REJECT", "DIRECT"]},
        {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["🚀 节点选择", "🎯 全球直连"]},
        {
            "name": "🛰️ DNS-海外通道",
            "type": "fallback",
            "hidden": True,
            "url": "https://www.gstatic.com/generate_204",
            "expected-status": 204,
            "interval": 300,
            "timeout": 4000,
            "lazy": False,
            "proxies": dns_members,
        },
    ]

    mcx = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"
    vpsd = "https://cdn.jsdelivr.net/gh/VPSDance/ai-proxy-rules@main/rules/clash"

    def mrs_d(u: str, p: str) -> dict[str, Any]:
        return {"type": "http", "behavior": "domain", "format": "mrs", "interval": 86400, "url": u, "path": p}

    def mrs_i(u: str, p: str) -> dict[str, Any]:
        return {"type": "http", "behavior": "ipcidr", "format": "mrs", "interval": 86400, "url": u, "path": p}

    def yml_c(u: str, p: str) -> dict[str, Any]:
        return {"type": "http", "behavior": "classical", "format": "yaml", "interval": 86400, "url": u, "path": p}

    rule_providers = {
        "geosite_private": mrs_d(f"{mcx}/geosite/private.mrs", "./ruleset/geosite_private.mrs"),
        "geoip_private": mrs_i(f"{mcx}/geoip/private.mrs", "./ruleset/geoip_private.mrs"),
        "wechat_rules": yml_c(
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/WeChat/WeChat.yaml",
            "./ruleset/wechat_rules.yaml",
        ),
        "loyalsoldier_apps": yml_c(
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/applications.txt",
            "./ruleset/loyalsoldier_apps.yaml",
        ),
        "geosite_tencent": mrs_d(f"{mcx}/geosite/tencent.mrs", "./ruleset/geosite_tencent.mrs"),
        "geosite_alibaba": mrs_d(f"{mcx}/geosite/alibaba.mrs", "./ruleset/geosite_alibaba.mrs"),
        "geosite_bytedance": mrs_d(f"{mcx}/geosite/bytedance.mrs", "./ruleset/geosite_bytedance.mrs"),
        "geosite_bilibili": mrs_d(f"{mcx}/geosite/bilibili.mrs", "./ruleset/geosite_bilibili.mrs"),
        "geosite_apple_cn": mrs_d(f"{mcx}/geosite/apple-cn.mrs", "./ruleset/geosite_apple_cn.mrs"),
        "geosite_microsoft_cn": mrs_d(f"{mcx}/geosite/microsoft@cn.mrs", "./ruleset/geosite_microsoft_cn.mrs"),
        "geosite_cn": mrs_d(f"{mcx}/geosite/cn.mrs", "./ruleset/geosite_cn.mrs"),
        "geoip_cn": mrs_i(f"{mcx}/geoip/cn.mrs", "./ruleset/geoip_cn.mrs"),
        "awavenue_ads": mrs_d(
            "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.mrs",
            "./ruleset/awavenue_ads.mrs",
        ),
        "geosite_ai_noncn": mrs_d(f"{mcx}/geosite/category-ai-!cn.mrs", "./ruleset/geosite_ai_noncn.mrs"),
        "ai_vpsdance_global": yml_c(f"{vpsd}/global.yaml", "./ruleset/ai_vpsdance_global.yaml"),
        "geosite_github": mrs_d(f"{mcx}/geosite/github.mrs", "./ruleset/geosite_github.mrs"),
        "geosite_youtube": mrs_d(f"{mcx}/geosite/youtube.mrs", "./ruleset/geosite_youtube.mrs"),
        "geosite_netflix": mrs_d(f"{mcx}/geosite/netflix.mrs", "./ruleset/geosite_netflix.mrs"),
        "geosite_telegram": mrs_d(f"{mcx}/geosite/telegram.mrs", "./ruleset/geosite_telegram.mrs"),
        "geoip_telegram": mrs_i(f"{mcx}/geoip/telegram.mrs", "./ruleset/geoip_telegram.mrs"),
        "geosite_discord": mrs_d(f"{mcx}/geosite/discord.mrs", "./ruleset/geosite_discord.mrs"),
        "geosite_google": mrs_d(f"{mcx}/geosite/google.mrs", "./ruleset/geosite_google.mrs"),
        "geosite_apple": mrs_d(f"{mcx}/geosite/apple.mrs", "./ruleset/geosite_apple.mrs"),
        "geosite_gfw": mrs_d(f"{mcx}/geosite/gfw.mrs", "./ruleset/geosite_gfw.mrs"),
        "geosite_noncn": mrs_d(f"{mcx}/geosite/geolocation-!cn.mrs", "./ruleset/geosite_noncn.mrs"),
    }

    cn_doh = ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"]
    overseas_doh = [
        "https://1.1.1.1/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
        "https://1.0.0.1/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
        "https://dns.google/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
    ]

    bank_carrier = [
        "10086.cn", "chinamobile.com", "10010.com", "chinaunicom.cn", "189.cn",
        "chinatelecom.com.cn", "95516.com", "unionpay.com", "icbc.com.cn", "ccb.com",
        "abchina.com", "boc.cn", "bankcomm.com", "cmbchina.com", "psbc.com", "pingan.com",
    ]
    wechat_domains = [
        "weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "servicewechat.com",
        "qpic.cn", "qlogo.cn", "tenpay.com", "cdn-go.cn", "smtcdns.com", "smtcdns.net",
    ]

    custom_direct = [d.lstrip("*.") for d in cfg.custom_direct_domains if d.strip()]
    fake_ip_filter = [
        "+.lan", "+.local", "+.localdomain", "+.home.arpa",
        *[f"+.{d}" for d in custom_direct],
        *[f"+.{d}" for d in wechat_domains],
        "+.qq.com", "+.gtimg.com", "+.alipay.com", "+.taobao.com", "+.tmall.com",
        "+.jd.com", "+.douyin.com", "+.feishu.cn", "+.dingtalk.com", "+.bilibili.com",
        *[f"+.{d}" for d in bank_carrier],
        "localhost.ptlogin2.qq.com", "localhost.work.weixin.qq.com",
        "time.*.com", "ntp.*.com", "+.ntp.org.cn",
        "dns.msftncsi.com", "+.msftconnecttest.com", "captive.apple.com",
    ]

    ns_policy: dict[str, Any] = {
        "rule-set:geosite_private,geosite_tencent,geosite_alibaba,geosite_bytedance,geosite_bilibili,geosite_apple_cn,geosite_microsoft_cn,geosite_cn": cn_doh,
    }
    for d in custom_direct + wechat_domains + bank_carrier:
        ns_policy[f"+.{d}"] = cn_doh

    rules = [
        *[f"DOMAIN-SUFFIX,{d},🎯 全球直连" for d in custom_direct],
        "RULE-SET,geosite_private,🎯 全球直连",
        "RULE-SET,geoip_private,🎯 全球直连,no-resolve",
        "PROCESS-NAME,WeChat,🎯 全球直连",
        "PROCESS-NAME,WeChat.exe,🎯 全球直连",
        "PROCESS-NAME,WeChatAppEx,🎯 全球直连",
        "PROCESS-NAME,WeCom,🎯 全球直连",
        "PROCESS-NAME,QQ,🎯 全球直连",
        "PROCESS-NAME,DingTalk,🎯 全球直连",
        "PROCESS-NAME,Feishu,🎯 全球直连",
        *[f"DOMAIN-SUFFIX,{d},🎯 全球直连" for d in wechat_domains],
        "RULE-SET,wechat_rules,🎯 全球直连",
        "RULE-SET,geosite_tencent,🎯 全球直连",
        "RULE-SET,loyalsoldier_apps,🎯 全球直连",
        *[f"DOMAIN-SUFFIX,{d},🎯 全球直连" for d in bank_carrier],
        "RULE-SET,awavenue_ads,🛡️ 广告拦截",
        "DOMAIN-KEYWORD,antigravity,🤖 AI & Antigravity",
        "DOMAIN-SUFFIX,antigravity.google,🤖 AI & Antigravity",
        "DOMAIN,cloudcode-pa.googleapis.com,🤖 AI & Antigravity",
        "DOMAIN,daily-cloudcode-pa.googleapis.com,🤖 AI & Antigravity",
        "DOMAIN,generativelanguage.googleapis.com,🤖 AI & Antigravity",
        "DOMAIN,aistudio.google.com,🤖 AI & Antigravity",
        "RULE-SET,geosite_ai_noncn,🤖 AI & Antigravity",
        "RULE-SET,ai_vpsdance_global,🤖 AI & Antigravity",
        "RULE-SET,geosite_alibaba,🎯 全球直连",
        "RULE-SET,geosite_bytedance,🎯 全球直连",
        "RULE-SET,geosite_bilibili,🎯 全球直连",
        "RULE-SET,geosite_apple_cn,🍎 Apple 服务",
        "RULE-SET,geosite_microsoft_cn,🎯 全球直连",
        "RULE-SET,geosite_github,💻 GitHub & 开发",
        "RULE-SET,geosite_youtube,📺 国际流媒体",
        "RULE-SET,geosite_netflix,📺 国际流媒体",
        "RULE-SET,geosite_telegram,📱 Telegram & Discord",
        "RULE-SET,geoip_telegram,📱 Telegram & Discord,no-resolve",
        "RULE-SET,geosite_discord,📱 Telegram & Discord",
        "RULE-SET,geosite_google,🚀 节点选择",
        "RULE-SET,geosite_apple,🍎 Apple 服务",
        "RULE-SET,geosite_gfw,🚀 节点选择",
        "RULE-SET,geosite_noncn,🚀 节点选择",
        "RULE-SET,geosite_cn,🎯 全球直连",
        "RULE-SET,geoip_cn,🎯 全球直连",
        "MATCH,🐟 漏网之鱼",
    ]

    return {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "keep-alive-interval": 15,
        "profile": {"store-selected": True, "store-fake-ip": False},
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "force-dns-mapping": True,
            "override-destination": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": ["Mijia Cloud", "+.push.apple.com", *[f"+.{d}" for d in wechat_domains + custom_direct]],
        },
        "tun": {
            "enable": True,
            "stack": "mixed",
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
            "route-exclude-address": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
            "mtu": 1400,
        },
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "blacklist",
            "respect-rules": True,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": cn_doh,
            "direct-nameserver": cn_doh,
            "direct-nameserver-follow-policy": False,
            "nameserver": overseas_doh,
            "nameserver-policy": ns_policy,
            "fake-ip-filter": fake_ip_filter,
        },
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": rule_providers,
        "rules": rules,
    }


def build_clash_yaml(entries: list[dict[str, Any]], cfg: Config) -> str:
    """序列化为可直接被 Clash Verge Rev / Clash Party 导入的轻量 YAML 文本."""
    header = [
        "# Generated by get-gate-pro (Mihomo / Clash Verge Rev / Clash Party)",
        "# Lightweight .mrs binary rules + zero load-balance storm + anti-DNS-leak + WeChat/Bank direct",
    ]
    body = _dump_yaml(build_clash_config(entries, cfg))
    return "\n".join(header + body) + "\n"
