"""get-gate-pro 核心筛选、评分、CF 入口校验与轻量 Mihomo 导出单元测试."""

from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
import tempfile
from urllib.parse import unquote

import checker
import clash_export
import config
import direct
import edge
import output
import purity
import sources
from sources import asia_proxies, proxy_pool, sstp_extra, vpntaiwan
import state


def _make_ovpn_b64(port: int = 443, proto: str = "tcp") -> str:
    txt = f"client\nproto {proto}\nremote 1.2.3.4 {port}\n"
    return base64.b64encode(txt.encode()).decode()


def test_parse_csv_and_prefilter_drops_slow_and_overloaded():
    ovpn = _make_ovpn_b64(443, "tcp")
    csv_text = "\n".join(
        [
            "*vpn_servers",
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
            f"vpn100001,1.1.1.1,500000,20,120000000,Japan,JP,10,7200000,100,1000,2weeks,op,,{ovpn}",
            f"vpn100002,1.1.1.2,400000,20,2000000,Japan,JP,5,7200000,100,1000,2weeks,op,,{ovpn}",
            f"vpn100003,1.1.1.3,400000,20,90000000,Korea,KR,120,7200000,100,1000,2weeks,op,,{ovpn}",
            f"vpn100004,1.1.1.4,400000,20,90000000,Korea,KR,5,300000,100,1000,2weeks,op,,{ovpn}",
        ]
    )
    rows = sources.parse_csv(csv_text)
    assert len(rows) == 4
    nodes = sources.to_sstp_nodes(rows)
    assert len(nodes) == 4
    assert nodes[0]["speed_mbps"] == 120.0
    assert nodes[0]["uptime_min"] == 120

    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    kept, dropped = sources.prefilter_and_rank_candidates(nodes, cfg)
    assert [n["host"] for n in kept] == ["vpn100001.opengw.net"]
    assert dropped == {"low_speed": 1, "overloaded": 1, "short_uptime": 1}


def test_cloudflare_ip_validation_rejects_akamai_and_private():
    assert edge.is_cloudflare_ip("104.17.149.220") is True
    assert edge.is_cloudflare_ip("172.64.229.150") is True
    assert edge.is_cloudflare_ip("162.159.138.32") is True
    assert edge.is_cloudflare_ip("23.62.20.87") is False       # Akamai (old securecircle.com bug)
    assert edge.is_cloudflare_ip("195.85.59.10") is False      # Non-CF
    assert edge.is_cloudflare_ip("192.168.1.1") is False       # Private
    assert edge.normalize_endpoint("23.62.20.87:443") is None
    assert edge.normalize_endpoint("104.17.149.220:443") == "104.17.149.220:443"


def test_apply_probe_never_overwrites_worker_rtt_or_rescues_by_default():
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "latency_ms": 420, "worker_latency_ms": 420, "probe_latency_ms": 40},
        {"host": "b.opengw.net", "port": 443, "success": False, "latency_ms": None, "probe_latency_ms": 50},
    ]
    rescued = checker.apply_probe_results(results, cfg)
    assert rescued == 0
    assert results[0]["latency_ms"] == 420   # Must keep real Worker RTT!
    assert results[1]["success"] is False    # Must NOT resurrect dead zombie node!


def test_filter_usable_results_drops_slow_and_high_jitter():
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    results = [
        {"host": "good.opengw.net", "port": 443, "success": True, "worker_latency_ms": 4800, "jitter_ms": 200, "exit": {"ip": "1.2.3.4"}},
        {"host": "slow.opengw.net", "port": 443, "success": True, "worker_latency_ms": 6200, "jitter_ms": 200, "exit": {"ip": "1.2.3.5"}},
        {"host": "flappy.opengw.net", "port": 443, "success": True, "worker_latency_ms": 3500, "jitter_ms": 1600, "exit": {"ip": "1.2.3.6"}},
        {"host": "noip.opengw.net", "port": 443, "success": True, "worker_latency_ms": 300, "jitter_ms": 20, "exit": None},
    ]
    dropped = checker.filter_usable_results(results, {}, cfg)
    assert dropped == {"high_latency": 1, "high_jitter": 1, "no_exit_ip": 1}
    assert [r["host"] for r in results if r["success"]] == ["good.opengw.net"]


def test_original_fq_rules_and_sorting():
    clean_res_fast = {
        "host": "clean-fast.opengw.net", "port": 443, "residential": "residential",
        "country_code": "JP", "country": "Japan",
        "worker_latency_ms": 3000, "latency_ms": 3000, "jitter_ms": 100,
        "purity": {"purity": 100, "scamalytics": 0},
    }
    clean_res_slow = {
        "host": "clean-slow.opengw.net", "port": 443, "residential": "residential",
        "country_code": "JP", "country": "Japan",
        "worker_latency_ms": 5400, "latency_ms": 5400, "jitter_ms": 120,
        "purity": {"purity": 100, "scamalytics": 0},
    }
    clean_dc = {
        "host": "dc.opengw.net", "port": 443, "residential": "datacenter",
        "country_code": "JP", "country": "Japan",
        "worker_latency_ms": 2200, "latency_ms": 2200, "jitter_ms": 80,
        "purity": {"purity": 100, "scamalytics": 0},
    }
    higher_fraud = {
        "host": "dirty.opengw.net", "port": 443, "residential": "residential",
        "country_code": "JP", "country": "Japan",
        "worker_latency_ms": 1500, "latency_ms": 1500, "jitter_ms": 50,
        "purity": {"purity": 85, "scamalytics": 15},
    }
    for n in (clean_res_fast, clean_res_slow, clean_dc, higher_fraud):
        n["quality_100"] = purity.quality_score_100(n)
        n["quality"] = purity.quality_score(n)
    # 0 欺诈低延迟住宅应获 Q10, 高延迟住宅 Q9, 机房更低
    assert clean_res_fast["quality"] == 10
    assert clean_res_slow["quality"] == 9
    assert clean_dc["quality"] < clean_res_slow["quality"]
    # 01 编号排序规则: 欺诈分 F 升序 -> 综合分 Q 降序 -> 解锁能力(住宅优先) -> 延迟升序
    ordered = sorted([higher_fraud, clean_dc, clean_res_slow, clean_res_fast], key=output._node_sort_key)
    assert [n["host"] for n in ordered] == [
        "clean-fast.opengw.net",
        "clean-slow.opengw.net",
        "dc.opengw.net",
        "dirty.opengw.net",
    ]
    # 原仓库命名顺序: 国家-类型-序号-F<欺诈>-Q<综合>
    entries = output.format_node_entries([clean_res_slow, clean_res_fast], ["104.17.149.220:443"])
    assert entries[0]["label"] == "日本-住宅-01-F0-Q10"
    assert entries[1]["label"] == "日本-住宅-02-F0-Q9"


def test_curation_caps_nodes_and_exports_valid_clash_yaml():
    cfg = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "EDT_DOMAIN": "edge.example.com",
            "EDT_UUID": "11111111-2222-3333-4444-555555555555",
            "MAX_NODES_PER_COUNTRY": "5",
            "MAX_TOTAL_NODES": "12",
            "LITE_TOTAL_NODES": "6",
        }
    )
    results = []
    for code, cname in [("JP", "Japan"), ("KR", "Korea"), ("US", "United States"), ("RU", "Russia")]:
        for i in range(15):
            results.append(
                {
                    "host": f"vpn{code.lower()}{i:02d}.opengw.net",
                    "port": 443,
                    "country": cname,
                    "country_code": code,
                    "success": True,
                    "residential": "residential",
                    "speed_mbps": 100.0 - i,
                    "sessions": 5,
                    "uptime_min": 600,
                    "worker_latency_ms": 200 + i * 20,
                    "latency_ms": 200 + i * 20,
                    "jitter_ms": 20,
                    "exit": {"ip": f"10.0.{i}.1"},
                    "purity": {"purity": 95, "scamalytics": 5},
                    "quality_100": 90 - i,
                    "quality": 9,
                }
            )
    data = output.build_outputs(results, 60, 60, "test", cfg)
    assert data["stats"]["success"] == 12
    assert all(g["count"] <= 5 for g in data["countries"].values())
    assert "Russia" in data["countries"]  # 全国家丰富保留

    # 校验不支持 AI/流媒体的国家 (如俄罗斯) 留在总节点选择, 但绝不进入 AI / 流媒体规则组
    entries_check = output.format_node_entries(data["available"], ["104.17.149.220:443"])
    clash_cfg = clash_export.build_clash_config(entries_check, cfg)
    groups_by_name = {g["name"]: g["proxies"] for g in clash_cfg["proxy-groups"]}
    assert any("俄罗斯" in p for p in groups_by_name["🚀 节点选择"])
    assert not any("俄罗斯" in p for p in groups_by_name["🤖 AI & Antigravity"])
    assert not any("俄罗斯" in p for p in groups_by_name["📺 国际流媒体"])

    with tempfile.TemporaryDirectory() as tmp:
        cfg_tmp = config.load_config(
            env={
                "CHECK_WORKER": "https://w.example/check?sstp=",
                "PUBLIC_DIR": tmp,
                "EDT_DOMAIN": "edge.example.com",
                "EDT_UUID": "11111111-2222-3333-4444-555555555555",
                "MAX_NODES_PER_COUNTRY": "5",
                "MAX_TOTAL_NODES": "12",
                "LITE_TOTAL_NODES": "6",
            }
        )
        paths = output.write_outputs(cfg_tmp, data, ["cf.090227.xyz:443", "spring.io:443"])
        names = {os.path.basename(p) for p in paths}
        assert {"data.json", "index.html", "nodes.txt", "nodes-lite.txt", "clash.yaml"} <= names
        lite_lines = [l for l in open(os.path.join(tmp, "nodes-lite.txt")).read().splitlines() if l.strip()]
        assert len(lite_lines) == 6
        clash_txt = open(os.path.join(tmp, "clash.yaml")).read()
        non_comment = "\n".join(l for l in clash_txt.splitlines() if not l.lstrip().startswith("#"))
        assert "load-balance" not in non_comment
        assert "store-fake-ip: false" in clash_txt
        assert "mtu: 1400" in clash_txt
        assert "WeChat" in clash_txt

        # If mihomo-smart is installed on host, validate clash.yaml natively!
        mihomo = "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo-smart"
        if os.path.exists(mihomo):
            val_dir = os.path.join(tmp, "val")
            os.makedirs(val_dir, exist_ok=True)
            proc = subprocess.run([mihomo, "-t", "-d", val_dir, "-f", os.path.join(tmp, "clash.yaml")], capture_output=True, text=True)
            assert proc.returncode == 0, f"mihomo -t failed: {proc.stdout} {proc.stderr}"


def test_classify_network_asn_rdns_and_multisource_consensus():
    # 台湾 HiNet ASN 3462 与正式 org (Data Communication Business Group) -> residential
    assert checker.classify_network("vpn12345.opengw.net", None, asn=3462) == "residential"
    assert checker.classify_network("vpn12345.opengw.net", None, asn="AS3462") == "residential"
    assert checker.classify_network("vpn12345.opengw.net", "Data Communication Business Group") == "residential"
    assert checker.classify_network("vpn12345.opengw.net", "FarEasTone Telecommunications") == "residential"

    # 黑名单 ASN (Cloudflare / M247 / TANet / WIDE) -> datacenter
    assert checker.classify_network("vpn12345.opengw.net", None, asn=13335) == "datacenter"
    assert checker.classify_network("vpn12345.opengw.net", None, asn="AS9009") == "datacenter"
    assert checker.classify_network("vpn12345.opengw.net", None, asn=1659) == "datacenter"
    assert checker.classify_network("vpn12345.opengw.net", None, asn=2500) == "datacenter"

    # 不再将 vpn12345* 主机名或单源 is_datacenter=False 盲判住宅
    assert checker.classify_network("vpn12345.opengw.net", None) == "unknown"
    assert checker.classify_network("vpn12345.opengw.net", None, is_datacenter=False) == "unknown"
    assert checker.classify_network("vpnv99999.opengw.net", None, is_datacenter=False) == "unknown"

    # public-vpn* 公共节点 -> datacenter
    assert checker.classify_network("public-vpn-108.opengw.net", None) == "datacenter"

    # rDNS 判定: HiNet 动态段 -> residential; 学术研究网 -> datacenter
    assert checker.classify_network("vpn12345.opengw.net", None, rdns="1-2-3-4.dynamic-ip.hinet.net") == "residential"
    assert checker.classify_network("vpn12345.opengw.net", None, rdns="host.rev.sbg.ac.at") == "datacenter"

    # 多源 hosting=True (2+ 源一致) 即使 org 含 KT / ASN 在 RESI_ASNS 也判 datacenter
    assert (
        checker.classify_network(
            "vpn12345.opengw.net",
            "KT Corporation",
            asn=4766,
            flags={
                "ip_api": {"hosting": True, "proxy": False, "org": "KT Corporation"},
                "ipapi_is": {"datacenter": True, "proxy": False, "org": "KT Corporation"},
            },
        )
        == "datacenter"
    )


def test_purity_multisource_synthesis_and_cache_reuse(monkeypatch):
    # 1. 仅 Scamalytics=18 -> fraud=18, purity=82
    only_scam = purity.synthesize_purity(scamalytics=18)
    assert only_scam is not None
    assert only_scam["fraud"] == 18
    assert only_scam["purity"] == 82
    assert only_scam["scamalytics"] == 18

    # 2. Scamalytics 缺失, 但 ip-api 标 hosting=True -> 高欺诈、类型倾向 datacenter, 且能出 Q 分
    no_scam_dc = purity.synthesize_purity(
        scamalytics=None,
        ip_api={"asn": 14061, "org": "DigitalOcean", "isp": "DigitalOcean", "hosting": True, "proxy": False, "mobile": False},
    )
    assert no_scam_dc is not None
    assert no_scam_dc["fraud"] >= 65
    assert no_scam_dc["purity"] <= 35
    assert no_scam_dc["network_type"] == "datacenter"
    node_no_scam = {"residential": "datacenter", "worker_latency_ms": 2000, "purity": no_scam_dc}
    assert purity.quality_score(node_no_scam) is not None

    # 3. 两源冲突: Scamalytics=10 vs 多源 hosting=True (85) -> 0.6*10 + 0.4*85 = 40
    conflict = purity.synthesize_purity(
        scamalytics=10,
        ip_api={"asn": 4766, "org": "KT Corporation", "hosting": True, "proxy": False, "mobile": False},
        ipapi_is={"asn": 4766, "org": "KT Corporation", "datacenter": True, "proxy": False, "vpn": False, "tor": False, "abuser": False},
    )
    assert conflict is not None
    assert conflict["fraud"] == 40
    assert conflict["purity"] == 60
    assert conflict["network_type"] == "datacenter"

    # 4. schema>=2 缓存命中 (含 ip_api/ipapi_is 源摘要) 不再重复请求外部接口
    calls = {"count": 0}

    def _boom(*args, **kwargs):
        calls["count"] += 1
        raise AssertionError("Should not query external source on schema=2 cache hit")

    monkeypatch.setattr(purity, "score_ip", _boom)
    monkeypatch.setattr(purity, "fetch_ip_api_batch", _boom)

    cached_purity = {
        "schema": 2,
        "purity": 90,
        "fraud": 10,
        "scamalytics": None,
        "network_type": "residential",
        "asn": 3462,
        "org": "Data Communication Business Group",
        "rdns": "1-2-3-4.dynamic-ip.hinet.net",
        "sources": {
            "ip_api": {"asn": 3462, "org": "Data Communication Business Group", "hosting": False, "proxy": False},
            "ipapi_is": {"asn": 3462, "org": "Chunghwa Telecom", "datacenter": False, "proxy": False},
        },
    }
    history = [{"host": "tw01.opengw.net", "port": 443, "exit": {"ip": "114.32.1.1"}, "purity": cached_purity}]
    results = [
        {
            "host": "tw01.opengw.net",
            "port": 443,
            "success": True,
            "residential": "unknown",
            "worker_latency_ms": 2200,
            "exit": {"ip": "114.32.1.1"},
        }
    ]
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    annotated = purity.annotate(results, history, cfg)
    assert annotated == 1
    assert calls["count"] == 0
    assert results[0]["residential"] == "residential"
    assert results[0]["quality"] is not None

    # 5. state.fetch_previous_state 接受只有 purity.fraud (无 scamalytics) 的历史节点
    class _FakeResp:
        status_code = 200

        def json(self):
            return {
                "available": [
                    {
                        "host": "tw01.opengw.net",
                        "port": 443,
                        "country": "Taiwan",
                        "country_code": "TW",
                        "exit": {"ip": "114.32.1.1"},
                        "purity": cached_purity,
                        "quality": 9,
                        "quality_100": 92,
                    }
                ],
                "node_stats": {},
            }

    monkeypatch.setattr(state.requests, "get", lambda *a, **kw: _FakeResp())
    prev = state.fetch_previous_state("https://example.invalid/data.json", timeout=5)
    assert len(prev.nodes) == 1
    assert prev.nodes[0]["host"] == "tw01.opengw.net"


def test_residential_only_filters_strictly_without_dc_fallback():
    nodes = [
        {"host": "r1.opengw.net", "port": 443, "country_code": "JP", "residential": "residential", "purity": {"fraud": 10}, "quality": 9, "worker_latency_ms": 3000},
        {"host": "d1.opengw.net", "port": 443, "country_code": "JP", "residential": "datacenter", "purity": {"fraud": 5}, "quality": 7, "worker_latency_ms": 1500},
        {"host": "u1.opengw.net", "port": 443, "country_code": "KR", "residential": "unknown", "purity": {"fraud": 20}, "quality": 7, "worker_latency_ms": 2000},
    ]
    # RESIDENTIAL_ONLY=1 只留 residential
    only_res = output.select_curated_nodes(nodes, max_per_country=10, max_total=20, max_fraud_score=45, residential_only=True)
    assert [n["host"] for n in only_res] == ["r1.opengw.net"]

    # RESIDENTIAL_ONLY=1 且全为机房/未知时必须返回空, 绝不把机房保底塞回来
    dc_only_pool = nodes[1:]
    empty_res = output.select_curated_nodes(dc_only_pool, max_per_country=10, max_total=20, max_fraud_score=45, residential_only=True)
    assert empty_res == []

    # RESIDENTIAL_ONLY=0 保持原有行为 (全部保留)
    normal = output.select_curated_nodes(nodes, max_per_country=10, max_total=20, max_fraud_score=45, residential_only=False)
    assert len(normal) == 3


def test_prefer_countries_protects_tw_from_large_jp_pool():
    pool = []
    # 2 个高质量 TW 节点 + 30 个 JP 节点, 总量上限 12, PREFER_COUNTRIES=TW,JP,KR
    for i in range(2):
        pool.append(
            {
                "host": f"tw{i:02d}.opengw.net",
                "port": 443,
                "country": "Taiwan",
                "country_code": "TW",
                "residential": "residential",
                "purity": {"fraud": 5, "purity": 95},
                "quality": 10,
                "quality_100": 96 - i,
                "worker_latency_ms": 2500 + i * 50,
            }
        )
    for i in range(30):
        pool.append(
            {
                "host": f"jp{i:02d}.opengw.net",
                "port": 443,
                "country": "Japan",
                "country_code": "JP",
                "residential": "residential",
                "purity": {"fraud": 2, "purity": 98},
                "quality": 10,
                "quality_100": 98 - (i % 5),
                "worker_latency_ms": 2200 + i * 20,
            }
        )
    selected = output.select_curated_nodes(
        pool,
        max_per_country=10,
        max_total=12,
        max_fraud_score=45,
        prefer_countries=["TW", "JP", "KR"],
    )
    assert len(selected) == 12
    tw_selected = [n for n in selected if n["country_code"] == "TW"]
    assert len(tw_selected) == 2
    assert selected[0]["country_code"] == "TW"

    # GitHub Actions 未设 vars.PREFER_COUNTRIES 时会注入空串 "", 必须保持默认 TW,JP,KR; 显式 none 才清空
    assert config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=", "PREFER_COUNTRIES": ""}).prefer_countries == ["TW", "JP", "KR"]
    assert config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=", "PREFER_COUNTRIES": "none"}).prefer_countries == []


def test_curated_fraud_cap_uses_combined_fraud_and_legacy_scamalytics():
    pool = [
        # 合计 fraud=60 超上限 45, 即使旧 scamalytics=10 也应被剔除
        {"host": "bad-combined.opengw.net", "port": 443, "country_code": "JP", "residential": "residential", "purity": {"fraud": 60, "scamalytics": 10}, "quality": 6},
        # 仅含旧 scamalytics=12 -> 兼容通过
        {"host": "legacy-ok.opengw.net", "port": 443, "country_code": "JP", "residential": "residential", "purity": {"purity": 88, "scamalytics": 12}, "quality": 9},
        # 新合计 fraud=15 (无 scamalytics) -> 通过
        {"host": "new-ok.opengw.net", "port": 443, "country_code": "KR", "residential": "residential", "purity": {"purity": 85, "fraud": 15, "scamalytics": None}, "quality": 9},
    ]
    selected = output.select_curated_nodes(pool, max_per_country=10, max_total=10, max_fraud_score=45)
    hosts = {n["host"] for n in selected}
    assert hosts == {"legacy-ok.opengw.net", "new-ok.opengw.net"}


def test_clash_export_static_landing_optional_dialer_proxy():
    sample_nodes = [
        {
            "host": "jp01.opengw.net",
            "port": 443,
            "country": "Japan",
            "country_code": "JP",
            "residential": "residential",
            "purity": {"fraud": 5, "purity": 95},
            "quality": 10,
            "worker_latency_ms": 2800,
        },
        {
            "host": "kr01.opengw.net",
            "port": 443,
            "country": "Korea",
            "country_code": "KR",
            "residential": "residential",
            "purity": {"fraud": 8, "purity": 92},
            "quality": 9,
            "worker_latency_ms": 3100,
        },
    ]
    entries = output.format_node_entries(sample_nodes, ["104.17.149.220:443"])

    # 1. 未设 STATIC_LANDING -> 不含 dialer-proxy、不含落地节点、不含中转组
    cfg_plain = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "EDT_DOMAIN": "edge.example.com",
            "EDT_UUID": "11111111-2222-3333-4444-555555555555",
        }
    )
    yaml_plain = clash_export.build_clash_yaml(entries, cfg_plain)
    assert "dialer-proxy" not in yaml_plain
    assert "固定落地" not in yaml_plain
    assert "住宅中转" not in yaml_plain

    # 2. 设置 STATIC_LANDING -> 追加落地节点 + dialer-proxy 指向已有中转组 + 原有 VLESS 节点保留
    cfg_land = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "EDT_DOMAIN": "edge.example.com",
            "EDT_UUID": "11111111-2222-3333-4444-555555555555",
            "STATIC_LANDING": "socks5://demo_user:demo_pass@landing.example.net:1080",
            "STATIC_LANDING_NAME": "🔗 固定美区落地",
        }
    )
    cfg_dict = clash_export.build_clash_config(entries, cfg_land)
    vless_proxies = [p for p in cfg_dict["proxies"] if p["type"] == "vless"]
    landing_proxies = [p for p in cfg_dict["proxies"] if p["name"] == "🔗 固定美区落地"]
    assert len(vless_proxies) == 2
    assert len(landing_proxies) == 1
    assert landing_proxies[0]["type"] == "socks5"
    assert landing_proxies[0]["server"] == "landing.example.net"
    assert landing_proxies[0]["port"] == 1080
    dialer = landing_proxies[0]["dialer-proxy"]
    group_names = {g["name"] for g in cfg_dict["proxy-groups"]}
    assert dialer in group_names
    ai_group = next(g for g in cfg_dict["proxy-groups"] if g["name"] == "🤖 AI & Antigravity")
    assert ai_group["proxies"][0] == "🔗 固定美区落地"

    # 若本机装有 mihomo-smart, 用原生内核验证含 dialer-proxy 的 YAML 零错误
    mihomo = "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo-smart"
    if os.path.exists(mihomo):
        with tempfile.TemporaryDirectory() as tmp:
            yml_path = os.path.join(tmp, "clash_landing.yaml")
            with open(yml_path, "w", encoding="utf-8") as fh:
                fh.write(clash_export.build_clash_yaml(entries, cfg_land))
            proc = subprocess.run([mihomo, "-t", "-d", tmp, "-f", yml_path], capture_output=True, text=True)
            assert proc.returncode == 0, f"mihomo -t failed on static landing YAML: {proc.stdout} {proc.stderr}"


def test_tw_counts_in_build_outputs_and_logs(caplog):
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    results = [
        {"host": "tw1.opengw.net", "port": 443, "country": "Taiwan", "country_code": "TW", "success": True, "residential": "residential", "purity": {"fraud": 8, "purity": 92}, "quality": 9, "worker_latency_ms": 2200},
        {"host": "tw2.opengw.net", "port": 443, "country": "Taiwan", "country_code": "TW", "success": True, "residential": "datacenter", "purity": {"fraud": 20, "purity": 80}, "quality": 7, "worker_latency_ms": 2400},
        {"host": "tw3.opengw.net", "port": 443, "country": "Taiwan", "country_code": "TW", "success": False, "residential": "unknown"},
        {"host": "jp1.opengw.net", "port": 443, "country": "Japan", "country_code": "JP", "success": True, "residential": "residential", "purity": {"fraud": 5, "purity": 95}, "quality": 10, "worker_latency_ms": 2600},
    ]
    with caplog.at_level(logging.INFO):
        data = output.build_outputs(results, 4, 4, "test", cfg, raw_tw_count=3)
    assert data["stats"]["tw_counts"] == {
        "raw": 3,
        "classified": 2,
        "classified_residential": 1,
        "curated": 2,
    }
    assert any("台湾(TW)节点统计" in rec.message for rec in caplog.records)


def test_edge_html_parsing_cfst_csv_cross_voting_and_local_priority(monkeypatch):
    # 1. HTML 表格解析 (如 uouin / wetest / ip.164746) 只提取真 CF IPv4, 跳过 Akamai 与 CF 盾页
    html_table = """
    <html><body><table>
      <tr><td>104.17.221.125</td><td>55ms</td></tr>
      <tr><td>23.62.20.87</td><td>Akamai fake</td></tr>
      <tr><td>162.159.128.34</td><td>62ms</td></tr>
    </table></body></html>
    """
    assert edge.parse_optimal_payload(html_table) == ["104.17.221.125:443", "162.159.128.34:443"]

    cf_challenge = "<html><head><title>Just a moment...</title></head><body>104.17.221.125</body></html>"
    assert edge.parse_optimal_payload(cf_challenge) == []

    # 2. XIU2/CloudflareSpeedTest result.csv 解析 (保留低丢包真 CF IP 且保持实测排序)
    cfst_csv = "\n".join(
        [
            "IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s)",
            "104.18.10.20,4,4,0.00,48.50,38.12",
            "23.62.20.87,4,4,0.00,30.00,50.00",     # 非 CF IP -> 剔除
            "172.64.229.79,4,3,0.25,52.00,25.00",   # 丢包 25% > 10% -> 剔除
            "162.159.153.144,4,4,0.00,55.20,31.40",
        ]
    )
    assert edge.parse_cfst_csv(cfst_csv, max_loss=0.10) == ["104.18.10.20:443", "162.159.153.144:443"]

    # 3. 公共源交叉投票: 被 >=2 个源共同命中的真 CF IP 排在单源之前
    fake_sources = {
        "https://src1.invalid/a": ["104.16.1.1:443", "162.159.128.34:443"],
        "https://src2.invalid/b": ["172.64.1.1:443", "162.159.128.34:443"],
        "https://src3.invalid/c": ["162.159.128.34:443", "104.16.1.1:443"],
    }
    monkeypatch.setattr(edge, "_fetch_one", lambda url, timeout, session: fake_sources[url])
    ranked, votes = edge.fetch_optimal_api_endpoints_with_votes(list(fake_sources.keys()), timeout=5)
    assert ranked[0] == "162.159.128.34:443"
    assert votes["162.159.128.34:443"] == 3
    assert ranked[1] == "104.16.1.1:443"
    assert votes["104.16.1.1:443"] == 2

    # 4. Tier 1 本机实测 LOCAL_CF_IPS 锁定最高优先级, 绝不被海外 Runner 延迟覆盖或重排
    cfg = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "LOCAL_CF_IPS": "172.64.229.79,104.18.10.20",
            "MAX_EDGE_HOSTS": "4",
            "EDGE_PROBE": "1",
        }
    )
    monkeypatch.setattr(
        edge,
        "fetch_optimal_api_endpoints_with_votes",
        lambda apis, timeout: (["162.159.128.34:443", "104.17.221.125:443"], {"162.159.128.34:443": 3}),
    )
    monkeypatch.setattr(edge, "probe_edge_endpoint", lambda ep, timeout: (ep, 12.0))
    pool = edge.build_edge_pool(cfg)
    assert pool[:2] == ["172.64.229.79:443", "104.18.10.20:443"]
    assert len(pool) == 4


def test_rolling_72h_stability_beats_one_off_fast_node():
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    stats: dict = {}
    base_ts = 1_750_000_000

    # 模拟老节点 veteran: 连续 24 小时稳定在线, 延迟稳定在 3200±40ms
    for h in range(24):
        state.update_stats(
            stats,
            [
                {
                    "host": "veteran.opengw.net",
                    "port": 443,
                    "success": True,
                    "worker_latency_ms": 3200 + (h % 2) * 40,
                    "exit": {"ip": "203.0.113.10"},
                }
            ],
            cfg,
            now=base_ts + h * 3600,
        )

    # 模拟新节点 flash: 只在最近 1 小时出现过 1 次, 碰巧更快 (2100ms)
    now_ts = base_ts + 23 * 3600
    state.update_stats(
        stats,
        [
            {
                "host": "flash.opengw.net",
                "port": 443,
                "success": True,
                "worker_latency_ms": 2100,
                "exit": {"ip": "203.0.113.20"},
            }
        ],
        cfg,
        now=now_ts,
    )

    # 模拟抽风节点 flappy: 过去 24h 时断时续 (50% 在线, 延迟剧烈波动 1800-4500ms)
    for h in range(24):
        state.update_stats(
            stats,
            [
                {
                    "host": "flappy.opengw.net",
                    "port": 443,
                    "success": (h % 2 == 0),
                    "worker_latency_ms": 1800 if (h % 4 == 0) else 4500,
                    "exit": {"ip": "203.0.113.30"},
                }
            ],
            cfg,
            now=base_ts + h * 3600,
        )

    s_vet = state.summarize_stability(stats, {"host": "veteran.opengw.net", "port": 443, "exit": {"ip": "203.0.113.10"}}, now=now_ts)
    s_flash = state.summarize_stability(stats, {"host": "flash.opengw.net", "port": 443, "exit": {"ip": "203.0.113.20"}}, now=now_ts)
    s_flap = state.summarize_stability(stats, {"host": "flappy.opengw.net", "port": 443, "exit": {"ip": "203.0.113.30"}}, now=now_ts)

    assert s_vet["uptime_24h"] == 1.0
    assert s_vet["uptime_72h"] == 1.0
    assert s_vet["latency_std_72h"] <= 50
    assert s_flap["uptime_24h"] == 0.5
    assert s_flap["latency_std_72h"] >= 1000
    assert s_vet["stability_score"] > s_flash["stability_score"] + 20
    assert s_flash["stability_score"] > s_flap["stability_score"]

    # 同一出口 IP 换了端口也能继承该 IP 的 24-72h 稳定性窗口
    s_same_ip = state.summarize_stability(stats, {"host": "veteran.opengw.net", "port": 995, "exit": {"ip": "203.0.113.10"}}, now=now_ts)
    assert s_same_ip["samples_72h"] == 24
    assert s_same_ip["stability_score"] == s_vet["stability_score"]

    # 同等 F/Q/住宅条件下: "一直在线" (veteran) 严格排在 "这次最快" (flash) 与 "抽风" (flappy) 前面!
    vet_node = {"host": "veteran.opengw.net", "port": 443, "residential": "residential", "purity": {"fraud": 5}, "quality": 10, "worker_latency_ms": 3200, **s_vet}
    flash_node = {"host": "flash.opengw.net", "port": 443, "residential": "residential", "purity": {"fraud": 5}, "quality": 10, "worker_latency_ms": 2100, **s_flash}
    flap_node = {"host": "flappy.opengw.net", "port": 443, "residential": "residential", "purity": {"fraud": 5}, "quality": 10, "worker_latency_ms": 1800, **s_flap}

    ordered = sorted([flap_node, flash_node, vet_node], key=output._node_sort_key)
    assert [n["host"] for n in ordered] == ["veteran.opengw.net", "flash.opengw.net", "flappy.opengw.net"]


def test_vpntaiwan_protocol_filter_dedupe_and_landing_url():
    readme = """# VPN台湾 更新时间 2026-12-01 10:48:10
- https://vpntaiwan.github.io/uploads/2026/12/0-20261201.yaml
- https://vpntaiwan.github.io/uploads/2026/12/1-20261201.yaml
"""
    urls, ymd = vpntaiwan.parse_readme_yaml_urls(readme)
    assert ymd == "20261201"
    assert urls == [
        "https://vpntaiwan.github.io/uploads/2026/12/0-20261201.yaml",
        "https://vpntaiwan.github.io/uploads/2026/12/1-20261201.yaml",
    ]

    sample_yaml = """
proxies:
  - { name: "🇹🇼TW HiNet Socks5", type: socks5, server: "home.ddns.example", port: 1080, username: "u1", password: "p1" }
  - { name: "🇹🇼TW HiNet Socks5 dup", type: socks5, server: "HOME.DDNS.EXAMPLE", port: 1080, username: "u1", password: "p1" }
  - { name: "TW HTTP", type: http, server: "proxy.tw.example", port: 8080 }
  - { name: "TW HTTPS", type: http, server: "tls.tw.example", port: 443, tls: true, username: "u2", password: "p2" }
  - { name: "TW bad half auth", type: socks5, server: "badauth.example", port: 1080, username: "onlyuser" }
  - { name: "🇹🇼TW HiNet AnyTLS", type: anytls, server: "a54ge.example.xin", port: 443, password: "abc" }
  - { name: "🇹🇼TW VLESS", type: vless, server: "34.80.248.240", port: 443, uuid: "11111111-1111-1111-1111-111111111111" }
  - { name: "TW SS", type: ss, server: "202.50.253.63", port: 19999, password: "xyz" }
  - { name: "TW VMess", type: vmess, server: "vm.example", port: 443, uuid: "22222222-2222-2222-2222-222222222222" }
  - { name: "TW Trojan", type: trojan, server: "tr.example", port: 443, password: "pw" }
  - { name: "TW Hy2", type: hysteria2, server: "hy2.example", port: 443, password: "pw" }
"""
    raw = vpntaiwan.parse_clash_proxies(sample_yaml)
    dialable, skipped, counts = vpntaiwan.dedupe_and_partition_proxies(raw)
    assert counts["raw_total"] == 11
    assert counts["deduped_total"] == 10
    assert counts["dialable"] == 3
    assert counts["skipped_unsupported"] == 6
    assert counts["skipped_invalid_auth"] == 1
    assert [d["link"] for d in dialable] == [
        "socks5://u1:p1@home.ddns.example:1080",
        "http://proxy.tw.example:8080",
        "https://u2:p2@tls.tw.example:443",
    ]
    assert {s["protocol"] for s in skipped} == {"anytls", "vless", "ss", "vmess", "trojan", "hysteria2"}

    # CheckSocks5 Worker URL 构建: socks5/http 映射为 ?socks5= / ?http=, SSTP 保持原样
    assert (
        checker.build_worker_check_url(
            "https://w.example/check?sstp=vpn:vpn@",
            "socks5://u1:p1@home.ddns.example:1080",
            "home.ddns.example",
            1080,
        )
        == "https://w.example/check?socks5=u1%3Ap1%40home.ddns.example%3A1080"
    )
    assert (
        checker.build_worker_check_url(
            "https://w.example/check?sstp=vpn:vpn@",
            "http://proxy.tw.example:8080",
            "proxy.tw.example",
            8080,
        )
        == "https://w.example/check?http=proxy.tw.example%3A8080"
    )
    assert (
        checker.build_worker_check_url(
            "https://w.example/check?sstp=vpn:vpn@",
            "sstp://vpn:vpn@vpn1.opengw.net:443",
            "vpn1.opengw.net",
            443,
        )
        == "https://w.example/check?sstp=vpn:vpn@vpn1.opengw.net%3A443"
    )


def test_vpntaiwan_asn_whitelist_blocks_cloud_and_tracks_skipped_tw(monkeypatch):
    cfg = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "ENABLE_VPNTAIWAN": "1",
            "EXTRA_BAD_ASNS": "99999",
        }
    )
    # 严格白名单: 仅 RESI_ASNS 通过; 云厂商 (Google/Alibaba/GTHost/CF) 与非白名单 ASN 全部拒绝
    assert vpntaiwan.is_residential_whitelist_asn(3462) is True
    assert vpntaiwan.is_residential_whitelist_asn(24158) is True
    assert vpntaiwan.is_residential_whitelist_asn(396982) is False  # Google Cloud
    assert vpntaiwan.is_residential_whitelist_asn(15169) is False   # Google
    assert vpntaiwan.is_residential_whitelist_asn(45102) is False   # Alibaba
    assert vpntaiwan.is_residential_whitelist_asn(30088) is False   # GTHost
    assert vpntaiwan.is_residential_whitelist_asn(13335) is False   # Cloudflare
    assert vpntaiwan.is_residential_whitelist_asn(64512) is False   # 非白名单绝不放行
    assert vpntaiwan.is_residential_whitelist_asn(99999, cfg.extra_bad_asns) is False

    dialable = [
        {"node_id": "n1", "protocol": "socks5", "host": "hinet.tw.example", "port": 1080, "link": "socks5://hinet.tw.example:1080", "labeled_tw": True},
        {"node_id": "n2", "protocol": "http", "host": "gcp.tw.example", "port": 8080, "link": "http://gcp.tw.example:8080", "labeled_tw": True},
        {"node_id": "n3", "protocol": "http", "host": "ali.tw.example", "port": 8080, "link": "http://ali.tw.example:8080", "labeled_tw": True},
        {"node_id": "n4", "protocol": "http", "host": "gthost.tw.example", "port": 8080, "link": "http://gthost.tw.example:8080", "labeled_tw": True},
        {"node_id": "n5", "protocol": "http", "host": "unknown-isp.tw.example", "port": 8080, "link": "http://unknown-isp.tw.example:8080", "labeled_tw": True},
    ]
    skipped = [
        {"node_id": "s1", "protocol": "anytls", "host": "anytls-hinet.example", "port": 443, "labeled_tw": True},
        {"node_id": "s2", "protocol": "vless", "host": "cf.tw.example", "port": 443, "labeled_tw": True},
    ]

    doh_map = {
        "hinet.tw.example": ["114.32.10.1"],
        "gcp.tw.example": ["34.80.248.240"],
        "ali.tw.example": ["47.52.1.1"],
        "gthost.tw.example": ["198.51.100.2"],
        "unknown-isp.tw.example": ["203.0.113.50"],
        "anytls-hinet.example": ["114.32.10.2"],
        "cf.tw.example": ["172.66.0.118"],
    }
    ip_meta = {
        "114.32.10.1": {"asn": 3462, "org": "Data Communication Business Group", "country_code": "TW", "hosting": False},
        "34.80.248.240": {"asn": 396982, "org": "Google LLC", "country_code": "TW", "hosting": True},
        "47.52.1.1": {"asn": 45102, "org": "Alibaba US Technology", "country_code": "TW", "hosting": True},
        "198.51.100.2": {"asn": 30088, "org": "GTHost", "country_code": "TW", "hosting": True},
        "203.0.113.50": {"asn": 64512, "org": "Mystery Small ISP", "country_code": "TW", "hosting": False},
        "114.32.10.2": {"asn": 3462, "org": "Data Communication Business Group", "country_code": "TW", "hosting": False},
        "172.66.0.118": {"asn": 13335, "org": "Cloudflare", "country_code": "TW", "hosting": True},
    }
    monkeypatch.setattr(
        checker,
        "lookup_rdns",
        lambda ip, timeout=1.5: "114-32-10-1.dynamic-ip.hinet.net" if ip.startswith("114.32.") else None,
    )

    cands, tw_skipped = vpntaiwan.prefilter_by_asn_whitelist(
        dialable,
        skipped,
        cfg,
        checker.make_session(4),
        doh_cache=doh_map,
        ip_cache=ip_meta,
    )
    assert [c["host"] for c in cands] == ["hinet.tw.example"]
    assert cands[0]["hinet_ptr"] is True
    # 跳过的台湾 HiNet AnyTLS 节点被单独记录为未来评估备选, Cloudflare 则被过滤
    assert [s["host"] for s in tw_skipped] == ["anytls-hinet.example"]
    assert tw_skipped[0]["protocol"] == "anytls"
    assert tw_skipped[0]["hinet_ptr"] is True


def test_vpntaiwan_line_format_ordering_history_and_secret_key_guard(monkeypatch):
    # 1. ENABLE_VPNTAIWAN=0 默认关闭
    cfg_off = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    assert cfg_off.enable_vpntaiwan is False
    nodes_off, _ = vpntaiwan.collect_and_verify(cfg_off, checker.make_session(2))
    assert nodes_off == []

    # 2. 格式化行: 入口#TW-RESI-vpntaiwan-01-F<f>-Q<q>$<原域名落地URL>; SSTP 优先, 公开订阅不排默认首位
    sstp_jp = {
        "host": "jp01.opengw.net", "port": 443, "country": "Japan", "country_code": "JP",
        "residential": "residential", "purity": {"fraud": 5, "purity": 95}, "quality": 10,
        "worker_latency_ms": 2800,
    }
    vpntw_tw = {
        "host": "tw-home.ddns.example", "port": 1080, "protocol": "socks5",
        "link": "socks5://demo:secret@tw-home.ddns.example:1080",
        "country": "Taiwan", "country_code": "TW", "residential": "residential",
        "purity": {"fraud": 5, "purity": 95}, "quality": 10, "worker_latency_ms": 2200,
        "source": "vpntaiwan", "source_type": "public_subscription", "public_subscription": True,
    }
    # 同等 F/Q/住宅下 SSTP 严格排在公开订阅前面
    assert output._node_sort_key(sstp_jp) < output._node_sort_key(vpntw_tw)

    entries = output.format_node_entries(
        [vpntw_tw, sstp_jp],
        ["172.64.229.7:443"],
        prefer_countries=["TW", "JP", "KR"],
    )
    # 即使 TW 偏好靠前, 公开订阅节点绝不排在默认首位 (首位必须是受信任 SSTP)
    assert entries[0]["public_subscription"] is False
    assert entries[0]["label"] == "日本-住宅-01-F5-Q10"
    assert entries[1]["public_subscription"] is True
    assert entries[1]["label"] == "TW-RESI-vpntaiwan-01-F5-Q10"
    assert entries[1]["line"] == "172.64.229.7:443#TW-RESI-vpntaiwan-01-F5-Q10$socks5://demo:secret@tw-home.ddns.example:1080"

    # 3. 安全保护: 未设 SECRET_KEY 时不把带账号密码的公开订阅节点写入公开根路径; 设了 SECRET_KEY 才写入加密路径下
    with tempfile.TemporaryDirectory() as tmp_no_key, tempfile.TemporaryDirectory() as tmp_with_key:
        cfg_no_key = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=", "PUBLIC_DIR": tmp_no_key})
        data_obj = output.build_outputs([sstp_jp | {"success": True}, vpntw_tw | {"success": True}], 2, 1, "test", cfg_no_key)
        output.write_outputs(cfg_no_key, data_obj, ["172.64.229.7:443"])
        pub_txt = open(os.path.join(tmp_no_key, "nodes.txt")).read()
        assert "demo:secret@" not in pub_txt
        assert "日本-住宅-01-F5-Q10" in pub_txt

        sk = "AbCdEfGhIjKlMnOpQrStUvWx"
        cfg_with_key = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=", "PUBLIC_DIR": tmp_with_key, "SECRET_KEY": sk})
        output.write_outputs(cfg_with_key, data_obj, ["172.64.229.7:443"])
        priv_txt = open(os.path.join(tmp_with_key, sk, "nodes.txt")).read()
        assert "TW-RESI-vpntaiwan-01-F5-Q10$socks5://demo:secret@tw-home.ddns.example:1080" in priv_txt

    # 4. 出口 ASN 二次验证 (入口 HiNet 但出口 Alibaba -> 丢弃) + 6h 缓存复用 + 连续失败 N 次下线
    cfg_on = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "ENABLE_VPNTAIWAN": "1",
            "VPNTAIWAN_FETCH_INTERVAL_HOURS": "6",
            "VPNTAIWAN_MAX_FAILS": "2",
            "SECRET_KEY": "AbCdEfGhIjKlMnOpQrStUvWx",
        }
    )
    cached_prev = {
        "last_fetch_ts": 1_750_000_000,
        "feed_date": "20261201",
        "candidates": [
            {
                "node_id": "vpntw:good", "protocol": "socks5", "host": "ok.tw.example", "port": 1080,
                "link": "socks5://ok.tw.example:1080", "entry_ip": "114.32.10.1", "entry_asn": 3462,
                "country_code": "TW", "country": "Taiwan", "hinet_ptr": True,
            },
            {
                "node_id": "vpntw:spoof", "protocol": "http", "host": "spoof.tw.example", "port": 8080,
                "link": "http://spoof.tw.example:8080", "entry_ip": "114.32.10.3", "entry_asn": 3462,
                "country_code": "TW", "country": "Taiwan",
            },
        ],
        "history": {"vpntw:spoof": {"seen": 1, "ok": 0, "fail_streak": 1, "last": 1_750_000_000}},
    }

    def _boom_discover(*args, **kwargs):
        raise AssertionError("Should reuse 6h cache instead of refetching README")

    monkeypatch.setattr(vpntaiwan, "discover_yaml_urls", _boom_discover)

    def _fake_check_all(cands, sess, cfg_arg):
        out = []
        for c in cands:
            r = dict(c)
            if c["node_id"] == "vpntw:good":
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 2100, "latency_ms": 2100, "jitter_ms": 50,
                    "residential": "residential",
                    "exit": {"ip": "114.32.10.9", "asn": 3462, "org": "Data Communication Business Group", "country_code": "TW"},
                })
            else:
                # 入口 HiNet 但出口冒充成阿里云 45102 -> 必须被丢弃且 fail_streak += 1 达到下线阈值 2
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 1200, "latency_ms": 1200, "jitter_ms": 30,
                    "residential": "datacenter",
                    "exit": {"ip": "47.52.1.9", "asn": 45102, "org": "Alibaba", "country_code": "TW"},
                })
            out.append(r)
        return out

    monkeypatch.setattr(checker, "check_all", _fake_check_all)
    monkeypatch.setattr(
        purity,
        "annotate",
        lambda res, hist, c: [
            item.update(
                {
                    "purity": {"schema": 2, "fraud": 6, "purity": 94, "rdns": "114-32-10-9.dynamic-ip.hinet.net"},
                    "quality": 10,
                    "quality_100": 92,
                }
            )
            for item in res
            if item.get("success")
        ],
    )
    verified, new_state = vpntaiwan.collect_and_verify(cfg_on, checker.make_session(2), cached_prev, now=1_750_003_600)
    assert [v["host"] for v in verified] == ["ok.tw.example"]
    assert new_state["history"]["vpntw:good"]["ok"] == 1
    assert new_state["history"]["vpntw:spoof"]["fail_streak"] == 2

    # 下一轮运行: spoof 的 fail_streak=2 >= VPNTAIWAN_MAX_FAILS=2, 必须被自动跳过下线!
    seen_checked = []
    monkeypatch.setattr(checker, "check_all", lambda cands, sess, cfg_arg: (seen_checked.extend(c["node_id"] for c in cands) or _fake_check_all(cands, sess, cfg_arg)))
    verified2, _ = vpntaiwan.collect_and_verify(cfg_on, checker.make_session(2), new_state, now=1_750_007_200)
    assert seen_checked == ["vpntw:good"]
    assert [v["host"] for v in verified2] == ["ok.tw.example"]


def test_asia_proxies_parse_asn_filter_fake_country_guard_and_per_country_cap(monkeypatch):
    # 1. 默认关闭 (ENABLE_ASIA_PROXIES=0)
    cfg_off = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp="})
    assert cfg_off.enable_asia_proxies is False
    assert asia_proxies.collect_and_verify(cfg_off, checker.make_session(2))[0] == []

    # 2. 解析 monosans (仅留 socks5/http/https + 亚洲目标国 + RESI_ASNS, 剔除 socks4 与云厂商)
    mono_payload = [
        {"protocol": "socks5", "host": "183.98.112.223", "port": 1080, "exit_ip": "183.98.112.223",
         "asn": {"autonomous_system_number": 4766, "autonomous_system_organization": "KT Corporation"},
         "geolocation": {"country": {"iso_code": "KR"}}},
        {"protocol": "socks4", "host": "183.98.112.224", "port": 1080, "exit_ip": "183.98.112.224",
         "asn": {"autonomous_system_number": 4766, "autonomous_system_organization": "KT Corporation"},
         "geolocation": {"country": {"iso_code": "KR"}}},
        {"protocol": "http", "host": "13.53.96.102", "port": 8080, "exit_ip": "13.53.96.102",
         "asn": {"autonomous_system_number": 16509, "autonomous_system_organization": "Amazon"},
         "geolocation": {"country": {"iso_code": "JP"}}},
    ]
    mono_cands, mono_counts = asia_proxies.parse_monosans_proxies(mono_payload, ["TW", "JP", "KR"])
    assert mono_counts["dialable_proto"] == 2
    assert [c["link"] for c in mono_cands] == ["socks5://183.98.112.223:1080"]

    # 3. 解析 proxifly (剔除 socks4, 不信任目录国家名)
    pf_payload = [
        {"protocol": "socks5", "ip": "114.32.10.1", "port": 1080, "score": 5},
        {"protocol": "http", "ip": "180.34.95.17", "port": 8080, "score": 4},
        {"protocol": "http", "ip": "180.34.95.18", "port": 8080, "score": 4},
        {"protocol": "http", "ip": "180.34.95.19", "port": 8080, "score": 4},
        {"protocol": "http", "ip": "180.34.95.20", "port": 8080, "score": 4},
        {"protocol": "socks4", "ip": "114.32.10.99", "port": 4145, "score": 5},
    ]
    pf_rows, pf_counts = asia_proxies.parse_proxifly_country(pf_payload, "TW")
    assert pf_counts == {"raw": 6, "dialable_proto": 5}

    cfg_on = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=",
            "ENABLE_ASIA_PROXIES": "1",
            "ASIA_PROXIES_COUNTRIES": "TW,JP,KR",
            "ASIA_PROXIES_MAX_PER_COUNTRY": "3",
        }
    )
    ip_cache = {
        "114.32.10.1": {"asn": 3462, "country_code": "TW", "org": "Data Communication Business Group"},
        "180.34.95.17": {"asn": 4713, "country_code": "JP", "org": "OCN"},
        "180.34.95.18": {"asn": 4713, "country_code": "JP", "org": "OCN"},
        "180.34.95.19": {"asn": 4713, "country_code": "JP", "org": "OCN"},
        "180.34.95.20": {"asn": 4713, "country_code": "JP", "org": "OCN"},
    }
    monkeypatch.setattr(checker, "lookup_rdns", lambda ip, timeout=1.5: "114-32-10-1.dynamic-ip.hinet.net" if ip.startswith("114.32.") else None)
    merged, _ = asia_proxies.prefilter_and_merge_candidates(mono_cands, pf_rows, cfg_on, checker.make_session(2), ip_cache=ip_cache)
    # 台湾 HiNet 排最前
    assert merged[0]["host"] == "114.32.10.1"
    assert merged[0]["hinet_ptr"] is True

    # 4. Worker 连续2次验证 + 标台湾实出俄罗斯被拦截 + 每国最多 3 个 + 正确行格式 (非默认首位)
    monkeypatch.setattr(asia_proxies, "_download_capped_json", lambda url, sess, timeout, max_bytes: mono_payload if "monosans" in url else (pf_payload if "/TW/" in url else []))
    monkeypatch.setattr(purity, "fetch_ip_api_batch", lambda ips, sess, timeout: {ip: ip_cache[ip] for ip in ips if ip in ip_cache})

    def _fake_worker_check(cands, sess, cfg_arg):
        assert cfg_arg.check_samples >= 2  # 必须连续 >=2 次测通!
        out = []
        for idx, c in enumerate(cands):
            r = dict(c)
            if c["host"] == "114.32.10.1":
                # 标台湾但 Worker 真实出口落到俄罗斯 RU -> 必须丢弃!
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 1500, "latency_ms": 1500, "jitter_ms": 40,
                    "latency_samples": [1480, 1520], "residential": "residential",
                    "exit": {"ip": "95.1.1.1", "asn": 3462, "country_code": "RU", "org": "Spoofed"},
                })
            elif c["host"] == "183.98.112.223":
                # 仅 1 次样本 -> 不满足连续 2 次测通 -> 丢弃!
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 1800, "latency_ms": 1800, "jitter_ms": 0,
                    "latency_samples": [1800], "residential": "residential",
                    "exit": {"ip": "183.98.112.223", "asn": 4766, "country_code": "KR", "org": "KT Corporation"},
                })
            else:
                # 4 个日本 OCN 全部真实出口 JP AS4713 通过 -> 每国上限 3 截断为 3 个!
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 1800 + idx * 50, "latency_ms": 1800 + idx * 50, "jitter_ms": 30,
                    "latency_samples": [1780, 1820], "residential": "residential",
                    "exit": {"ip": c["host"], "asn": 4713, "country_code": "JP", "org": "OCN"},
                })
            out.append(r)
        return out

    monkeypatch.setattr(checker, "check_all", _fake_worker_check)
    monkeypatch.setattr(
        purity,
        "annotate",
        lambda res, hist, c: [
            item.update({"purity": {"schema": 2, "fraud": 8, "purity": 92}, "quality": 9, "quality_100": 88})
            for item in res
            if item.get("success")
        ],
    )
    verified, _ = asia_proxies.collect_and_verify(cfg_on, checker.make_session(2))
    assert len(verified) == 3  # 俄罗斯伪装台湾被滤, 单样本 KR 被滤, 4 个 JP 截断到每国 <=3!
    assert all(v["country_code"] == "JP" for v in verified)

    entries = output.format_node_entries(verified, ["172.64.229.7:443"])
    assert entries[0]["label"] == "JP-RESI-proxy-01-F8-Q9"
    assert entries[0]["line"].endswith("$http://180.34.95.17:8080")


def test_proxy_pool_parsers_protocol_filter_cidr_asn_rdns_and_worker_base():
    # 1. CHECK_WORKER_BASE 由旧 CHECK_WORKER 正确推导, SSTP 检测 URL 完全不变
    cfg_base = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@"})
    assert cfg_base.worker_check_base == "https://w.example"
    assert cfg_base.enable_resi_pool is False
    assert (
        checker.build_worker_check_url(
            cfg_base.worker_check_url,
            "sstp://vpn:vpn@vpn1.opengw.net:443",
            "vpn1.opengw.net",
            443,
            worker_check_base=cfg_base.worker_check_base,
        )
        == "https://w.example/check?sstp=vpn:vpn@vpn1.opengw.net%3A443"
    )
    assert (
        checker.build_worker_check_url(
            cfg_base.worker_check_url,
            "socks5://1.2.3.4:1080",
            "1.2.3.4",
            1080,
            worker_check_base=cfg_base.worker_check_base,
        )
        == "https://w.example/check?socks5=1.2.3.4%3A1080"
    )
    assert (
        checker.build_worker_check_url(
            cfg_base.worker_check_url,
            "https://1.2.3.4:8443",
            "1.2.3.4",
            8443,
            worker_check_base=cfg_base.worker_check_base,
        )
        == "https://w.example/check?https=1.2.3.4%3A8443"
    )

    # 2. CIDR 国家过滤 (ipdeny zone 解析与高速二分查找)
    cidr_idx = proxy_pool.CountryCidrIndex.from_zone_texts(
        {
            "PH": "119.93.0.0/16\n",
            "TR": "88.240.0.0/14\n",
            "TW": "114.32.0.0/14\n",
        }
    )
    assert cidr_idx.lookup("119.93.87.65") == "PH"
    assert cidr_idx.lookup("88.241.10.20") == "TR"
    assert cidr_idx.lookup("8.8.8.8") is None

    # 3. 文本解析器 (带协议前缀 / 不带协议前缀) + 协议过滤 (socks4/anytls/vless 全部丢弃)
    lines_with_proto = [
        "socks5://119.93.87.65:1080",
        "http://88.241.10.20:8080",
        "https://114.32.1.5:8443",
        "socks4://119.93.87.66:4145",
        "anytls://114.32.1.6:443",
        "vless://114.32.1.7:443",
        "http://10.0.0.1:8080",  # 私网 IP 丢弃
    ]
    parsed_with = proxy_pool.parse_proxy_txt_lines(
        lines_with_proto,
        source_name="trio666",
        cidr_index=cidr_idx,
        allowed_countries={"PH", "TR", "TW"},
    )
    assert [(x["protocol"], x["host"], x["label_country"]) for x in parsed_with] == [
        ("socks5", "119.93.87.65", "PH"),
        ("http", "88.241.10.20", "TR"),
        ("https", "114.32.1.5", "TW"),
    ]

    # 不带协议前缀 (按文件名指定 default_scheme)
    parsed_bare = proxy_pool.parse_proxy_txt_lines(
        ["119.93.87.70:1080", "8.8.8.8:1080"],
        source_name="dpangestuw",
        default_scheme="socks5",
        cidr_index=cidr_idx,
        allowed_countries={"PH", "TR", "TW"},
    )
    assert [(x["protocol"], x["host"], x["label_country"]) for x in parsed_bare] == [
        ("socks5", "119.93.87.70", "PH"),
    ]

    # monosans JSON 解析 (丢弃 socks4, 保留 socks5/http/https)
    mono = proxy_pool.parse_monosans_json(
        [
            {"protocol": "socks5", "host": "119.93.87.80", "port": 1080, "exit_ip": "119.93.87.80",
             "asn": {"autonomous_system_number": 9299, "autonomous_system_organization": "PLDT"},
             "geolocation": {"country": {"iso_code": "PH"}}},
            {"protocol": "socks4", "host": "119.93.87.81", "port": 1080,
             "geolocation": {"country": {"iso_code": "PH"}}},
            {"protocol": "http", "host": "1.2.3.4", "port": 8080,
             "geolocation": {"country": {"iso_code": "RU"}}},
        ],
        allowed_countries={"PH", "TR", "TW"},
    )
    assert [x["link"] for x in mono] == ["socks5://119.93.87.80:1080"]

    # 4. 扩充后的 9 国 ASN 白名单 / 云厂商黑名单 / rDNS 加分
    for resi_asn in (9269, 4760, 9304, 9299, 4775, 132199, 17639, 9121, 34984, 3320, 3209, 6568, 26210):
        assert vpntaiwan.is_residential_whitelist_asn(resi_asn) is True
    for bad_asn in (13335, 15169, 396982, 16509, 8075, 14061, 45102, 132203, 31898, 63949, 135377):
        assert vpntaiwan.is_residential_whitelist_asn(bad_asn) is False
    assert proxy_pool.has_rdns_bonus("1-2-3-4.dynamic-ip.hinet.net") is True
    assert proxy_pool.has_rdns_bonus("220-134-5-4.hinet-ip.hinet.net") is True
    assert proxy_pool.has_rdns_bonus("p123.kanagawa.ocn.ne.jp") is True
    assert proxy_pool.has_rdns_bonus("ec2-1-2-3-4.amazonaws.com") is False

    # 5. AI 站点检测: CF 403 挑战页只记录不淘汰; 明确封区才淘汰
    ev_cf = proxy_pool.evaluate_ai_site_response(403, "cf-mitigated: challenge", "<title>Just a moment...</title>")
    assert ev_cf["cf_challenge"] is True and ev_cf["blocked"] is False
    ev_geo = proxy_pool.evaluate_ai_site_response(403, "", "Sorry, ChatGPT is not available in your country.")
    assert ev_geo["blocked"] is True


def test_proxy_pool_publish_state_machine_blacklist_and_unified_naming(monkeypatch):
    # 1. 状态机: 连续 2 次且间隔 >=10min 才发布; 失败 1 次即下线; 24 次可用率 <50% 拉黑 24h; 证书异常立即拉黑 24h
    hist: dict = {}
    t0 = 1_750_000_000
    r1 = state.record_resi_pool_outcome(hist, "rp:a", ok=True, now=t0, min_confirm_gap_sec=600)
    assert r1["published"] is False  # 第 1 次不发布
    r_too_soon = state.record_resi_pool_outcome(hist, "rp:a", ok=True, now=t0 + 300, min_confirm_gap_sec=600)
    assert r_too_soon["published"] is False  # 间隔 <10min 仍不发布
    r2 = state.record_resi_pool_outcome(hist, "rp:a", ok=True, now=t0 + 660, min_confirm_gap_sec=600)
    assert r2["published"] is True  # 连续 2 次且 >=10min -> 正式发布!

    # 发布后失败 1 次立即下线
    r_fail = state.record_resi_pool_outcome(hist, "rp:a", ok=False, now=t0 + 4200, min_confirm_gap_sec=600)
    assert r_fail["published"] is False

    # 最近 24 次可用率 <50% 进黑名单 24h
    state.record_resi_pool_outcome(hist, "rp:flaky", ok=False, now=t0)
    r_blk = state.record_resi_pool_outcome(hist, "rp:flaky", ok=False, now=t0 + 3600)
    assert r_blk["uptime_24"] < 0.5
    assert state.is_resi_pool_blacklisted(r_blk, t0 + 3700) is True
    assert state.is_resi_pool_blacklisted(r_blk, t0 + 3600 + 25 * 3600) is False

    # TLS 证书异常立即拉黑 24h
    r_mitm = state.record_resi_pool_outcome(hist, "rp:mitm", ok=False, now=t0, cert_error=True)
    assert state.is_resi_pool_blacklisted(r_mitm, t0 + 60) is True

    # 2. 统一命名: 完全走 output.format_node_entries 的 `国家-类型-序号-F<欺诈>-Q<综合>`, 与 SSTP 共用连续计数, 无额外前缀
    sstp_ph = {
        "host": "vpnph01.opengw.net", "port": 443, "country": "Philippines", "country_code": "PH",
        "residential": "residential", "purity": {"fraud": 6, "purity": 94}, "quality": 9,
        "worker_latency_ms": 3800,
    }
    pool_ph = {
        "host": "119.93.87.65", "port": 1080, "protocol": "socks5", "link": "socks5://119.93.87.65:1080",
        "country": "Philippines", "country_code": "PH", "residential": "residential",
        "purity": {"fraud": 4, "purity": 96}, "quality": 9, "worker_latency_ms": 2100,
        "source": "resi_pool:proxifly", "source_type": "resi_pool", "public_subscription": True,
    }
    pool_tr = {
        "host": "88.241.10.20", "port": 8080, "protocol": "http", "link": "http://88.241.10.20:8080",
        "country": "Turkey", "country_code": "TR", "residential": "residential",
        "purity": {"fraud": 2, "purity": 98}, "quality": 9, "worker_latency_ms": 2400,
        "source": "resi_pool:gfpcom", "source_type": "resi_pool", "public_subscription": True,
    }
    entries = output.format_node_entries([pool_ph, pool_tr, sstp_ph], ["172.64.229.7:443"])
    # SSTP 永远排在公开代理池前面, 同国住宅共享连续计数 (01 -> 02), 且零额外前后缀!
    assert entries[0]["label"] == "菲律宾-住宅-01-F6-Q9"
    assert entries[0]["line"].endswith("$sstp://vpn:vpn@vpnph01.opengw.net:443")
    assert entries[1]["label"] == "菲律宾-住宅-02-F4-Q9"
    assert entries[1]["line"].endswith("$socks5://119.93.87.65:1080")
    assert entries[2]["label"] == "土耳其-住宅-01-F2-Q9"
    assert entries[2]["line"].endswith("$http://88.241.10.20:8080")

    # 3. 统一每国上限 (3) 与总上限 (12) + 本轮为 0 时保留上一轮有效住宅
    cfg_pool = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "ENABLE_RESI_POOL": "1",
            "RESI_POOL_MAX_PER_COUNTRY": "3",
            "RESI_POOL_MAX_TOTAL": "5",
            "RESI_POOL_MIN_CONFIRM_GAP_SEC": "600",
        }
    )
    # 构造 4 个 PH + 4 个 TR 全部已有第 1 次通过历史 (>10min 前), 验证截断到每国 <=3 且总计 <=5
    fake_cands = []
    pre_hist = {}
    for cc, base_ip, asn_num in [("PH", "119.93.87.", 9299), ("TR", "88.241.10.", 9121)]:
        for i in range(4):
            ip = f"{base_ip}{10 + i}"
            nid = proxy_pool.proxy_key("socks5", ip, 1080)
            fake_cands.append(
                {
                    "node_id": nid, "protocol": "socks5", "host": ip, "port": 1080,
                    "link": f"socks5://{ip}:1080", "ip": ip, "label_country": cc, "pool_source": "proxifly",
                }
            )
            pre_hist[nid] = {"recent": [[t0, 1]], "consecutive_ok": 1, "first_ok_ts": t0, "published": False, "last": t0}

    monkeypatch.setattr(proxy_pool, "fetch_all_sources", lambda c, s, cidr_index=None: list(fake_cands))

    async def _fake_tcp(cands, **kw):
        return list(cands)

    async def _fake_exit(cands, **kw):
        return [dict(c, trace_exit_ip=c["host"], trace_exit_loc=c["label_country"]) for c in cands], []

    monkeypatch.setattr(proxy_pool, "tcp_prefilter_async", _fake_tcp)
    monkeypatch.setattr(proxy_pool, "exit_test_batch_async", _fake_exit)

    def _fake_worker(cands, sess, c_arg):
        out = []
        for idx, c in enumerate(cands):
            r = dict(c)
            asn_num = 9299 if c["label_country"] == "PH" else 9121
            r.update({
                "success": True, "status": "success", "worker_latency_ms": 1500 + idx * 50,
                "latency_ms": 1500 + idx * 50, "jitter_ms": 40, "residential": "residential",
                "exit": {"ip": c["host"], "asn": asn_num, "country_code": c["label_country"], "org": "ISP"},
            })
            out.append(r)
        return out

    monkeypatch.setattr(checker, "check_all", _fake_worker)
    monkeypatch.setattr(
        purity,
        "annotate",
        lambda res, h, c: [
            item.update({"purity": {"schema": 2, "fraud": 4, "purity": 96}, "quality": 9, "quality_100": 90})
            for item in res
            if item.get("success")
        ],
    )
    selected, st = proxy_pool.collect_and_verify(
        cfg_pool, checker.make_session(2), {"history": pre_hist}, [], now=t0 + 3600
    )
    assert len(selected) == 5  # 总上限 5
    ph_cnt = sum(1 for n in selected if n["country_code"] == "PH")
    tr_cnt = sum(1 for n in selected if n["country_code"] == "TR")
    assert ph_cnt <= 3 and tr_cnt <= 3  # 每国上限 3

    # 4. 本轮住宅池为 0 时 (如源全挂), 保留上一轮有效住宅行不清空!
    monkeypatch.setattr(proxy_pool, "fetch_all_sources", lambda c, s, cidr_index=None: [])
    monkeypatch.setattr(proxy_pool, "tcp_prefilter_async", lambda cands, **kw: _fake_tcp([]))
    carried, _ = proxy_pool.collect_and_verify(
        cfg_pool, checker.make_session(2), st, selected, now=t0 + 7200
    )
    assert len(carried) == 5
    assert all(n.get("carried_over") is True for n in carried)

    # 5. ENABLE_RESI_POOL=0 时输出与原流水线逐字节一致
    cfg_off = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@"})
    assert proxy_pool.collect_and_verify(cfg_off, checker.make_session(2))[0] == []
    base_data = output.build_outputs([sstp_ph | {"success": True}], 1, 1, "test", cfg_off)
    assert "resi_pool_state" not in base_data


def test_proxy_pool_ph_pldt_slow_worker_and_open_proxy_reconciliation(monkeypatch):
    # 1. 菲律宾 PLDT (AS9299, hosting=False) 即使双源标 proxy=True 也不应误判机房; 真实 hosting/abuser 仍拒绝
    pldt_item = {
        "host": "210.213.204.76",
        "port": 9999,
        "exit": {"ip": "210.213.204.76", "asn": 9299, "country_code": "PH", "is_datacenter": False},
        "residential": "datacenter",
        "worker_latency_ms": 7200,
        "purity": {
            "schema": 2,
            "fraud": 92,
            "purity": 8,
            "scamalytics": 4,
            "network_type": "datacenter",
            "sources": {
                "ip_api": {"asn": 9299, "hosting": False, "proxy": True},
                "ipapi_is": {"asn": 9299, "datacenter": False, "proxy": True, "abuser": False, "type": "isp"},
            },
        },
    }
    assert proxy_pool.reconcile_open_residential_proxy(pldt_item, 9299, "210.213.204.76.pldt.net") is True
    assert pldt_item["residential"] == "residential"
    assert pldt_item["purity"]["fraud"] <= 20
    assert proxy_pool.has_rdns_bonus("210.213.204.76.pldt.net") is True

    # 真实托管机房即使混用白名单 ASN 也必须拒绝
    hosting_item = {
        "exit": {"ip": "1.2.3.4", "asn": 9299, "is_datacenter": False},
        "purity": {"sources": {"ip_api": {"asn": 9299, "hosting": True, "proxy": True}}},
    }
    assert proxy_pool.reconcile_open_residential_proxy(hosting_item, 9299, None) is False

    # 2. 7200ms 菲律宾 PLDT 代理不被 SSTP 5600ms 延迟门控误杀, 且非白名单机房不占用 purity.annotate 配额
    t0 = 1_750_000_000
    nid_ph = proxy_pool.proxy_key("http", "210.213.204.76", 9999)
    nid_dc = proxy_pool.proxy_key("http", "140.82.1.1", 8080)
    cands = [
        {"node_id": nid_dc, "protocol": "http", "host": "140.82.1.1", "port": 8080, "link": "http://140.82.1.1:8080", "ip": "140.82.1.1", "label_country": "SG", "pool_source": "proxifly"},
        {"node_id": nid_ph, "protocol": "http", "host": "210.213.204.76", "port": 9999, "link": "http://210.213.204.76:9999", "ip": "210.213.204.76", "label_country": "PH", "pool_source": "proxifly"},
    ]
    pre_hist = {nid_ph: {"recent": [[t0, 1]], "consecutive_ok": 1, "first_ok_ts": t0, "published": False, "last": t0}}

    cfg_ph = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@", "ENABLE_RESI_POOL": "1"})
    monkeypatch.setattr(proxy_pool, "fetch_all_sources", lambda c, s, cidr_index=None: list(cands))

    async def _tcp(items, **kw):
        return list(items)

    async def _ex(items, **kw):
        return [dict(c, trace_exit_ip=c["host"], trace_exit_loc=c["label_country"]) for c in items], []

    monkeypatch.setattr(proxy_pool, "tcp_prefilter_async", _tcp)
    monkeypatch.setattr(proxy_pool, "exit_test_batch_async", _ex)

    seen_worker_cfg = {}

    def _fake_worker(items, sess, wcfg):
        seen_worker_cfg["samples"] = wcfg.check_samples
        seen_worker_cfg["max_lat"] = wcfg.max_worker_latency_ms
        out = []
        for c in items:
            r = dict(c)
            if c["node_id"] == nid_ph:
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 7200, "latency_ms": 7200,
                    "jitter_ms": 1800, "residential": "datacenter",
                    "exit": {"ip": "210.213.204.76", "asn": 9299, "country_code": "PH", "org": "PLDT", "is_datacenter": False},
                })
            else:
                r.update({
                    "success": True, "status": "success", "worker_latency_ms": 900, "latency_ms": 900,
                    "jitter_ms": 10, "residential": "datacenter",
                    "exit": {"ip": "140.82.1.1", "asn": 14061, "country_code": "SG", "org": "DigitalOcean", "is_datacenter": True},
                })
            out.append(r)
        return out

    annotated_ips = []

    def _fake_annotate(items, h, c):
        for it in items:
            annotated_ips.append(it["exit"]["ip"])
            it["purity"] = {
                "schema": 2, "fraud": 68, "purity": 32, "scamalytics": 4, "network_type": "datacenter",
                "rdns": "210.213.204.76.pldt.net",
                "sources": {"ip_api": {"asn": 9299, "hosting": False, "proxy": True}},
            }
            it["residential"] = "datacenter"
        return len(items)

    monkeypatch.setattr(checker, "check_all", _fake_worker)
    monkeypatch.setattr(purity, "annotate", _fake_annotate)

    published, _ = proxy_pool.collect_and_verify(cfg_ph, checker.make_session(2), {"history": pre_hist}, [], now=t0 + 1800)
    assert seen_worker_cfg["samples"] == 1 and seen_worker_cfg["max_lat"] >= 10000
    assert annotated_ips == ["210.213.204.76"]  # DigitalOcean 机房不消耗 purity 配额!
    assert len(published) == 1
    assert published[0]["country_code"] == "PH"
    assert published[0]["residential"] == "residential"
    assert published[0]["rdns_bonus"] is True
    assert published[0]["purity"]["fraud"] <= 20


def test_direct_link_to_clash_and_remark_rewrite():
    # 1. VLESS: tcp / ws / grpc / xhttp / reality
    v_tcp = direct.link_to_clash(
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=tcp&security=tls&sni=a.example.com&fp=chrome#old"
    )
    assert v_tcp and v_tcp["type"] == "vless" and v_tcp["network"] == "tcp" and v_tcp["tls"] is True
    assert v_tcp["servername"] == "a.example.com" and v_tcp["skip-cert-verify"] is True

    v_ws = direct.link_to_clash(
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&security=tls&host=cdn.example.com&path=%2Fws#old"
    )
    assert v_ws and v_ws["network"] == "ws" and v_ws["ws-opts"]["path"] == "/ws"
    assert v_ws["ws-opts"]["headers"]["Host"] == "cdn.example.com" and v_ws["skip-cert-verify"] is True

    v_grpc = direct.link_to_clash(
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=grpc&security=tls&serviceName=mygrpc#old"
    )
    assert v_grpc and v_grpc["network"] == "grpc" and v_grpc["grpc-opts"]["grpc-service-name"] == "mygrpc"

    v_xhttp = direct.link_to_clash(
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=xhttp&security=tls&path=%2Fxh&host=x.example.com&mode=auto#old"
    )
    assert v_xhttp and v_xhttp["network"] == "xhttp"
    assert v_xhttp["xhttp-opts"] == {"path": "/xh", "host": "x.example.com", "mode": "auto"}

    v_real = direct.link_to_clash(
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=tcp&security=reality&sni=www.microsoft.com&pbk=PUBKEY123&sid=abcd&fp=firefox&flow=xtls-rprx-vision#old"
    )
    assert v_real and v_real["tls"] is True and v_real["reality-opts"] == {"public-key": "PUBKEY123", "short-id": "abcd"}
    assert v_real["flow"] == "xtls-rprx-vision" and v_real["client-fingerprint"] == "firefox" and v_real["skip-cert-verify"] is True

    # 2. VMess
    vmess_obj = {
        "v": "2", "ps": "orig-vmess", "add": "5.6.7.8", "port": "8443",
        "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "aid": "0", "scy": "auto",
        "net": "ws", "host": "vm.example.com", "path": "/v", "tls": "tls", "sni": "vm.example.com",
    }
    vmess_link = "vmess://" + base64.b64encode(json.dumps(vmess_obj).encode()).decode()
    p_vmess = direct.link_to_clash(vmess_link)
    assert p_vmess and p_vmess["type"] == "vmess" and p_vmess["port"] == 8443 and p_vmess["ws-opts"]["path"] == "/v"
    assert p_vmess["skip-cert-verify"] is True

    # 3. Trojan
    p_trojan = direct.link_to_clash("trojan://secret:pwd@9.8.7.6:443?sni=tr.example.com&allowInsecure=1#tr")
    assert p_trojan and p_trojan["type"] == "trojan" and p_trojan["password"] == "secret:pwd"
    assert p_trojan["sni"] == "tr.example.com" and p_trojan["skip-cert-verify"] is True

    # 4. SS: SIP002 + legacy base64 + 带 plugin 返回 None
    sip002_cred = base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode().rstrip("=")
    ss_sip002 = f"ss://{sip002_cred}@11.22.33.44:8388#orig"
    p_ss1 = direct.link_to_clash(ss_sip002)
    assert p_ss1 and p_ss1["type"] == "ss" and p_ss1["cipher"] == "aes-256-gcm" and p_ss1["password"] == "pass123"
    assert p_ss1["skip-cert-verify"] is True

    legacy_b64 = base64.b64encode(b"chacha20-ietf-poly1305:pw456@22.33.44.55:9000").decode()
    p_ss2 = direct.link_to_clash(f"ss://{legacy_b64}#legacy")
    assert p_ss2 and p_ss2["type"] == "ss" and p_ss2["server"] == "22.33.44.55" and p_ss2["port"] == 9000

    assert direct.link_to_clash(f"ss://{sip002_cred}@11.22.33.44:8388?plugin=obfs-local%3Bobfs%3Dhttp#p") is None

    # 5. AnyTLS / Hysteria2 / SOCKS5 / HTTPS / 不支持的 WireGuard
    p_any = direct.link_to_clash("anytls://mypwd@114.32.1.2:443/?sni=any.example.com&insecure=1&fp=chrome#a")
    assert p_any and p_any["type"] == "anytls" and p_any["password"] == "mypwd" and p_any["sni"] == "any.example.com"
    assert p_any["skip-cert-verify"] is True

    p_hy2 = direct.link_to_clash("hy2://hypwd@114.32.1.3:443?sni=hy.example.com&obfs=salamander&obfs-password=opw#h")
    assert p_hy2 and p_hy2["type"] == "hysteria2" and p_hy2["obfs"] == "salamander" and p_hy2["obfs-password"] == "opw"
    assert p_hy2["skip-cert-verify"] is True

    p_s5 = direct.link_to_clash("socks5://user1:pass1@114.32.1.4:1080#s5")
    assert p_s5 and p_s5["type"] == "socks5" and p_s5["username"] == "user1" and p_s5["password"] == "pass1"
    assert p_s5["skip-cert-verify"] is True

    p_https = direct.link_to_clash("https://user2:pass2@114.32.1.5:8443?sni=proxy.example.com#ht")
    assert p_https and p_https["type"] == "http" and p_https["tls"] is True and p_https["username"] == "user2"
    assert p_https["sni"] == "proxy.example.com" and p_https["skip-cert-verify"] is True

    assert direct.link_to_clash("wireguard://privkey@1.2.3.4:51820?publickey=abc#wg") is None
    # 非法/未加方括号的 IPv6 端口不抛 ValueError, 静默返回 None
    assert direct.link_to_clash("hysteria2://pw@2001:db8:bc8:32d7:17b::11:22000?sni=a.com#badv6") is None

    # 6. 备注改写: 其余部分逐字节不变, 中文备注正确 URL 编码
    label = "台湾-住宅-01-F4-Q10"
    rewritten_vmess = direct.rewrite_link_remark(vmess_link, label)
    decoded_vmess = json.loads(base64.b64decode(rewritten_vmess[len("vmess://") :]).decode("utf-8"))
    assert decoded_vmess["ps"] == label
    for k, v in vmess_obj.items():
        if k != "ps":
            assert decoded_vmess[k] == v

    orig_vless = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&security=tls&path=%2Fws#old-name"
    rewritten_vless = direct.rewrite_link_remark(orig_vless, label)
    assert rewritten_vless.split("#", 1)[0] == orig_vless.split("#", 1)[0]
    assert unquote(rewritten_vless.split("#", 1)[1]) == label
    assert "%E5%8F%B0%E6%B9%BE" in rewritten_vless  # 中文已做 URL 编码

    rewritten_ss = direct.rewrite_link_remark(ss_sip002, label)
    assert rewritten_ss.split("#", 1)[0] == ss_sip002.split("#", 1)[0]
    assert unquote(rewritten_ss.split("#", 1)[1]) == label


def test_direct_mihomo_config_and_prune_retry(monkeypatch, tmp_path):
    items = [
        {"proxy": direct.link_to_clash("anytls://p0@1.1.1.1:443#a")},
        {"proxy": direct.link_to_clash("anytls://p1@2.2.2.2:443#b")},
        {"proxy": direct.link_to_clash("anytls://p2@3.3.3.3:443#c")},
    ]
    cfg_obj = direct.build_mihomo_config(items, base_port=20000)
    assert cfg_obj["mode"] == "global"
    assert cfg_obj["dns"]["nameserver"] == ["https://1.1.1.1/dns-query"]
    assert len(cfg_obj["listeners"]) == 3
    assert [l["port"] for l in cfg_obj["listeners"]] == [20000, 20001, 20002]
    assert [l["proxy"] for l in cfg_obj["listeners"]] == ["p0", "p1", "p2"]
    assert all(p["skip-cert-verify"] is True for p in cfg_obj["proxies"])

    calls = {"n": 0}

    def _fake_run(cmd, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return subprocess.CompletedProcess(cmd, 1, "", 'level=fatal msg="Parse config error: proxy 1: unsupported"')
        return subprocess.CompletedProcess(cmd, 0, "configuration test is successful", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    kept, cfg_path, pruned = direct.validate_and_prune_config("/bin/mihomo", items, str(tmp_path), base_port=20000)
    assert calls["n"] == 2
    assert pruned == 1
    assert len(kept) == 2
    assert [x["proxy"]["server"] for x in kept] == ["1.1.1.1", "3.3.3.3"]
    final_cfg = json.loads(open(cfg_path, encoding="utf-8").read())
    assert [l["port"] for l in final_cfg["listeners"]] == [20000, 20001]


def test_direct_pipeline_exit_ip_rules_caps_carryover_and_invariance(monkeypatch, tmp_path):
    # 1. ENABLE_DIRECT_NODES=0 时绝不下载/启动 mihomo, 不生成 nodes-direct.txt
    cfg_off = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "PUBLIC_DIR": str(tmp_path / "off"),
            "EDT_DOMAIN": "edt.example.com",
            "EDT_UUID": "11111111-2222-3333-4444-555555555555",
        }
    )
    assert cfg_off.enable_direct_nodes is False

    def _boom(*a, **kw):
        raise AssertionError("ENABLE_DIRECT_NODES=0 不允许触发 mihomo!")

    monkeypatch.setattr(direct, "ensure_mihomo_binary", _boom)
    monkeypatch.setattr(direct, "probe_via_mihomo", _boom)
    d_txt, d_sec, _ = direct.collect_and_verify(cfg_off, checker.make_session(2))
    assert d_txt is None and d_sec is None

    # 2. 构造 4 个直连候选:
    #    - n1: 入口服务器是机房 IP (34.80.1.1), 但真实出口是台湾 HiNet (AS3462) -> 必须判为住宅并发布!
    #    - n2: 台湾 HiNet 但欺诈分 F80 > MAX_FRAUD_SCORE(45) -> 必须丢弃!
    #    - n3: 出口为数据中心 (AS15169 Google) -> DIRECT_RESIDENTIAL_ONLY=1 必须丢弃!
    #    - n4, n5: 日本 OCN 住宅 (测试每国上限=1 / 总上限=2)
    raw_links = [
        ("zmxoo", "anytls://tw1@34.80.1.1:443/?sni=tw.example.com#orig-dc-host"),
        ("zmxoo", "https://u:p@34.80.1.2:8443#high-fraud"),
        ("zmxoo", "vless://11111111-2222-3333-4444-555555555555@34.80.1.3:443?type=ws&security=tls#dc-exit"),
        ("zmxoo", "anytls://jp1@45.1.1.1:443/?sni=jp1.example.com#jp1"),
        ("zmxoo", "anytls://jp2@45.1.1.2:443/?sni=jp2.example.com#jp2"),
    ]
    cands = []
    for src, ln in raw_links:
        p = direct.link_to_clash(ln)
        cands.append(
            {
                "node_id": direct.direct_node_id(p),
                "direct_source": src,
                "protocol": direct.direct_dedupe_key(p)[0],
                "transport": "tcp+tls",
                "host": p["server"],
                "port": p["port"],
                "link": ln,
                "proxy": p,
            }
        )

    cfg_on = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "PUBLIC_DIR": str(tmp_path / "on"),
            "EDT_DOMAIN": "edt.example.com",
            "EDT_UUID": "11111111-2222-3333-4444-555555555555",
            "ENABLE_DIRECT_NODES": "1",
            "DIRECT_RESIDENTIAL_ONLY": "1",
            "MAX_FRAUD_SCORE": "45",
            "MAX_NODES_PER_COUNTRY": "1",
            "MAX_TOTAL_NODES": "2",
        }
    )

    monkeypatch.setattr(direct, "ensure_mihomo_binary", lambda c: "/fake/mihomo")
    monkeypatch.setattr(direct, "collect_direct_candidates", lambda c, s: (list(cands), {}))

    exit_map = {
        "34.80.1.1": ("114.32.10.20", "TW", 3462, "HiNet", "114-32-10-20.dynamic-ip.hinet.net", 4),
        "34.80.1.2": ("114.32.10.21", "TW", 3462, "HiNet", "114-32-10-21.dynamic-ip.hinet.net", 80),
        "34.80.1.3": ("34.80.1.3", "TW", 15169, "Google LLC", "3.1.80.34.bc.googleusercontent.com", 10),
        "45.1.1.1": ("180.34.95.17", "JP", 4713, "OCN", "p1.tokyo.ocn.ne.jp", 6),
        "45.1.1.2": ("180.34.95.18", "JP", 4713, "OCN", "p2.tokyo.ocn.ne.jp", 12),
    }

    def _fake_probe(mbin, items, **kw):
        out = []
        for idx, it in enumerate(items):
            rec = dict(it)
            ex_ip, cc, asn_n, org, rdns, _ = exit_map[it["host"]]
            rec.update({
                "success": True, "status": "success", "latency_ms": 200 + idx * 30, "worker_latency_ms": 200 + idx * 30,
                "country_code": cc, "country": cc,
                "exit": {"ip": ex_ip, "country_code": cc, "country": cc},
            })
            out.append(rec)
        return out

    def _fake_annotate(items, hist, c):
        for it in items:
            # 确认 host 已被临时清空, 避免服务器域名污染出口判定
            assert it["host"] == ""
            ex_ip = it["exit"]["ip"]
            _, cc, asn_n, org, rdns, fraud = next(v for v in exit_map.values() if v[0] == ex_ip)
            it["purity"] = {
                "schema": 2, "fraud": fraud, "purity": 100 - fraud,
                "asn": asn_n, "org": org, "rdns": rdns,
                "sources": {"ip_api": {"asn": asn_n, "country_code": cc, "org": org, "hosting": asn_n == 15169}},
            }
            it["residential"] = checker.classify_network("", org, None, asn=asn_n, rdns=rdns)
            it["quality_100"] = purity.quality_score_100(it)
            it["quality"] = purity.quality_score(it)
        return len(items)

    monkeypatch.setattr(direct, "probe_via_mihomo", _fake_probe)
    monkeypatch.setattr(purity, "annotate", _fake_annotate)

    # 第 1 轮: 仅 1 次通过 -> 不发布 (published=0)
    t0 = 1_750_000_000
    txt1, sec1, st1 = direct.collect_and_verify(cfg_on, checker.make_session(2), {}, "", {("TW", "residential"): 1}, now=t0)
    assert txt1 is None
    assert sec1["stats"]["published"] == 0
    assert sec1["stats"]["residential"] == 4  # n1(HiNet), n2(HiNet), n4(OCN), n5(OCN)

    # 第 2 轮: 连续 2 次通过 -> 发布! 默认 Base64 编码输出 (不暴露明文链接/凭据), 解码后精确还原 2 行!
    txt2, sec2, st2 = direct.collect_and_verify(cfg_on, checker.make_session(2), st1, "", {("TW", "residential"): 1}, now=t0 + 3600)
    assert txt2 is not None
    assert "anytls://" not in txt2 and "tw1@" not in txt2  # 默认 Base64 编码, 不明文暴露
    decoded_txt2 = base64.b64decode(txt2.strip()).decode("utf-8")
    lines = [l for l in decoded_txt2.splitlines() if l.strip()]
    assert len(lines) == 2  # 每国上限 1 (1 TW + 1 JP), 总上限 2; F80 与 Google 机房均已丢弃!
    assert len(sec2["nodes"]) == 2
    assert sec2["nodes"][0]["label"].startswith("台湾-住宅-02-F4-Q")
    assert sec2["nodes"][1]["label"].startswith("日本-住宅-01-F6-Q")
    # 确认 data.json["direct"] 不含任何原始链接凭据!
    serialized_sec2 = json.dumps(sec2, ensure_ascii=False)
    assert "anytls://" not in serialized_sec2 and "tw1@" not in serialized_sec2

    # 标签与 output.format_node_entries 对同一节点生成的标签完全相同
    same_node = {
        "host": "114.32.10.20", "port": 443, "country": "Taiwan", "country_code": "TW",
        "residential": "residential", "purity": {"fraud": 4, "purity": 96},
        "quality": sec2["nodes"][0]["quality"], "latency_ms": 200,
    }
    expected_from_entries = output.format_node_entries(
        [same_node, dict(same_node, host="114.32.10.29")], ["172.64.229.7:443"]
    )[1]["label"]
    assert sec2["nodes"][0]["label"] == expected_from_entries

    # 第 3 轮: 所有节点失败 -> 失败 1 次即下线 (published=0), 但保留上次 nodes-direct.txt 不清空!
    monkeypatch.setattr(direct, "probe_via_mihomo", lambda mbin, items, **kw: [dict(x, success=False, exit=None) for x in items])
    txt3, sec3, st3 = direct.collect_and_verify(cfg_on, checker.make_session(2), st2, txt2, {("TW", "residential"): 1}, now=t0 + 7200)
    assert sec3["stats"]["published"] == 0
    assert txt3 == txt2  # 原样保留上次 Base64 文件!

    # 3. 开关开/关时 nodes.txt / nodes-lite.txt / clash.yaml 逐字节一致!
    sstp_sample = [
        {
            "host": "vpntw01.opengw.net", "port": 443, "country": "Taiwan", "country_code": "TW",
            "success": True, "residential": "residential", "speed_mbps": 80.0, "worker_latency_ms": 2100,
            "latency_ms": 2100, "purity": {"schema": 2, "fraud": 4, "purity": 96}, "quality": 10, "quality_100": 95,
        }
    ]
    edge_hosts = ["172.64.229.7:443"]
    data_off = output.build_outputs(sstp_sample, 1, 1, "test", cfg_off)
    data_on = output.build_outputs(sstp_sample, 1, 1, "test", cfg_on, direct=sec2, direct_state=st2)
    output.write_outputs(cfg_off, data_off, edge_hosts, direct_text=None)
    output.write_outputs(cfg_on, data_on, edge_hosts, direct_text=txt2)

    assert not os.path.exists(os.path.join(output.output_dir(cfg_off), "nodes-direct.txt"))
    assert os.path.exists(os.path.join(output.output_dir(cfg_on), "nodes-direct.txt"))
    for fname in ("nodes.txt", "nodes-lite.txt", "clash.yaml"):
        b_off = open(os.path.join(output.output_dir(cfg_off), fname), "rb").read()
        b_on = open(os.path.join(output.output_dir(cfg_on), fname), "rb").read()
        assert b_off == b_on, f"{fname} differs when ENABLE_DIRECT_NODES toggles!"


def test_global_pool_config_defaults_proxyscrape_v4_and_deterministic_md5_sampling():
    cfg = config.load_config(env={"CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@"})
    assert cfg.enable_resi_pool is False
    assert cfg.enable_proxifly is True
    assert cfg.enable_monosans is True
    assert cfg.enable_proxyscrape is True
    assert cfg.enable_trio666 is False
    assert cfg.enable_dpangestuw is False
    assert cfg.enable_gfpcom is False
    assert cfg.enable_proxmint is True
    assert cfg.pool_countries == []  # '*' 全球
    assert cfg.pool_sample_cap == 700
    assert cfg.pool_max_fraud == 30
    assert cfg.pool_sticky is True
    assert cfg.pool_drop_fails == 0  # auto: >=24h -> 2, else 1
    assert cfg.pool_country_fill == "pure"
    assert cfg.pool_fill_per_country == 1
    assert cfg.resi_pool_max_per_country == 3
    assert cfg.resi_pool_max_total == 40
    assert cfg.enable_direct_zmxoo is True
    assert cfg.enable_direct_vpntaiwan is True
    assert cfg.enable_direct_nirevil is True
    assert cfg.enable_direct_ermaozi is True
    assert cfg.enable_direct_4n0nymou3 is True
    assert cfg.enable_direct_roosterkid is True
    assert cfg.enable_direct_solispirit is False
    assert cfg.enable_direct_au1rxx is True
    assert cfg.direct_sample_cap == 350
    assert cfg.enable_sstp_extra is False
    assert cfg.enable_sstp_kaklaber is True
    assert cfg.enable_sstp_f0rc3run is False

    # ProxyScrape v4 JSON 解析: 只留 socks5/http/https, 过滤 socks4 & 私网 IP, 读取 ip_data.countryCode
    ps_payload = {
        "proxies": [
            {"protocol": "socks5", "ip": "119.93.87.10", "port": 1080, "ip_data": {"countryCode": "PH", "as": "AS9299 PLDT"}},
            {"protocol": "http", "ip": "180.34.95.10", "port": 8080, "ip_data": {"countryCode": "JP", "as": "AS4713 OCN"}},
            {"protocol": "socks4", "ip": "119.93.87.11", "port": 4145, "ip_data": {"countryCode": "PH"}},
            {"protocol": "http", "ip": "192.168.1.5", "port": 8080, "ip_data": {"countryCode": "US"}},
        ]
    }
    parsed = proxy_pool.parse_proxyscrape_v4_json(ps_payload)
    assert [(x["protocol"], x["host"], x["port"], x["label_country"], x["pool_source"]) for x in parsed] == [
        ("socks5", "119.93.87.10", 1080, "PH", "proxyscrape"),
        ("http", "180.34.95.10", 8080, "JP", "proxyscrape"),
    ]

    # 确定性 md5(协议://ip:port) 抽样: 无论输入顺序如何, 每次抽到完全相同的 N 个
    items = [
        {"protocol": "http", "host": f"203.0.113.{i}", "port": 8000 + i}
        for i in range(1, 51)
    ]
    sample_a = proxy_pool.sample_deterministic_md5(items, 10)
    sample_b = proxy_pool.sample_deterministic_md5(list(reversed(items)), 10)
    assert len(sample_a) == 10
    assert [x["host"] for x in sample_a] == [x["host"] for x in sample_b]
    # 确认按 md5 升序排列
    md5s = [proxy_pool.sample_md5_key(x) for x in sample_a]
    assert md5s == sorted(md5s)


def test_purity_pure_node_definition_and_tor_t1_rejection(monkeypatch):
    import asyncio

    # 1. 住宅 + fraud<=30 + ipapi.is 无 proxy/vpn/tor/abuser -> 纯净, flags_checked=True
    clean_res = {
        "residential": "residential",
        "purity": {
            "fraud": 12,
            "sources": {"ipapi_is": {"proxy": False, "vpn": False, "tor": False, "abuser": False}},
        },
    }
    ev_clean = purity.evaluate_pure_node(clean_res, max_fraud=30)
    assert ev_clean["is_pure"] is True and ev_clean["flags_checked"] is True

    # 2. fraud=31 > POOL_MAX_FRAUD(30) -> 非纯净
    high_f = dict(clean_res, purity={"fraud": 31, "sources": {"ipapi_is": {"proxy": False, "vpn": False, "tor": False, "abuser": False}}})
    assert purity.evaluate_pure_node(high_f, max_fraud=30)["is_pure"] is False

    # 3. ipapi.is 标任意 is_proxy / is_vpn / is_tor / is_abuser -> 非纯净
    for flag_k in ("proxy", "vpn", "tor", "abuser"):
        flagged = {
            "residential": "residential",
            "purity": {"fraud": 5, "sources": {"ipapi_is": {flag_k: True}}},
        }
        ev_f = purity.evaluate_pure_node(flagged, max_fraud=30)
        assert ev_f["is_pure"] is False and ev_f["flags_checked"] is True

    # 4. 机房即使 fraud=0 也非纯净
    dc = {"residential": "datacenter", "purity": {"fraud": 0, "sources": {"ipapi_is": {"proxy": False}}}}
    assert purity.evaluate_pure_node(dc, max_fraud=30)["is_pure"] is False

    # 5. 无 ipapi.is 响应 (无 key 被限流) -> 仅按前两条判定, flags_checked=False
    no_key = {"residential": "residential", "purity": {"fraud": 20, "sources": {"ip_api": {"hosting": False}}}}
    ev_nk = purity.evaluate_pure_node(no_key, max_fraud=30)
    assert ev_nk["is_pure"] is True and ev_nk["flags_checked"] is False

    # 6. Cloudflare trace 返回 loc=T1 (Tor 出口) 必须直接丢弃
    async def _fake_https_get(cand, host, path, **kw):
        if cand["host"] == "180.34.95.1":
            return {"ok": True, "status": 200, "body": "ip=180.34.95.1\nloc=T1\n", "cert_error": False}
        return {"ok": True, "status": 200, "body": "ip=180.34.95.2\nloc=JP\n", "cert_error": False}

    monkeypatch.setattr(proxy_pool, "https_get_via_proxy", _fake_https_get)
    cands = [
        {"node_id": "rp:tor", "protocol": "socks5", "host": "180.34.95.1", "port": 1080},
        {"node_id": "rp:jp", "protocol": "socks5", "host": "180.34.95.2", "port": 1080},
    ]
    passed, cert_bad = asyncio.run(proxy_pool.exit_test_batch_async(cands))
    assert cert_bad == []
    assert [c["host"] for c in passed] == ["180.34.95.2"]


def test_state_drop_fails_by_alive_hours_and_exit_ip_change_reset():
    hist: dict = {}
    t0 = 1_750_000_000

    # 1. 短命节点 (alive_hours < 24): 连续 2 次 (>=10min) 发布, 失败 1 次即下线
    state.record_resi_pool_outcome(hist, "rp:young", ok=True, now=t0, exit_ip="1.1.1.1")
    r_pub = state.record_resi_pool_outcome(hist, "rp:young", ok=True, now=t0 + 1800, exit_ip="1.1.1.1")
    assert r_pub["published"] is True and r_pub["alive_hours"] == 0.5
    r_drop = state.record_resi_pool_outcome(hist, "rp:young", ok=False, now=t0 + 3600)
    assert r_drop["published"] is False

    # 2. 长寿节点 (alive_hours >= 24): 自动给 2 次连续失败宽限, 第 1 次失败仍保留, 第 2 次失败才下线
    state.record_resi_pool_outcome(hist, "rp:vet", ok=True, now=t0, exit_ip="2.2.2.2")
    for h in range(1, 26):
        r_ok = state.record_resi_pool_outcome(hist, "rp:vet", ok=True, now=t0 + h * 3600, exit_ip="2.2.2.2")
    assert r_ok["published"] is True and r_ok["alive_hours"] >= 24.0
    r_f1 = state.record_resi_pool_outcome(hist, "rp:vet", ok=False, now=t0 + 26 * 3600)
    assert r_f1["published"] is True and r_f1["fail_streak"] == 1  # 第 1 次失败宽限保留!
    r_f2 = state.record_resi_pool_outcome(hist, "rp:vet", ok=False, now=t0 + 27 * 3600)
    assert r_f2["published"] is False and r_f2["fail_streak"] == 2  # 第 2 次连续失败下线!

    # 3. 出口 IP 变化 -> 当成新节点重新计时 (重置 alive_hours=0, published=False, exit_ip_changed=True)
    state.record_resi_pool_outcome(hist, "rp:rot", ok=True, now=t0, exit_ip="3.3.3.3")
    r_rot_pub = state.record_resi_pool_outcome(hist, "rp:rot", ok=True, now=t0 + 3600, exit_ip="3.3.3.3")
    assert r_rot_pub["published"] is True and r_rot_pub["alive_hours"] == 1.0
    r_changed = state.record_resi_pool_outcome(hist, "rp:rot", ok=True, now=t0 + 7200, exit_ip="4.4.4.4")
    assert r_changed["exit_ip_changed"] is True
    assert r_changed["published"] is False
    assert r_changed["alive_hours"] == 0.0
    assert r_changed["first_seen"] == t0 + 7200
    assert r_changed["seen"] == 1


def test_pool_sort_key_sticky_and_country_fill_replacement():
    # 1. 排序键验证: 纯净 -> uptime_ratio 高 -> alive_hours 长 -> 欺诈分低 -> Q 高 -> 延迟低
    n_pure_high_up = {"node_id": "a", "is_pure": True, "uptime_ratio": 0.95, "alive_hours": 10.0, "purity": {"fraud": 20}, "quality": 8, "latency_ms": 500}
    n_pure_low_up = {"node_id": "b", "is_pure": True, "uptime_ratio": 0.80, "alive_hours": 40.0, "purity": {"fraud": 2}, "quality": 10, "latency_ms": 100}
    n_pure_long = {"node_id": "c", "is_pure": True, "uptime_ratio": 0.95, "alive_hours": 30.0, "purity": {"fraud": 25}, "quality": 8, "latency_ms": 900}
    n_pure_low_f = {"node_id": "d", "is_pure": True, "uptime_ratio": 0.95, "alive_hours": 30.0, "purity": {"fraud": 5}, "quality": 9, "latency_ms": 900}
    n_nonpure = {"node_id": "e", "is_pure": False, "uptime_ratio": 1.0, "alive_hours": 100.0, "purity": {"fraud": 0}, "quality": 10, "latency_ms": 50}

    ordered = sorted([n_nonpure, n_pure_low_up, n_pure_high_up, n_pure_long, n_pure_low_f], key=output.pool_node_sort_key)
    assert [n["node_id"] for n in ordered] == ["d", "c", "a", "b", "e"]

    # 2. POOL_STICKY=1: 已发布老纯净节点不被更快的新纯净节点挤掉; 但老非纯净节点会被新纯净节点立即替换!
    old_pure = {"node_id": "old_p", "country_code": "JP", "is_pure": True, "was_published": True, "uptime_ratio": 0.8, "alive_hours": 5.0, "purity": {"fraud": 20}, "quality": 8, "latency_ms": 800}
    new_pure = {"node_id": "new_p", "country_code": "JP", "is_pure": True, "was_published": False, "uptime_ratio": 1.0, "alive_hours": 2.0, "purity": {"fraud": 2}, "quality": 10, "latency_ms": 100}
    sel_sticky, st_sticky = output.select_pool_nodes([old_pure, new_pure], max_per_country=1, max_total=5, fill_mode="pure", sticky=True)
    assert [n["node_id"] for n in sel_sticky] == ["old_p"]
    assert st_sticky["retained_old"] == 1 and st_sticky["replaced_old"] == 0

    sel_nosticky, st_nosticky = output.select_pool_nodes([old_pure, new_pure], max_per_country=1, max_total=5, fill_mode="pure", sticky=False)
    assert [n["node_id"] for n in sel_nosticky] == ["new_p"]
    assert st_nosticky["replaced_old"] == 1

    # 3. POOL_COUNTRY_FILL=pure vs fill + 纯净出现立即替换老 fill 节点
    dc_de_1 = {"node_id": "de_dc1", "country_code": "DE", "is_pure": False, "was_published": True, "uptime_ratio": 0.9, "alive_hours": 12.0, "purity": {"fraud": 25}, "quality": 6, "latency_ms": 200}
    dc_de_2 = {"node_id": "de_dc2", "country_code": "DE", "is_pure": False, "was_published": False, "uptime_ratio": 1.0, "alive_hours": 1.0, "purity": {"fraud": 10}, "quality": 7, "latency_ms": 150}
    dc_de_badf = {"node_id": "de_bad", "country_code": "DE", "is_pure": False, "was_published": False, "uptime_ratio": 1.0, "alive_hours": 1.0, "purity": {"fraud": 60}, "quality": 4, "latency_ms": 100}

    # pure 模式: DE 无纯净节点 -> 不发布
    sel_pure, _ = output.select_pool_nodes([dc_de_1, dc_de_2, dc_de_badf], max_per_country=3, max_total=10, fill_mode="pure")
    assert sel_pure == []

    # fill 模式: DE 仅补 POOL_FILL_PER_COUNTRY=1 个 (且老 fill 优先于新 fill, fraud>45 丢弃)
    sel_fill, st_fill = output.select_pool_nodes([dc_de_1, dc_de_2, dc_de_badf], max_per_country=3, max_total=10, fill_mode="fill", fill_per_country=1, max_fraud_fill=45, sticky=True)
    assert [n["node_id"] for n in sel_fill] == ["de_dc1"]
    assert sel_fill[0]["is_fill"] is True
    assert st_fill["fill_count"] == 1 and st_fill["retained_old"] == 1

    # 出现 DE 纯净新节点 -> 立即替换老 fill 节点 (即使 POOL_STICKY=1)!
    pure_de = {"node_id": "de_pure", "country_code": "DE", "is_pure": True, "was_published": False, "uptime_ratio": 0.9, "alive_hours": 1.0, "purity": {"fraud": 15}, "quality": 9, "latency_ms": 300}
    sel_rep, st_rep = output.select_pool_nodes([dc_de_1, pure_de], max_per_country=3, max_total=10, fill_mode="fill", fill_per_country=1, max_fraud_fill=45, sticky=True)
    assert [n["node_id"] for n in sel_rep] == ["de_pure"]
    assert sel_rep[0]["is_fill"] is False
    assert st_rep["replaced_old"] == 1 and st_rep["fill_count"] == 0 and st_rep["pure_count"] == 1


def test_direct_multisource_deterministic_sampling_and_fill_mode(monkeypatch, tmp_path):
    # 1. 注释行 (# / //) 过滤 (NiREvil / 4n0nymou3 格式) + 确定性 DIRECT_SAMPLE_CAP 抽样
    raw_txt = "# profile-title: base64:abc\n//profile-title: base64:xyz\nvless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=tcp&security=tls#a\n"
    links = direct._decode_maybe_base64_links(raw_txt)
    assert len(links) == 1 and links[0].startswith("vless://")

    sample_pool = [{"node_id": f"dir:{i:04x}", "host": f"1.2.3.{i}"} for i in range(1, 30)]
    s1 = direct.sample_direct_source_items(sample_pool, 5)
    s2 = direct.sample_direct_source_items(list(reversed(sample_pool)), 5)
    assert [x["node_id"] for x in s1] == [x["node_id"] for x in s2] == [f"dir:{i:04x}" for i in range(1, 6)]

    # 2. POOL_COUNTRY_FILL=fill 在直连模式点亮多国机房节点 (每国补 1 个 fraud<=45), 不设 DIRECT_RESIDENTIAL_ONLY 时自动跟随
    cfg_fill = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "PUBLIC_DIR": str(tmp_path / "fill"),
            "ENABLE_DIRECT_NODES": "1",
            "POOL_COUNTRY_FILL": "fill",
            "POOL_FILL_PER_COUNTRY": "1",
            "MAX_FRAUD_SCORE": "45",
            "DIRECT_SUB_B64": "0",
        }
    )
    assert cfg_fill.direct_fill_mode == "fill"

    # 若显式设 DIRECT_RESIDENTIAL_ONLY=1, 等价于直连部分强制 pure
    cfg_force_pure = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "ENABLE_DIRECT_NODES": "1",
            "POOL_COUNTRY_FILL": "fill",
            "DIRECT_RESIDENTIAL_ONLY": "1",
        }
    )
    assert cfg_force_pure.direct_fill_mode == "pure"

    raw_cands = []
    for idx, (ip_s, cc_s) in enumerate([("45.10.1.1", "DE"), ("45.10.1.2", "DE"), ("45.20.1.1", "AE")]):
        ln = f"anytls://pw{idx}@{ip_s}:443/?sni=s{idx}.example.com#n{idx}"
        p = direct.link_to_clash(ln)
        raw_cands.append({
            "node_id": direct.direct_node_id(p), "direct_source": "nirevil", "protocol": "anytls",
            "transport": "tcp", "host": ip_s, "port": 443, "link": ln, "proxy": p, "_cc": cc_s,
        })

    monkeypatch.setattr(direct, "ensure_mihomo_binary", lambda c: "/fake/mihomo")
    monkeypatch.setattr(direct, "collect_direct_candidates", lambda c, s: (list(raw_cands), {}))
    monkeypatch.setattr(
        direct,
        "probe_via_mihomo",
        lambda mbin, items, **kw: [
            dict(it, success=True, status="success", latency_ms=150, worker_latency_ms=150,
                 country_code=it["_cc"], country=it["_cc"], exit={"ip": it["host"], "country_code": it["_cc"], "country": it["_cc"]})
            for it in items
        ],
    )

    def _fake_ann(items, hist, c):
        for it in items:
            it["purity"] = {"schema": 2, "fraud": 20, "purity": 80, "asn": 14061, "org": "DigitalOcean", "sources": {"ip_api": {"asn": 14061, "hosting": True}}}
            it["residential"] = "datacenter"
            it["quality"] = 6
            it["quality_100"] = 62
        return len(items)

    monkeypatch.setattr(purity, "annotate", _fake_ann)
    t0 = 1_750_000_000
    _, _, st1 = direct.collect_and_verify(cfg_fill, checker.make_session(2), {}, "", {}, now=t0)
    txt2, sec2, _ = direct.collect_and_verify(cfg_fill, checker.make_session(2), st1, "", {}, now=t0 + 3600)
    assert txt2 is not None
    # DE 有 2 个机房节点但 fill 每国只补 1 个 + AE 补 1 个 -> 共 2 个国家被点亮!
    assert sec2["stats"]["published"] == 2
    assert sec2["stats"]["published_fill"] == 2
    assert {n["exit_country"] for n in sec2["nodes"]} == {"DE", "AE"}
    assert all(n["is_fill"] is True and n["is_pure"] is False for n in sec2["nodes"])


def test_proxmint_full_fetch_without_sampling_and_au1rxx_country_gap_full(monkeypatch):
    # 1. proxmint: 全量测 (不受 POOL_SAMPLE_CAP 抽样上限截断), 同时支持 bare ip:port 与 proto://ip:port
    cfg_pm = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "ENABLE_RESI_POOL": "1",
            "ENABLE_PROXIFLY": "0",
            "ENABLE_MONOSANS": "0",
            "ENABLE_PROXYSCRAPE": "0",
            "ENABLE_PROXMINT": "1",
            "POOL_SAMPLE_CAP": "50",
        }
    )
    fake_pm_files = {
        proxy_pool.PROXMINT_URLS[0][1]: [f"180.34.1.{i}:1080" for i in range(1, 41)],
        proxy_pool.PROXMINT_URLS[1][1]: [f"http://180.34.2.{i}:8080" for i in range(1, 31)],
        proxy_pool.PROXMINT_URLS[2][1]: [f"180.34.3.{i}:8443" for i in range(1, 16)],
    }
    monkeypatch.setattr(proxy_pool, "_stream_lines", lambda url, session, timeout: fake_pm_files.get(url))
    pm_items = proxy_pool.fetch_all_sources(cfg_pm, checker.make_session(2))
    # 40 + 30 + 15 = 85 > POOL_SAMPLE_CAP(50), 必须全量保留不被抽样截断!
    assert len(pm_items) == 85
    assert sum(1 for x in pm_items if x["protocol"] == "socks5") == 40
    assert sum(1 for x in pm_items if x["protocol"] == "http") == 30
    assert sum(1 for x in pm_items if x["protocol"] == "https") == 15
    assert all(x["pool_source"] == "proxmint" for x in pm_items)

    # 2. Au1rxx: country-gap 全量保留, all-verified + network-isp 合并去重后走 DIRECT_SAMPLE_CAP
    cfg_au = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "ENABLE_DIRECT_NODES": "1",
            "ENABLE_DIRECT_ZMXOO": "0",
            "ENABLE_DIRECT_VPNTAIWAN": "0",
            "ENABLE_DIRECT_NIREVIL": "0",
            "ENABLE_DIRECT_ERMAOZI": "0",
            "ENABLE_DIRECT_4N0NYMOU3": "0",
            "ENABLE_DIRECT_ROOSTERKID": "0",
            "ENABLE_DIRECT_SOLISPIRIT": "0",
            "ENABLE_DIRECT_AU1RXX": "1",
            "DIRECT_SAMPLE_CAP": "20",
        }
    )
    # 25 条 country-gap + 60 条 all-verified/network-isp (其中 5 条与 country-gap 重复)
    gap_pairs = [
        ("au1rxx", f"anytls://gap{i}@45.10.1.{i}:443/?sni=g{i}.example.com#gap{i}")
        for i in range(1, 26)
    ]
    main_pairs = list(gap_pairs[:5]) + [
        ("au1rxx", f"anytls://main{i}@45.20.1.{i}:443/?sni=m{i}.example.com#main{i}")
        for i in range(1, 56)
    ]
    monkeypatch.setattr(direct, "fetch_au1rxx_links", lambda c, s: (main_pairs, gap_pairs))
    cands, _ = direct.collect_direct_candidates(cfg_au, checker.make_session(2))
    # 25 条 country-gap 全量 + 20 条 sampled main = 45 条
    assert len(cands) == 45
    hosts = {c["host"] for c in cands}
    assert all(f"45.10.1.{i}" in hosts for i in range(1, 26))


def test_sstp_extra_parse_doh_dedupe_purity_ranking_and_off_invariance(monkeypatch, caplog, tmp_path):
    # 1. `国家 | host:port` 与 `国家\thost:port` 解析 (含域名、含重复端口、跳过非法与私网)
    raw_lines = [
        "# comment",
        "Japan | 180.34.95.10:443",
        "Japan | 180.34.95.10:995",         # 同 IP 不同端口保留
        "Japan | 180.34.95.10:443",         # 完全重复 (host, port) 去重
        "Bulgaria | vpn935230707.opengw.net:1817",
        "Bulgaria\tvpn935230707.opengw.net:443",
        "Broken | no-port-here",
        "Local | 192.168.1.1:443",          # 私网 IP 丢弃
        "BadPort | 180.34.95.11:99999",
    ]
    parsed = sstp_extra.parse_sstp_list_lines(raw_lines, source_name="f0rc3run")
    assert [(x["raw_host"], x["port"], x["is_ipv4"], x["label_country"]) for x in parsed] == [
        ("180.34.95.10", 443, True, "Japan"),
        ("180.34.95.10", 995, True, "Japan"),
        ("vpn935230707.opengw.net", 1817, False, "Bulgaria"),
        ("vpn935230707.opengw.net", 443, False, "Bulgaria"),
    ]

    # 2. DoH 解析: 成功转 IPv4 并生成 sstp:// 链接; DoH 解析失败时丢弃该行 (绝不走本机 DNS)
    doh_cands = [
        {"raw_host": "ok.opengw.net", "host": "ok.opengw.net", "port": 443, "ip": "", "is_ipv4": False, "label_country": "JP", "sstp_source": "f0rc3run"},
        {"raw_host": "ok.opengw.net", "host": "ok.opengw.net", "port": 1817, "ip": "", "is_ipv4": False, "label_country": "JP", "sstp_source": "f0rc3run"},
        {"raw_host": "dead.opengw.net", "host": "dead.opengw.net", "port": 443, "ip": "", "is_ipv4": False, "label_country": "KR", "sstp_source": "f0rc3run"},
    ]

    def _fake_resolve(hosts, session, cache, timeout=5.0):
        cache["ok.opengw.net"] = ["180.34.95.20"]
        cache["dead.opengw.net"] = []  # DoH 失败!

    monkeypatch.setattr(vpntaiwan, "_resolve_hosts_parallel", _fake_resolve)
    resolved, doh_failed = sstp_extra.resolve_candidates_doh(doh_cands, checker.make_session(2))
    assert doh_failed == 1
    # 域名经 DoH 解析为 ip (供去重与直接探测), 但保留原 *.opengw.net 域名给 Cloudflare Worker TLS 校验
    assert [(r["ip"], r["host"], r["port"], r["link"]) for r in resolved] == [
        ("180.34.95.20", "ok.opengw.net", 443, "sstp://vpn:vpn@ok.opengw.net:443"),
        ("180.34.95.20", "ok.opengw.net", 1817, "sstp://vpn:vpn@ok.opengw.net:1817"),
    ]

    # 3. 开关默认关 (ENABLE_SSTP_EXTRA=0) 时不发网络请求、输出逐字节一致
    cfg_off = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "PUBLIC_DIR": str(tmp_path / "sstp_off"),
        }
    )
    assert cfg_off.enable_sstp_extra is False
    monkeypatch.setattr(
        sstp_extra,
        "_fetch_source_lines",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("ENABLE_SSTP_EXTRA=0 不允许拉取网络!")),
    )
    off_nodes, off_stats = sstp_extra.collect_and_verify(cfg_off, checker.make_session(2))
    assert off_nodes == [] and off_stats == {}

    # 4. 端到端: 单源失败 (f0rc3run 404) 不影响 kaklaber; 与 VPN Gate 按 IP 去重;
    #    同 IP 多端口只留探测通过的第一个; 按 POOL_MAX_FRAUD=30 过滤高欺诈与机房;
    #    每国上限 RESI_POOL_MAX_PER_COUNTRY=1; 排在代理池前面!
    cfg_on = config.load_config(
        env={
            "CHECK_WORKER": "https://w.example/check?sstp=vpn:vpn@",
            "ENABLE_SSTP_EXTRA": "1",
            "ENABLE_SSTP_KAKLABER": "1",
            "ENABLE_SSTP_F0RC3RUN": "1",
            "POOL_MAX_FRAUD": "30",
            "RESI_POOL_MAX_PER_COUNTRY": "1",
        }
    )
    kaklaber_lines = [
        "Japan | 180.34.95.1:443",    # 与 VPN Gate 已通过 IP 重叠 -> 去重跳过!
        "Japan | 180.34.95.2:1817",   # 探测失败
        "Japan | 180.34.95.2:443",    # 同 IP 第一个探测通过 -> 纯净住宅 JP #1
        "Japan | 180.34.95.2:995",    # 同 IP 第二个端口 -> 必须被 IP 去重丢弃!
        "Japan | 180.34.95.3:443",    # 纯净住宅 JP #2 -> 受 RESI_POOL_MAX_PER_COUNTRY=1 截断
        "Korea | 112.150.10.1:443",   # 欺诈分 F38 > POOL_MAX_FRAUD(30) -> 丢弃!
        "Korea | 112.150.10.2:443",   # 机房 AS15169 -> 丢弃!
        "France | 88.160.10.1:443",   # 纯净住宅 FR -> 纳入!
    ]

    def _fake_fetch(url, session, timeout):
        if "Kaklaber" in url:
            return kaklaber_lines
        return None  # 模拟 F0rc3Run 404/超时

    monkeypatch.setattr(sstp_extra, "_fetch_source_lines", _fake_fetch)

    def _fake_probe(host, port, timeout):
        if (host, int(port)) == ("180.34.95.2", 1817):
            raise OSError("refused")
        return 45.0, b"HTTP/1.1 200 OK\r\n"

    monkeypatch.setattr(checker, "probe_sstp", _fake_probe)

    node_meta = {
        "180.34.95.2": ("JP", 4713, "OCN", "residential", 8, 10),
        "180.34.95.3": ("JP", 4713, "OCN", "residential", 15, 9),
        "112.150.10.1": ("KR", 4766, "KT Corporation", "residential", 38, 7),
        "112.150.10.2": ("KR", 15169, "Google LLC", "datacenter", 5, 6),
        "88.160.10.1": ("FR", 12322, "Free SAS", "residential", 10, 9),
    }

    def _fake_check_all(nodes, session, cfg):
        out = []
        for n in nodes:
            cc, asn, org, _, _, _ = node_meta[n["ip"]]
            rec = dict(n)
            rec.update({
                "success": True, "status": "success", "latency_ms": 2400, "worker_latency_ms": 2400, "jitter_ms": 80,
                "country_code": cc, "country": cc,
                "exit": {"ip": n["ip"], "country_code": cc, "country": cc, "asn": asn, "org": org, "is_datacenter": asn == 15169},
            })
            out.append(rec)
        return out

    def _fake_annotate(items, hist, cfg):
        for it in items:
            cc, asn, org, kind, fraud, q = node_meta[it["ip"]]
            it["residential"] = kind
            it["purity"] = {
                "schema": 2, "fraud": fraud, "purity": 100 - fraud, "asn": asn, "org": org,
                "sources": {"ip_api": {"asn": asn, "country_code": cc, "org": org, "hosting": kind == "datacenter"}},
            }
            it["quality"] = q
            it["quality_100"] = q * 10
        return len(items)

    monkeypatch.setattr(checker, "check_all", _fake_check_all)
    monkeypatch.setattr(purity, "annotate", _fake_annotate)

    with caplog.at_level(logging.INFO):
        extra_nodes, extra_stats = sstp_extra.collect_and_verify(
            cfg_on,
            checker.make_session(2),
            vpngate_passing_ips={"180.34.95.1"},
            vpngate_known_ips={"180.34.95.1"},
        )

    assert len(extra_nodes) == 2  # JP(1, capped from 2) + FR(1); KR 高欺诈与机房均被过滤!
    assert {(n["ip"], n["port"], n["country_code"]) for n in extra_nodes} == {
        ("180.34.95.2", 443, "JP"),
        ("88.160.10.1", 443, "FR"),
    }
    assert all(n["public_subscription"] is False and n["is_pure"] is True for n in extra_nodes)
    assert extra_stats["by_source"]["kaklaber"]["vpngate_overlap"] == 1
    assert extra_stats["by_source"]["kaklaber"]["pure"] == 3
    assert extra_stats["by_source"]["kaklaber"]["published"] == 2
    assert any("[SSTP源:kaklaber]" in rec.message and "与VPN Gate重叠=1" in rec.message for rec in caplog.records)

    # 校验排序优先级: 纯净 SSTP (sstp_extra) 严格排在代理池 (resi_pool) 前面!
    pool_node = {
        "host": "180.34.95.99", "port": 1080, "link": "socks5://180.34.95.99:1080",
        "country_code": "JP", "country": "日本", "residential": "residential",
        "is_pure": True, "uptime_ratio": 1.0, "alive_hours": 50.0,
        "purity": {"fraud": 1, "purity": 99}, "quality": 10, "worker_latency_ms": 1000,
        "source_type": "resi_pool", "public_subscription": True,
    }
    jp_extra = next(n for n in extra_nodes if n["country_code"] == "JP")
    entries = output.format_node_entries([pool_node, jp_extra], ["172.64.229.7:443"])
    assert entries[0]["landing_url"] == "sstp://vpn:vpn@180.34.95.2:443"
    assert entries[0]["label"] == "日本-住宅-01-F8-Q10"
    assert entries[1]["landing_url"] == "socks5://180.34.95.99:1080"
    assert entries[1]["label"] == "日本-住宅-02-F1-Q10"

    # 5. 同 IP 同时出现在纯 IP 源 (kaklaber) 与域名源 (f0rc3run *.opengw.net) 时,
    #    域名项优先胜出去重 (保证 Cloudflare Worker TLS SNI 校验通过)!
    monkeypatch.setattr(
        sstp_extra,
        "_fetch_source_lines",
        lambda url, session, timeout=30.0: ["Japan | 180.34.95.2:443"] if "Kaklaber" in url else ["Japan | vpn2.opengw.net:443"],
    )
    monkeypatch.setattr(
        vpntaiwan,
        "_resolve_hosts_parallel",
        lambda hosts, session, cache, timeout=5.0: cache.update({"vpn2.opengw.net": ["180.34.95.2"]}),
    )
    dom_nodes, _ = sstp_extra.collect_and_verify(cfg_on, checker.make_session(2))
    assert len(dom_nodes) == 1
    assert dom_nodes[0]["host"] == "vpn2.opengw.net"
    assert dom_nodes[0]["link"] == "sstp://vpn:vpn@vpn2.opengw.net:443"
    assert dom_nodes[0]["sstp_source"] == "f0rc3run"


