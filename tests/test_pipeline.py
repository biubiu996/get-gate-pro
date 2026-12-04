"""get-gate-pro 核心筛选、评分、CF 入口校验与轻量 Mihomo 导出单元测试."""

from __future__ import annotations

import base64
import logging
import os
import subprocess
import tempfile

import checker
import clash_export
import config
import edge
import output
import purity
import sources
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
