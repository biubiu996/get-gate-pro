"""get-gate-pro 核心筛选、评分、CF 入口校验与轻量 Mihomo 导出单元测试."""

from __future__ import annotations

import base64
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
        {"host": "good.opengw.net", "port": 443, "success": True, "worker_latency_ms": 3500, "jitter_ms": 200, "exit": {"ip": "1.2.3.4"}},
        {"host": "slow.opengw.net", "port": 443, "success": True, "worker_latency_ms": 5200, "jitter_ms": 200, "exit": {"ip": "1.2.3.5"}},
        {"host": "flappy.opengw.net", "port": 443, "success": True, "worker_latency_ms": 3500, "jitter_ms": 1600, "exit": {"ip": "1.2.3.6"}},
        {"host": "noip.opengw.net", "port": 443, "success": True, "worker_latency_ms": 300, "jitter_ms": 20, "exit": None},
    ]
    dropped = checker.filter_usable_results(results, {}, cfg)
    assert dropped == {"high_latency": 1, "high_jitter": 1, "no_exit_ip": 1}
    assert [r["host"] for r in results if r["success"]] == ["good.opengw.net"]


def test_experience_ranking_beats_slow_zero_fraud_node():
    fast_clean = {
        "host": "fast.opengw.net", "port": 443, "residential": "residential",
        "speed_mbps": 120.0, "sessions": 6, "uptime_min": 1800,
        "worker_latency_ms": 240, "latency_ms": 240, "jitter_ms": 30,
        "purity": {"purity": 92, "scamalytics": 8}, "stability_rate": 1.0,
    }
    slow_zero_fraud = {
        "host": "snail.opengw.net", "port": 443, "residential": "residential",
        "speed_mbps": 2.0, "sessions": 70, "uptime_min": 40,
        "worker_latency_ms": 5100, "latency_ms": 5100, "jitter_ms": 900,
        "purity": {"purity": 100, "scamalytics": 0}, "stability_rate": 0.5,
    }
    fast_clean["quality_100"] = purity.quality_score_100(fast_clean)
    slow_zero_fraud["quality_100"] = purity.quality_score_100(slow_zero_fraud)
    assert fast_clean["quality_100"] > slow_zero_fraud["quality_100"] + 25
    ordered = sorted([slow_zero_fraud, fast_clean], key=output._node_sort_key)
    assert ordered[0]["host"] == "fast.opengw.net"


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
    for code, cname in [("JP", "Japan"), ("KR", "Korea"), ("US", "United States")]:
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
    data = output.build_outputs(results, 45, 45, "test", cfg)
    assert data["stats"]["success"] == 12
    assert all(g["count"] <= 5 for g in data["countries"].values())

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
