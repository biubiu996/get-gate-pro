#!/usr/bin/env python3
"""本机实测 Cloudflare 优选 IP 辅助工具 (零额外依赖).

两种用法:
  1. 导入 XIU2/CloudflareSpeedTest 实测结果 (推荐最高精度):
       uv run python tools/local_cf_bench.py --csv result.csv --top 12

  2. 直接以公共优选源为候选池, 在当前本机网络做 3 样本 TCP+TLS+Trace 实测选优:
       uv run python tools/local_cf_bench.py --bench --top 12
     若本机开着 Clash/Mihomo TUN, 在 macOS 上加 --interface en0 直接绕过 TUN 测真实物理宽带直连延迟:
       uv run python tools/local_cf_bench.py --bench --interface en0 --top 12

输出结果可直接填入环境变量或 GitHub Actions Variable `LOCAL_CF_IPS`, 作为最高优先级入口 (Tier 1).
"""

from __future__ import annotations

import argparse
import os
import platform
import socket
import ssl
import statistics
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

import config  # noqa: E402
import edge  # noqa: E402

_MACOS_IP_BOUND_IF = 25


def _bind_interface(sock: socket.socket, interface: str) -> None:
    """将 socket 绑定到物理网卡 (macOS IP_BOUND_IF / Linux SO_BINDTODEVICE), 绕过 TUN 测真实宽带."""
    if not interface:
        return
    sysname = platform.system().lower()
    if sysname == "darwin":
        if_index = socket.if_nametoindex(interface)
        sock.setsockopt(socket.IPPROTO_IP, _MACOS_IP_BOUND_IF, struct.pack("I", if_index))
    elif sysname == "linux":
        sock.setsockopt(socket.SOL_SOCKET, 25, (interface + "\0").encode())


def _probe_once(ip: str, port: int, timeout: float, interface: str) -> tuple[float, str] | None:
    """对单个 CF Anycast IP 执行一次 TCP+TLS+HTTP /cdn-cgi/trace 实测, 返回 (耗时ms, colo)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        if interface:
            _bind_interface(raw, interface)
        raw.connect((ip, port))
        with ctx.wrap_socket(raw, server_hostname="cloudflare.com") as tls:
            req = (
                "GET /cdn-cgi/trace HTTP/1.1\r\n"
                "Host: cloudflare.com\r\n"
                "Connection: close\r\n\r\n"
            )
            tls.sendall(req.encode())
            data = tls.recv(1024).decode("utf-8", errors="ignore")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if "HTTP/" not in data:
                return None
            colo = "-"
            for line in data.splitlines():
                if line.startswith("colo="):
                    colo = line.split("=", 1)[1].strip()
                    break
            return elapsed_ms, colo
    except Exception:
        return None
    finally:
        try:
            raw.close()
        except Exception:
            pass


def benchmark_candidates(
    endpoints: list[str],
    votes: dict[str, int],
    *,
    samples: int = 3,
    timeout: float = 2.5,
    interface: str = "",
    concurrency: int = 12,
) -> list[dict[str, object]]:
    """在本机网络上对公共候选池执行多样本实测 (串行单IP多样本, 适度并发避免热点拥塞)."""
    ip_targets: list[tuple[str, str, int]] = []
    seen_ips: set[str] = set()
    for ep in endpoints:
        host, port = edge._split_host_port(ep)
        if not edge.is_cloudflare_ip(host) or host in seen_ips:
            continue
        seen_ips.add(host)
        ip_targets.append((ep, host, port))

    def _run_one(item: tuple[str, str, int]) -> dict[str, object] | None:
        ep, ip, port = item
        times: list[float] = []
        colo = "-"
        for _ in range(samples):
            res = _probe_once(ip, port, timeout, interface)
            if res is not None:
                ms, c = res
                times.append(ms)
                if c != "-":
                    colo = c
        if not times:
            return None
        loss = round(1.0 - len(times) / samples, 2)
        med = round(statistics.median(times), 1)
        jitter = round(max(times) - min(times), 1) if len(times) > 1 else 0.0
        return {
            "endpoint": ep,
            "ip": ip,
            "colo": colo,
            "loss": loss,
            "median_ms": med,
            "jitter_ms": jitter,
            "votes": votes.get(ep, 1),
        }

    results: list[dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_run_one, item) for item in ip_targets]
        for fut in as_completed(futures):
            row = fut.result()
            if row is not None:
                results.append(row)

    results.sort(
        key=lambda r: (
            float(r["loss"]),
            float(r["median_ms"]),
            float(r["jitter_ms"]),
            -int(r["votes"]),
        )
    )
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="导入 XIU2 CloudflareSpeedTest 或本机实测 CF 优选候选池")
    parser.add_argument("--csv", default="", help="XIU2/CloudflareSpeedTest 导出的 result.csv 路径")
    parser.add_argument("--bench", action="store_true", help="拉取公共优选池并在本机实测 TCP+TLS+Trace 延迟")
    parser.add_argument("--interface", default="", help="绑定物理网卡绕过 TUN (如 macOS 的 en0)")
    parser.add_argument("--top", type=int, default=12, help="输出前 N 个最优入口 (默认 12)")
    parser.add_argument("--limit", type=int, default=60, help="最多参与本机实测的公共候选数量 (默认 60)")
    parser.add_argument("--samples", type=int, default=3, help="单 IP 采样次数 (默认 3)")
    parser.add_argument("--max-loss", type=float, default=0.10, help="最大允许丢包率 (默认 0.10)")
    parser.add_argument("--out", default="", help="可选: 将结果写入文件 (一行一个 IP)")
    args = parser.parse_args()

    if not args.csv and not args.bench:
        parser.print_help()
        return 1

    selected_ips: list[str] = []
    if args.csv:
        with open(args.csv, "r", encoding="utf-8-sig") as fh:
            eps = edge.parse_cfst_csv(fh.read(), max_loss=args.max_loss)
        selected_ips = [edge._split_host_port(ep)[0] for ep in eps[: args.top]]
        print(f"从 {args.csv} 解析到 {len(eps)} 个低丢包真 CF IP, 取 Top {len(selected_ips)}:")
    else:
        cfg = config.load_config(env={**os.environ, "CHECK_WORKER": "https://placeholder.invalid/"})
        ranked, votes = edge.fetch_optimal_api_endpoints_with_votes(cfg.optimal_apis, cfg.optimal_api_timeout)
        candidates = ranked[: args.limit]
        print(f"公共优选池共 {len(ranked)} 个真 CF 端点, 本机实测前 {len(candidates)} 个 (interface={args.interface or 'default'})...")
        rows = benchmark_candidates(
            candidates,
            votes,
            samples=args.samples,
            interface=args.interface,
        )
        good = [r for r in rows if float(r["loss"]) <= args.max_loss][: args.top]
        print(f"{'Rank':>4s} {'IP':16s} {'Colo':5s} {'Median':>8s} {'Jitter':>8s} {'Loss':>6s} {'Votes':>5s}")
        for idx, r in enumerate(good, 1):
            print(
                f"{idx:4d} {str(r['ip']):16s} {str(r['colo']):5s} "
                f"{float(r['median_ms']):7.1f}ms {float(r['jitter_ms']):7.1f}ms "
                f"{float(r['loss'])*100:5.0f}% {int(r['votes']):5d}"
            )
        selected_ips = [str(r["ip"]) for r in good]

    if not selected_ips:
        print("未测得可用 CF IP, 请检查网络或放宽 --max-loss", file=sys.stderr)
        return 2

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(selected_ips) + "\n")
        print(f"\n已写入: {args.out}")

    print("\n可直接配置到环境变量或 GitHub Actions Variable `LOCAL_CF_IPS`:")
    print(",".join(selected_ips))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
