from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from tls_scanner.intel import (
    build_resolver,
    collect_domain_intel,
    collect_ip_intel,
    resolve_target,
)
from tls_scanner.models import ScanReport
from tls_scanner.neighbors import (
    collect_neighbors,
    collect_network_neighbors,
    collect_scope_neighbors_for_ip_intel,
)
from tls_scanner.progress import ProgressReporter
from tls_scanner.render import render_report
from tls_scanner.tlsprobe import (
    parse_port_spec,
    require_openssl,
    scan_open_ports,
    scan_tls_on_ports,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls-scanner",
        description="TLS/STARTTLS scanner for IP addresses and domains.",
    )
    parser.add_argument("target", help="IP address or domain")
    parser.add_argument("--sni", help="Override the SNI hostname")
    parser.add_argument(
        "--ports",
        default="auto",
        help="auto | common | all | comma-separated ports/ranges, e.g. 443,8443,1-1024",
    )
    parser.add_argument("--fast", action="store_true", help="Skip full cipher suite enumeration")
    parser.add_argument("--json-out", type=Path, help="Save the full report as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--no-progress", action="store_true", help="Disable progress messages")
    parser.add_argument("--dns-timeout", type=float, default=4.0, help="DNS timeout")
    parser.add_argument("--api-timeout", type=float, default=10.0, help="HTTP API timeout")
    parser.add_argument("--port-timeout", type=float, default=0.5, help="TCP connect timeout")
    parser.add_argument("--tls-timeout", type=float, default=7.0, help="OpenSSL timeout")
    parser.add_argument("--port-workers", type=int, default=256, help="Number of port scan workers")
    parser.add_argument("--enum-workers", type=int, default=12, help="Number of cipher enumeration workers")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    progress = ProgressReporter(enabled=not args.no_progress)

    progress.stage("Checking environment")
    require_openssl()
    progress.stage("Initializing DNS resolver")
    resolver = build_resolver(args.dns_timeout)
    progress.stage(f"Resolving target: {args.target}")
    target = resolve_target(args.target, args.sni, resolver)
    ports = parse_port_spec(args.ports)
    progress.stage(f"Resolved {len(target.ips)} IPs, scanning {len(ports)} ports")

    domain_intel = None
    if target.kind == "domain":
        progress.stage(f"Collecting DNS/RDAP data for {target.normalized}")
        domain_intel = collect_domain_intel(target.normalized, resolver, args.api_timeout)

    progress.stage(f"Collecting network information for {len(target.ips)} IPs")
    ip_intel = [collect_ip_intel(ip, resolver, args.api_timeout) for ip in target.ips]
    open_ports: dict[str, list[int]] = {}
    endpoints = []
    for ip in target.ips:
        progress.stage(f"TCP scan {ip}")
        open_list = scan_open_ports(
            ip,
            ports,
            timeout=args.port_timeout,
            workers=args.port_workers,
            progress=progress,
        )
        open_ports[ip] = open_list
        progress.stage(f"Open ports on {ip}: {len(open_list)}")
        endpoints.extend(
            scan_tls_on_ports(
                ip_text=ip,
                open_ports=open_list,
                sni=target.sni,
                sni_source=target.sni_source,
                timeout=args.tls_timeout,
                enumerate_ciphers=not args.fast,
                enum_workers=args.enum_workers,
                progress=progress,
            )
        )

    progress.stage("Collecting related SNI/IP candidates")
    collect_neighbors(
        target=target,
        endpoints=endpoints,
        resolver=resolver,
        api_timeout=args.api_timeout,
    )
    progress.stage("Collecting network neighbors by prefix/range/handle")
    collect_network_neighbors(
        target=target,
        endpoints=endpoints,
        ip_intel=ip_intel,
        resolver=resolver,
        tls_timeout=args.tls_timeout,
    )
    progress.stage("Checking nearby IPs for TLS services")
    collect_scope_neighbors_for_ip_intel(
        target=target,
        ip_intel=ip_intel,
        open_ports=open_ports,
        resolver=resolver,
        tls_timeout=args.tls_timeout,
        progress=progress,
    )

    progress.stage("Preparing report")
    report = ScanReport(
        target=target,
        open_ports=open_ports,
        domain_intel=domain_intel,
        ip_intel=ip_intel,
        endpoints=endpoints,
    )
    render_report(report, no_color=args.no_color)

    if args.json_out is not None:
        progress.stage(f"Saving JSON to {args.json_out}")
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), ensure_ascii=False, indent=2), encoding="utf-8")

    progress.stage("Done")
    return 0
