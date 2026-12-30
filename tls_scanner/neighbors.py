from __future__ import annotations

import ipaddress
import json
import socket
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

import dns.resolver

from tls_scanner.intel import (
    USER_AGENT,
    normalize_domain,
    resolve_domain_ips,
    resolve_ptr_records,
)
from tls_scanner.models import (
    EndpointScan,
    IPIntel,
    NeighborService,
    NetworkNeighborService,
    PortScopeNeighbors,
    Target,
)
from tls_scanner.progress import ProgressReporter
from tls_scanner.tlsprobe import (
    STARTTLS_PROTOCOLS,
    parse_certificate,
    parse_protocol,
    run_s_client,
)

COMMON_TWO_LEVEL_SUFFIXES = {
    "ac.uk",
    "co.uk",
    "gov.uk",
    "org.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "com.br",
    "com.tr",
    "co.kr",
    "com.mx",
    "com.cn",
}


@dataclass
class NetworkScope:
    endpoint_ip: str
    prefix: ipaddress._BaseNetwork | None = None
    range_start: ipaddress._BaseAddress | None = None
    range_end: ipaddress._BaseAddress | None = None
    handle: str | None = None
    prefix_text: str | None = None


def collect_neighbors(
    target: Target,
    endpoints: list[EndpointScan],
    resolver: dns.resolver.Resolver,
    api_timeout: float,
    per_endpoint_limit: int = 20,
) -> None:
    crt_cache: dict[str, list[str]] = {}
    for endpoint in endpoints:
        endpoint.neighbors = build_neighbors_for_endpoint(
            target=target,
            endpoint=endpoint,
            resolver=resolver,
            api_timeout=api_timeout,
            crt_cache=crt_cache,
            limit=per_endpoint_limit,
        )


def collect_network_neighbors(
    target: Target,
    endpoints: list[EndpointScan],
    ip_intel: list[IPIntel],
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    per_endpoint_limit: int = 12,
) -> None:
    ip_intel_map = {item.ip: item for item in ip_intel}
    crt_cache: dict[str, list[str]] = {}
    max_workers = min(8, max(1, len(endpoints)))

    def work(endpoint: EndpointScan) -> tuple[EndpointScan, list[NetworkNeighborService]]:
        intel = ip_intel_map.get(endpoint.ip)
        return (
            endpoint,
            build_network_neighbors_for_endpoint(
                target=target,
                endpoint=endpoint,
                intel=intel,
                resolver=resolver,
                tls_timeout=tls_timeout,
                crt_cache=crt_cache,
                limit=per_endpoint_limit,
            ),
        )

    if not endpoints:
        return

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(work, endpoint) for endpoint in endpoints]
        for future in as_completed(futures):
            endpoint, neighbors = future.result()
            endpoint.network_neighbors = neighbors


def collect_scope_neighbors_for_ip_intel(
    target: Target,
    ip_intel: list[IPIntel],
    open_ports: dict[str, list[int]],
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    progress: ProgressReporter | None = None,
    per_port_limit: int = 10,
) -> None:
    intel_by_ip = {item.ip: item for item in ip_intel}
    for ip, ports in open_ports.items():
        intel = intel_by_ip.get(ip)
        if intel is None or not ports:
            continue
        neighbor_sets: list[PortScopeNeighbors] = []
        for port in ports[:6]:
            task_key = f"scope-neighbors:{ip}:{port}"
            rows = build_scope_neighbors_for_ip(
                target=target,
                ip_text=ip,
                intel=intel,
                port=port,
                resolver=resolver,
                tls_timeout=tls_timeout,
                limit=per_port_limit,
                progress=progress,
                progress_key=task_key,
            )
            if rows:
                transport = f"starttls:{STARTTLS_PROTOCOLS[port]}" if port in STARTTLS_PROTOCOLS else "direct"
                neighbor_sets.append(PortScopeNeighbors(port=port, transport=transport, neighbors=rows))
        intel.scope_neighbors = neighbor_sets


def build_neighbors_for_endpoint(
    target: Target,
    endpoint: EndpointScan,
    resolver: dns.resolver.Resolver,
    api_timeout: float,
    crt_cache: dict[str, list[str]],
    limit: int,
) -> list[NeighborService]:
    if endpoint.cert is None:
        return []

    candidate_sources: dict[str, set[str]] = defaultdict(set)
    cert_ip_sans: set[str] = set()

    for item in endpoint.cert.san:
        if item.startswith("DNS:"):
            try:
                name = normalize_domain(item[4:])
            except ValueError:
                continue
            if not name.startswith("*."):
                candidate_sources[name].add("cert-san")
        elif item.startswith("IP Address:"):
            cert_ip_sans.add(item[len("IP Address:") :].strip())

    if endpoint.sni:
        candidate_sources[endpoint.sni].add("active-sni")
        for name in fetch_crtsh_names(endpoint.sni, api_timeout, crt_cache):
            candidate_sources[name].add("crt.sh")

    if target.kind == "domain":
        candidate_sources[target.normalized].add("target")
        for name in fetch_crtsh_names(target.normalized, api_timeout, crt_cache):
            candidate_sources[name].add("crt.sh")

    neighbors: list[NeighborService] = []
    seen: set[tuple[str | None, tuple[str, ...]]] = set()

    for sni, sources in sorted(candidate_sources.items()):
        try:
            ips = resolve_domain_ips(sni, resolver)
        except Exception:
            continue
        if not ips:
            continue

        same_endpoint_ip = endpoint.ip in ips
        overlaps_cert_ip = bool(cert_ip_sans.intersection(ips))
        if not same_endpoint_ip and not overlaps_cert_ip and "cert-san" not in sources and "active-sni" not in sources:
            continue

        key = (sni, tuple(sorted(ips)))
        if key in seen:
            continue
        seen.add(key)
        neighbors.append(
            NeighborService(
                sni=sni,
                ips=ips,
                sources=sorted(sources),
                same_endpoint_ip=same_endpoint_ip,
            )
        )

    neighbors.sort(key=lambda item: (not item.same_endpoint_ip, item.sni or ""))
    return neighbors[:limit]


def build_scope_neighbors_for_ip(
    target: Target,
    ip_text: str,
    intel: IPIntel,
    port: int,
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    limit: int,
    progress: ProgressReporter | None = None,
    progress_key: str | None = None,
) -> list[NetworkNeighborService]:
    scope = build_network_scope(ip_text, intel)
    if scope is None:
        return []

    excluded_groups = build_target_excluded_groups(target)
    starttls_protocol = STARTTLS_PROTOCOLS.get(port)
    candidate_ips = [candidate for candidate in sample_scope_service_ips(scope, max_samples=160) if candidate != ip_text]
    if not candidate_ips:
        return []

    if progress is not None and progress_key is not None:
        progress.start_task(progress_key, f"Scope neighbors {ip_text}:{port}", len(candidate_ips))

    rows: list[NetworkNeighborService] = []
    try:
        with ThreadPoolExecutor(max_workers=min(32, max(1, len(candidate_ips)))) as executor:
            futures = [
                executor.submit(
                    probe_scope_neighbor_ip,
                    candidate_ip,
                    target_ip=ip_text,
                    port=port,
                    scope=scope,
                    excluded_groups=excluded_groups,
                    resolver=resolver,
                    tls_timeout=min(4.0, tls_timeout),
                    starttls_protocol=starttls_protocol,
                )
                for candidate_ip in candidate_ips
            ]
            for future in as_completed(futures):
                row = future.result()
                if row is not None:
                    rows.append(row)
                if progress is not None and progress_key is not None:
                    progress.advance(progress_key, detail=f"found={len(rows)}")
    finally:
        if progress is not None and progress_key is not None:
            progress.done(progress_key, detail=f"found={len(rows)} / scanned={len(candidate_ips)}")

    rows.sort(
        key=lambda item: (
            -item.score,
            item.distance if item.distance is not None else 1_000_000,
            item.sni or "",
            item.ip or "",
        )
    )
    return dedupe_network_neighbors(rows)[:limit]


def build_network_neighbors_for_endpoint(
    target: Target,
    endpoint: EndpointScan,
    intel: IPIntel | None,
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    crt_cache: dict[str, list[str]],
    limit: int,
) -> list[NetworkNeighborService]:
    del crt_cache
    if endpoint.cert is None or intel is None:
        return []

    scope = build_network_scope(endpoint.ip, intel)
    if scope is None:
        return []

    excluded_groups = build_excluded_groups(target, endpoint)
    candidate_ips = sample_nearby_ips(scope, max_samples=max(12, limit * 3))
    if not candidate_ips:
        return []

    starttls_protocol = parse_starttls_transport(endpoint.transport)
    representatives: list[NetworkNeighborService] = []
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(candidate_ips)))) as executor:
        futures = [
            executor.submit(
                probe_nearby_service,
                candidate_ip,
                endpoint,
                scope,
                excluded_groups,
                resolver,
                min(4.0, tls_timeout),
                starttls_protocol,
            )
            for candidate_ip in candidate_ips
            if candidate_ip != endpoint.ip
        ]
        for future in as_completed(futures):
            row = future.result()
            if row is not None:
                representatives.append(row)

    representatives.sort(
        key=lambda item: (
            -item.score,
            item.distance if item.distance is not None else 1_000_000,
            item.sni or "",
        )
    )
    return dedupe_network_neighbors(representatives)[:limit]


def build_network_scope(endpoint_ip: str, intel: IPIntel) -> NetworkScope | None:
    prefix_text = intel.ripe.prefix if intel.ripe and intel.ripe.prefix else None
    prefix = None
    if prefix_text:
        try:
            prefix = ipaddress.ip_network(prefix_text, strict=False)
        except ValueError:
            prefix = None

    range_start = None
    range_end = None
    handle = None
    if intel.rdap is not None:
        handle = intel.rdap.handle
        if intel.rdap.start and intel.rdap.end:
            try:
                range_start = ipaddress.ip_address(intel.rdap.start)
                range_end = ipaddress.ip_address(intel.rdap.end)
            except ValueError:
                range_start = None
                range_end = None

    if prefix is None and (range_start is None or range_end is None):
        return None

    return NetworkScope(
        endpoint_ip=endpoint_ip,
        prefix=prefix,
        range_start=range_start,
        range_end=range_end,
        handle=handle,
        prefix_text=prefix_text,
    )


def discover_prefix_ptr_candidates(scope: NetworkScope, resolver: dns.resolver.Resolver, max_samples: int = 40) -> list[str]:
    sample_ips = sample_scope_ips(scope, max_samples=max_samples)
    if not sample_ips:
        return []

    names: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(24, max(1, len(sample_ips)))) as executor:
        futures = [executor.submit(resolve_ptr_records, ip_text, resolver) for ip_text in sample_ips]
        for future in as_completed(futures):
            for raw_name in future.result():
                if not raw_name:
                    continue
                try:
                    name = normalize_domain(raw_name)
                except ValueError:
                    continue
                if "." not in name or name.startswith("*."):
                    continue
                names.add(name)
    return sorted(names)


def sample_scope_ips(scope: NetworkScope, max_samples: int) -> list[str]:
    return sorted({str(item) for item in sample_nearby_ips(scope, max_samples=max_samples)} | {scope.endpoint_ip})


def sample_scope_service_ips(scope: NetworkScope, max_samples: int) -> list[str]:
    endpoint = ipaddress.ip_address(scope.endpoint_ip)
    values: list[str] = []
    seen: set[str] = set()

    def add_candidates(items: list[str]) -> bool:
        for candidate in items:
            if candidate == scope.endpoint_ip or candidate in seen:
                continue
            seen.add(candidate)
            values.append(candidate)
            if len(values) >= max_samples:
                return True
        return False

    if endpoint.version == 4:
        local_scope = NetworkScope(
            endpoint_ip=scope.endpoint_ip,
            prefix=ipaddress.ip_network(f"{scope.endpoint_ip}/24", strict=False),
            range_start=scope.range_start,
            range_end=scope.range_end,
            handle=scope.handle,
            prefix_text=scope.prefix_text,
        )
        if add_candidates(sample_nearby_ips(local_scope, max_samples=min(max_samples, 96))):
            return values

    if add_candidates(sample_nearby_ips(scope, max_samples=max_samples)):
        return values

    if scope.prefix is not None:
        sparse_prefix = [str(item) for item in sample_network_addresses(scope.prefix, max_samples=max_samples)]
        if add_candidates(sparse_prefix):
            return values

    if scope.range_start is not None and scope.range_end is not None:
        sparse_range = [
            str(item)
            for item in sample_address_range(scope.range_start, scope.range_end, max_samples=max_samples)
        ]
        add_candidates(sparse_range)

    return values[:max_samples]


def sample_nearby_ips(scope: NetworkScope, max_samples: int) -> list[str]:
    endpoint = ipaddress.ip_address(scope.endpoint_ip)
    lower, upper = scope_bounds(scope, endpoint)
    if lower is None or upper is None:
        return []

    radius = max(4, max_samples // 2)
    values: list[str] = []
    seen: set[str] = set()
    for delta in range(0, radius + 1):
        for sign in (-1, 1):
            if delta == 0 and sign == 1:
                continue
            candidate_int = int(endpoint) + (delta * sign)
            if candidate_int < int(lower) or candidate_int > int(upper):
                continue
            candidate = str(ipaddress.ip_address(candidate_int))
            if candidate in seen:
                continue
            seen.add(candidate)
            values.append(candidate)
            if len(values) >= max_samples:
                return values
    return values[:max_samples]


def sample_network_addresses(network: ipaddress._BaseNetwork, max_samples: int) -> list[ipaddress._BaseAddress]:
    size = int(network.num_addresses)
    if size <= max_samples:
        return [network.network_address + offset for offset in range(size)]
    step = max(1, size // max_samples)
    values = [network.network_address + offset for offset in range(0, size, step)]
    return values[:max_samples]


def sample_address_range(
    start: ipaddress._BaseAddress,
    end: ipaddress._BaseAddress,
    max_samples: int,
) -> list[ipaddress._BaseAddress]:
    size = int(end) - int(start) + 1
    if size <= max_samples:
        return [start + offset for offset in range(size)]
    step = max(1, size // max_samples)
    values = [start + offset for offset in range(0, size, step)]
    return values[:max_samples]


def resolve_candidates_async(
    candidate_sources: dict[str, set[str]],
    resolver: dns.resolver.Resolver,
) -> list[tuple[str, list[str], set[str]]]:
    rows: list[tuple[str, list[str], set[str]]] = []

    def work(name: str) -> tuple[str, list[str], set[str]]:
        return name, resolve_domain_ips(name, resolver), candidate_sources[name]

    with ThreadPoolExecutor(max_workers=min(32, max(1, len(candidate_sources)))) as executor:
        futures = [executor.submit(work, name) for name in sorted(candidate_sources)]
        for future in as_completed(futures):
            name, ips, sources = future.result()
            if ips:
                rows.append((name, ips, sources))
    return rows


def classify_ips_in_scope(ips: list[str], scope: NetworkScope) -> tuple[list[str], list[str]]:
    in_scope: list[str] = []
    match_scopes: set[str] = set()
    for ip_text in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        matched = False
        if scope.prefix is not None and ip_obj.version == scope.prefix.version and ip_obj in scope.prefix:
            match_scopes.add("prefix")
            matched = True
        if (
            scope.range_start is not None
            and scope.range_end is not None
            and ip_obj.version == scope.range_start.version
            and scope.range_start <= ip_obj <= scope.range_end
        ):
            match_scopes.add("rdap-range")
            matched = True
        if matched:
            in_scope.append(ip_text)

    if in_scope and scope.handle:
        match_scopes.add("handle")
    return sorted(dict.fromkeys(in_scope)), sorted(match_scopes)


def score_network_neighbor(
    sources: set[str],
    in_scope_ips: list[str],
    match_scopes: list[str],
    sni: str,
) -> int:
    score = 0
    score += len(in_scope_ips) * 15
    score += len(match_scopes) * 12
    score += 30 if "active-sni" in sources else 0
    score += 24 if "target" in sources else 0
    score += 20 if "cert-san" in sources else 0
    score += 18 if "ptr-prefix" in sources else 0
    score += 10 if "crt.sh" in sources else 0
    labels = sni.split(".")
    score -= max(0, len(labels) - 2) * 2
    if sni.startswith("www."):
        score += 3
    return score


def select_representative(rows: list[NetworkNeighborService]) -> NetworkNeighborService:
    return max(
        rows,
        key=lambda item: (
            item.score,
            len(item.in_scope_ips),
            -label_depth(item.sni or ""),
            item.sni or "",
        ),
    )


def label_depth(name: str) -> int:
    return len([part for part in name.split(".") if part])


def is_probable_sni_name(name: str) -> bool:
    if not name or "." not in name or " " in name:
        return False
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return False
    labels = [label for label in name.split(".") if label]
    if len(labels) < 2:
        return False
    for label in labels:
        if len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def probe_nearby_service(
    candidate_ip: str,
    endpoint: EndpointScan,
    scope: NetworkScope,
    excluded_groups: set[str],
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    starttls_protocol: str | None,
) -> NetworkNeighborService | None:
    if not is_port_open(candidate_ip, endpoint.port, timeout=0.35):
        return None

    ptr_records = resolve_ptr_records(candidate_ip, resolver)
    sni_candidates = []
    for value in ptr_records:
        try:
            host = normalize_domain(value)
        except ValueError:
            continue
        if is_probable_sni_name(host):
            sni_candidates.append(host)

    cert = None
    used_sni = None
    for sni in [*sni_candidates[:2], None]:
        output = run_s_client(
            ip_text=candidate_ip,
            port=endpoint.port,
            timeout=tls_timeout,
            sni=sni,
            starttls_protocol=starttls_protocol,
            brief=False,
        )
        if parse_protocol(output) is None:
            continue
        cert = parse_certificate(output)
        used_sni = sni
        if cert is not None:
            break

    if cert is None:
        return None

    name, group, sources = select_unrelated_identity(
        cert=cert,
        ptr_records=ptr_records,
        used_sni=used_sni,
        excluded_groups=excluded_groups,
    )
    if name is None or group is None:
        return None

    in_scope_ips, match_scopes = classify_ips_in_scope([candidate_ip], scope)
    if not in_scope_ips:
        return None

    distance = abs(int(ipaddress.ip_address(candidate_ip)) - int(ipaddress.ip_address(endpoint.ip)))
    score = 1000 - min(distance, 1000)
    score += 40 if "cert-san" in sources else 0
    score += 25 if "ptr" in sources else 0
    score += 20 if "subject-cn" in sources else 0
    score += 15 if "probe-sni" in sources else 0
    score += len(match_scopes) * 10

    return NetworkNeighborService(
        sni=name,
        port=endpoint.port,
        ip=candidate_ip,
        ptr=ptr_records[0] if ptr_records else None,
        subject=cert.subject,
        group=group,
        distance=distance,
        ips=[candidate_ip],
        in_scope_ips=in_scope_ips,
        sources=sources,
        match_scopes=match_scopes,
        network_handle=scope.handle,
        network_prefix=scope.prefix_text,
        score=score,
    )


def probe_scope_neighbor_ip(
    candidate_ip: str,
    target_ip: str,
    port: int,
    scope: NetworkScope,
    excluded_groups: set[str],
    resolver: dns.resolver.Resolver,
    tls_timeout: float,
    starttls_protocol: str | None,
) -> NetworkNeighborService | None:
    if not is_port_open(candidate_ip, port, timeout=0.35):
        return None

    ptr_records = resolve_ptr_records(candidate_ip, resolver)
    cert, used_sni, transport = probe_tls_identity(
        candidate_ip=candidate_ip,
        port=port,
        ptr_records=ptr_records,
        tls_timeout=tls_timeout,
        starttls_protocol=starttls_protocol,
    )
    if cert is None:
        return None

    name, group, sources = select_unrelated_identity(
        cert=cert,
        ptr_records=ptr_records,
        used_sni=used_sni,
        excluded_groups=excluded_groups,
    )
    if name is None or group is None:
        return None

    in_scope_ips, match_scopes = classify_ips_in_scope([candidate_ip], scope)
    if not in_scope_ips:
        return None

    distance = abs(int(ipaddress.ip_address(candidate_ip)) - int(ipaddress.ip_address(target_ip)))
    score = 1000 - min(distance, 1000)
    score += 40 if "cert-san" in sources else 0
    score += 25 if "ptr" in sources else 0
    score += 20 if "subject-cn" in sources else 0
    score += 15 if "probe-sni" in sources else 0
    score += 10 if transport.startswith("starttls") else 0
    score += len(match_scopes) * 10

    return NetworkNeighborService(
        sni=name,
        port=port,
        ip=candidate_ip,
        ptr=ptr_records[0] if ptr_records else None,
        subject=cert.subject,
        group=group,
        distance=distance,
        ips=[candidate_ip],
        in_scope_ips=in_scope_ips,
        sources=sources,
        match_scopes=match_scopes,
        network_handle=scope.handle,
        network_prefix=scope.prefix_text,
        score=score,
    )


def select_unrelated_identity(
    cert,
    ptr_records: list[str],
    used_sni: str | None,
    excluded_groups: set[str],
) -> tuple[str | None, str | None, list[str]]:
    candidates: list[tuple[int, str, str, list[str]]] = []

    for item in cert.san:
        if not item.startswith("DNS:"):
            continue
        raw_name = item[4:].strip()
        if raw_name.startswith("*."):
            continue
        try:
            name = normalize_domain(raw_name)
        except ValueError:
            continue
        if not is_probable_sni_name(name):
            continue
        group = registrable_domain(name)
        if group in excluded_groups:
            continue
        candidates.append((100 - label_depth(name), name, group, ["cert-san"]))

    for value in ptr_records:
        try:
            name = normalize_domain(value)
        except ValueError:
            continue
        if not is_probable_sni_name(name):
            continue
        group = registrable_domain(name)
        if group in excluded_groups:
            continue
        candidates.append((80 - label_depth(name), name, group, ["ptr"]))

    if cert.subject:
        cn = extract_cn(cert.subject)
        if cn:
            try:
                name = normalize_domain(cn)
            except ValueError:
                name = None
            if name and is_probable_sni_name(name):
                group = registrable_domain(name)
                if group not in excluded_groups:
                    candidates.append((70 - label_depth(name), name, group, ["subject-cn"]))

    if used_sni and is_probable_sni_name(used_sni):
        group = registrable_domain(used_sni)
        if group not in excluded_groups:
            candidates.append((60 - label_depth(used_sni), used_sni, group, ["probe-sni"]))

    if not candidates:
        return None, None, []
    best = max(candidates, key=lambda item: (item[0], item[2], item[1]))
    return best[1], best[2], best[3]


def extract_cn(subject: str) -> str | None:
    parts = [part.strip() for part in subject.split(",")]
    for part in parts:
        if part.startswith("CN="):
            return part[3:].strip()
    return None


def build_excluded_groups(target: Target, endpoint: EndpointScan) -> set[str]:
    groups: set[str] = set()
    if target.kind == "domain":
        groups.add(registrable_domain(target.normalized))
    if endpoint.sni:
        groups.add(registrable_domain(endpoint.sni))
    if endpoint.cert:
        for item in endpoint.cert.san:
            if item.startswith("DNS:"):
                raw_name = item[4:].strip()
                if raw_name.startswith("*."):
                    raw_name = raw_name[2:]
                try:
                    groups.add(registrable_domain(normalize_domain(raw_name)))
                except ValueError:
                    continue
        if endpoint.cert.subject:
            cn = extract_cn(endpoint.cert.subject)
            if cn:
                try:
                    groups.add(registrable_domain(normalize_domain(cn)))
                except ValueError:
                    pass
    return groups


def build_target_excluded_groups(target: Target) -> set[str]:
    groups: set[str] = set()
    if target.kind == "domain":
        groups.add(registrable_domain(target.normalized))
    elif target.sni:
        groups.add(registrable_domain(target.sni))
    return groups


def scope_bounds(
    scope: NetworkScope,
    endpoint: ipaddress._BaseAddress,
) -> tuple[ipaddress._BaseAddress | None, ipaddress._BaseAddress | None]:
    lower = None
    upper = None
    if scope.prefix is not None and endpoint.version == scope.prefix.version:
        lower = scope.prefix.network_address
        upper = scope.prefix.broadcast_address
    if (
        scope.range_start is not None
        and scope.range_end is not None
        and endpoint.version == scope.range_start.version
    ):
        if lower is None or int(scope.range_start) > int(lower):
            lower = scope.range_start
        if upper is None or int(scope.range_end) < int(upper):
            upper = scope.range_end
    return lower, upper


def is_port_open(ip_text: str, port: int, timeout: float) -> bool:
    family = socket.AF_INET6 if ipaddress.ip_address(ip_text).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        address = (ip_text, port, 0, 0) if family == socket.AF_INET6 else (ip_text, port)
        try:
            return sock.connect_ex(address) == 0
        except OSError:
            return False


def parse_starttls_transport(transport: str) -> str | None:
    if transport.startswith("starttls:"):
        return transport.split(":", 1)[1]
    return None


def probe_tls_identity(
    candidate_ip: str,
    port: int,
    ptr_records: list[str],
    tls_timeout: float,
    starttls_protocol: str | None,
) -> tuple[object | None, str | None, str]:
    sni_candidates = []
    for value in ptr_records:
        try:
            host = normalize_domain(value)
        except ValueError:
            continue
        if is_probable_sni_name(host):
            sni_candidates.append(host)

    transports = [("direct", None)]
    if starttls_protocol is not None:
        transports.insert(0, (f"starttls:{starttls_protocol}", starttls_protocol))

    for transport_name, protocol in transports:
        for sni in [*sni_candidates[:2], None]:
            output = run_s_client(
                ip_text=candidate_ip,
                port=port,
                timeout=tls_timeout,
                sni=sni,
                starttls_protocol=protocol,
                brief=False,
            )
            if parse_protocol(output) is None:
                continue
            cert = parse_certificate(output)
            if cert is not None:
                return cert, sni, transport_name
    return None, None, "direct"


def dedupe_network_neighbors(rows: list[NetworkNeighborService]) -> list[NetworkNeighborService]:
    deduped: list[NetworkNeighborService] = []
    seen: set[tuple[str | None, str | None]] = set()
    for item in rows:
        key = (item.sni, item.ip)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def registrable_domain(name: str) -> str:
    labels = [part for part in name.split(".") if part]
    if len(labels) <= 2:
        return name
    suffix2 = ".".join(labels[-2:])
    suffix3 = ".".join(labels[-3:])
    if suffix2 in COMMON_TWO_LEVEL_SUFFIXES or suffix3 in COMMON_TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def fetch_crtsh_names(query: str, timeout: float, cache: dict[str, list[str]]) -> list[str]:
    if query in cache:
        return cache[query]

    normalized_query = query.lower().rstrip(".")
    encoded = urllib.parse.quote(query, safe="")
    url = f"https://crt.sh/?q={encoded}&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    names: set[str] = set()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except Exception:
        cache[query] = []
        return []

    if not isinstance(payload, list):
        cache[query] = []
        return []

    for row in payload[:200]:
        if not isinstance(row, dict):
            continue
        for field in ("common_name", "name_value"):
            value = row.get(field)
            if not isinstance(value, str):
                continue
            for raw_name in value.splitlines():
                name = raw_name.strip().lower()
                if not name or name.startswith("*."):
                    continue
                if name != normalized_query and not name.endswith("." + normalized_query):
                    continue
                try:
                    names.add(normalize_domain(name))
                except ValueError:
                    continue

    cache[query] = sorted(names)[:60]
    return cache[query]
