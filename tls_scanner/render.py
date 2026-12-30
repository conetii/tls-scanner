from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from tls_scanner.models import DomainIntel, EndpointScan, IPIntel, ScanReport


def format_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def render_report(report: ScanReport, no_color: bool = False) -> None:
    console = Console(no_color=no_color, highlight=False, markup=False)
    console.rule(f"TLS Scanner: {report.target.raw}")
    render_target(console, report)
    if report.domain_intel is not None:
        render_domain_intel(console, report.domain_intel)
    for item in report.ip_intel:
        render_ip_intel(console, item)
    render_ports(console, report.open_ports)
    render_endpoint_summary(console, report.endpoints)
    for endpoint in report.endpoints:
        render_endpoint_detail(console, endpoint)
    if not report.endpoints:
        if report_has_scope_neighbors(report):
            console.print(
                "No TLS/STARTTLS detected on the target itself, "
                "but nearby TLS services in the same network scope are listed above.",
                style="bold yellow",
            )
        console.print("No TLS/STARTTLS endpoints found on the scanned target ports.", style="bold red")


def render_target(console: Console, report: ScanReport) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row("Type", report.target.kind)
    grid.add_row("Normalized", report.target.normalized)
    grid.add_row("SNI", report.target.sni or "not set")
    grid.add_row("SNI source", report.target.sni_source or "none")
    grid.add_row("Canonical", report.target.canonical_name or "-")
    grid.add_row("IP", ", ".join(report.target.ips) if report.target.ips else "not found")
    console.print(Panel(grid, title="Target", border_style="cyan"))


def render_domain_intel(console: Console, intel: DomainIntel) -> None:
    table = Table(title="DNS", box=box.SIMPLE_HEAVY, collapse_padding=True)
    table.add_column("Type", style="cyan", overflow="fold")
    table.add_column("Value", overflow="fold")
    for key in sorted(intel.records):
        item = intel.records[key]
        if item.error:
            value = Text(item.error, style="red")
        elif item.values:
            value = "\n".join(item.values)
        else:
            value = "-"
        table.add_row(key, value)
    console.print(table)

    if intel.rdap is not None:
        render_rdap(console, intel.rdap, "RDAP Domain")


def render_ip_intel(console: Console, intel: IPIntel) -> None:
    table = Table(title=f"IP Intelligence: {intel.ip}", box=box.SIMPLE_HEAVY, collapse_padding=True)
    table.add_column("Field", style="cyan", overflow="fold")
    table.add_column("Value", overflow="fold")
    table.add_row("PTR", "\n".join(intel.ptr) if intel.ptr else "-")
    if intel.ripe is not None:
        table.add_row("Prefix", intel.ripe.prefix or "-")
        table.add_row("ASN", ", ".join(intel.ripe.asns) if intel.ripe.asns else "-")
        table.add_row("Holder", "\n".join(intel.ripe.holders) if intel.ripe.holders else "-")
        table.add_row("BGP Block", intel.ripe.block or "-")
        table.add_row("Block Desc", intel.ripe.block_desc or "-")
        table.add_row("Announced", str(intel.ripe.announced) if intel.ripe.announced is not None else "-")
        table.add_row(
            "Abuse",
            "\n".join(intel.ripe.abuse_contacts) if intel.ripe.abuse_contacts else "-",
        )
        table.add_row("Authoritative RIR", intel.ripe.authoritative_rir or "-")
        if intel.ripe.geolocation:
            rows = []
            for geo in intel.ripe.geolocation:
                rows.append(
                    f"{geo.get('country') or '?'} / {geo.get('city') or '-'} / "
                    f"{geo.get('latitude')},{geo.get('longitude')} ({geo.get('covered_percentage')}%)"
                )
            table.add_row("Geo", "\n".join(rows))
        if intel.ripe.error:
            table.add_row("RIPEstat Error", Text(intel.ripe.error, style="red"))
    console.print(table)

    if intel.scope_neighbors:
        for neighbor_set in intel.scope_neighbors:
            neighbors = Table(
                title=Text(f"TLS services near {format_endpoint(intel.ip, neighbor_set.port)} ({neighbor_set.transport})"),
                box=box.SIMPLE_HEAVY,
                collapse_padding=True,
                show_lines=True,
                expand=True,
            )
            neighbors.add_column("Rank", overflow="fold")
            neighbors.add_column("IP / Delta", style="cyan", overflow="fold")
            neighbors.add_column("SNI / Group", overflow="fold")
            neighbors.add_column("Details", overflow="fold")
            neighbors.add_column("Scope", overflow="fold")
            for index, item in enumerate(neighbor_set.neighbors, start=1):
                identity = Text(item.sni or "-", style="bold" if index == 1 else "")
                if item.group and item.group != item.sni:
                    identity.append(f"\nGroup: {item.group}", style="dim")

                details: list[str] = []
                if item.ptr:
                    details.append(f"PTR: {item.ptr}")
                if item.subject:
                    details.append(f"Subject: {item.subject}")
                if item.sources:
                    details.append(f"Identity: {', '.join(item.sources)}")
                if item.ips and len(item.ips) > 1:
                    details.append(f"IPs: {', '.join(item.ips)}")

                scope_lines: list[str] = []
                if item.match_scopes:
                    scope_lines.append(f"Match: {', '.join(item.match_scopes)}")
                if item.network_prefix:
                    scope_lines.append(f"Prefix: {item.network_prefix}")
                if item.network_handle:
                    scope_lines.append(f"Handle: {item.network_handle}")

                neighbors.add_row(
                    "BEST" if index == 1 else str(index),
                    f"{item.ip or '-'}\nΔ {item.distance if item.distance is not None else '-'}",
                    identity,
                    "\n".join(details) if details else "-",
                    "\n".join(scope_lines) if scope_lines else "-",
                )
            console.print(neighbors)

    if intel.rdap is not None:
        render_rdap(console, intel.rdap, f"RDAP IP: {intel.ip}")


def render_rdap(console: Console, rdap, title: str) -> None:
    table = Table(title=title, box=box.SIMPLE_HEAVY, collapse_padding=True)
    table.add_column("Field", style="cyan", overflow="fold")
    table.add_column("Value", overflow="fold")
    table.add_row("Handle", rdap.handle or "-")
    table.add_row("Name", rdap.name or "-")
    table.add_row("Country", rdap.country or "-")
    table.add_row("Range/Start", rdap.start or "-")
    table.add_row("Range/End", rdap.end or "-")
    table.add_row("Status", "\n".join(rdap.status) if rdap.status else "-")
    table.add_row("Object Class", rdap.object_class or "-")
    table.add_row(
        "Events",
        "\n".join(f"{key}: {value}" for key, value in rdap.events.items()) if rdap.events else "-",
    )
    table.add_row("Nameservers", "\n".join(rdap.nameservers) if rdap.nameservers else "-")
    table.add_row("Remarks", "\n".join(rdap.remarks) if rdap.remarks else "-")
    if rdap.entities:
        entity_rows = []
        for entity in rdap.entities:
            parts = []
            if entity.name:
                parts.append(entity.name)
            if entity.roles:
                parts.append(f"roles={','.join(entity.roles)}")
            if entity.handle:
                parts.append(f"handle={entity.handle}")
            if entity.emails:
                parts.append(f"email={','.join(entity.emails)}")
            if entity.phones:
                parts.append(f"phone={','.join(entity.phones)}")
            entity_rows.append(" | ".join(parts) if parts else "-")
        table.add_row("Entities", "\n".join(entity_rows))
    else:
        table.add_row("Entities", "-")
    table.add_row("Source", rdap.raw_source or "-")
    if rdap.error:
        table.add_row("Error", Text(rdap.error, style="red"))
    console.print(table)


def render_ports(console: Console, open_ports: dict[str, list[int]]) -> None:
    table = Table(title="Open TCP ports", box=box.SIMPLE_HEAVY, collapse_padding=True)
    table.add_column("IP", style="cyan", overflow="fold")
    table.add_column("Ports", overflow="fold")
    for ip, ports in open_ports.items():
        table.add_row(ip, ", ".join(map(str, ports)) if ports else "-")
    console.print(table)


def render_endpoint_summary(console: Console, endpoints: list[EndpointScan]) -> None:
    if not endpoints:
        return
    table = Table(title="TLS Summary", box=box.SIMPLE_HEAVY, collapse_padding=True)
    table.add_column("Endpoint", style="cyan", min_width=16, overflow="fold")
    table.add_column("Service", overflow="fold")
    compact = console.width < 100
    if not compact:
        table.add_column("Transport", overflow="fold")
        table.add_column("Versions", overflow="fold")
        table.add_column("Best", overflow="fold")
    else:
        table.add_column("TLS", min_width=24, overflow="fold")
    table.add_column("Score", justify="right", overflow="fold")
    table.add_column("Warnings", overflow="fold")
    for endpoint in endpoints:
        versions = ", ".join(item.version for item in endpoint.versions if item.supported) or "-"
        best = f"{endpoint.best_version or '-'} / {endpoint.best_cipher or '-'}"
        warnings = "\n".join(endpoint.warnings) if endpoint.warnings else "-"
        address = Text(format_endpoint(endpoint.ip, endpoint.port))
        if compact:
            table.add_row(
                address,
                f"{endpoint.service}\n{endpoint.transport}",
                f"{versions}\nBest: {endpoint.best_version or '-'}\n{endpoint.best_cipher or '-'}",
                str(endpoint.score),
                warnings,
            )
        else:
            table.add_row(
                address,
                endpoint.service,
                endpoint.transport,
                versions,
                best,
                str(endpoint.score),
                warnings,
            )
    console.print(table)


def report_has_scope_neighbors(report: ScanReport) -> bool:
    return any(
        neighbor_set.neighbors
        for intel in report.ip_intel
        for neighbor_set in intel.scope_neighbors
    )


def render_endpoint_detail(console: Console, endpoint: EndpointScan) -> None:
    meta = Table.grid(padding=(0, 2))
    meta.add_column(no_wrap=True)
    meta.add_column(overflow="fold")
    meta.add_row("Endpoint", Text(format_endpoint(endpoint.ip, endpoint.port)))
    meta.add_row("Service", endpoint.service)
    meta.add_row("Transport", endpoint.transport)
    meta.add_row("Negotiated", endpoint.protocol or "-")
    meta.add_row("Best", f"{endpoint.best_version or '-'} / {endpoint.best_cipher or '-'}")
    meta.add_row("SNI", endpoint.sni or "not sent")
    meta.add_row("SNI Source", endpoint.sni_source or "-")
    meta.add_row("ALPN", endpoint.alpn or "-")
    meta.add_row("Verification", endpoint.verification or "-")
    meta.add_row("Temp Key / Group", endpoint.temp_key or "-")
    meta.add_row("Score", str(endpoint.score))
    console.print(Panel(meta, title=Text(f"TLS Detail: {format_endpoint(endpoint.ip, endpoint.port)}"), border_style="green"))

    if endpoint.cert is not None:
        cert_table = Table(box=box.SIMPLE_HEAVY, collapse_padding=True)
        cert_table.add_column("Field", style="cyan", overflow="fold")
        cert_table.add_column("Value", overflow="fold")
        cert_table.add_row("Subject", endpoint.cert.subject or "-")
        cert_table.add_row("Issuer", endpoint.cert.issuer or "-")
        cert_table.add_row("SAN", "\n".join(endpoint.cert.san) if endpoint.cert.san else "-")
        cert_table.add_row("Not Before", endpoint.cert.not_before or "-")
        cert_table.add_row("Not After", endpoint.cert.not_after or "-")
        cert_table.add_row("Serial", endpoint.cert.serial or "-")
        cert_table.add_row("Fingerprint (SHA1)", endpoint.cert.fingerprint or "-")
        cert_table.add_row(
            "Chain",
            "\n".join(endpoint.cert.chain_subjects) if endpoint.cert.chain_subjects else "-",
        )
        console.print(cert_table)

    if endpoint.neighbors:
        neighbors = Table(title="Related services / SNI candidates", box=box.SIMPLE_HEAVY, collapse_padding=True)
        neighbors.add_column("SNI", style="cyan", overflow="fold")
        neighbors.add_column("IP", overflow="fold")
        neighbors.add_column("Source", overflow="fold")
        neighbors.add_column("Same IP", overflow="fold")
        for item in endpoint.neighbors:
            neighbors.add_row(
                item.sni or "-",
                ", ".join(item.ips) if item.ips else "-",
                ", ".join(item.sources) if item.sources else "-",
                "yes" if item.same_endpoint_ip else "no",
            )
        console.print(neighbors)

    if endpoint.network_neighbors:
        network_neighbors = Table(title="Network neighbors by prefix / range / handle", box=box.SIMPLE_HEAVY, collapse_padding=True)
        network_neighbors.add_column("IP / Delta", style="cyan", overflow="fold")
        network_neighbors.add_column("SNI / Group", overflow="fold")
        network_neighbors.add_column("PTR / Source", overflow="fold")
        network_neighbors.add_column("Scopes", overflow="fold")
        for item in endpoint.network_neighbors:
            distance = str(item.distance) if item.distance is not None else "-"
            identity = Text(item.sni or "-")
            if item.group and item.group != item.sni:
                identity.append(f"\nGroup: {item.group}", style="dim")
            network_neighbors.add_row(
                f"{item.ip or '-'}\nΔ {distance}",
                identity,
                f"{item.ptr or '-'}\n{', '.join(item.sources) or '-'}",
                "\n".join(item.match_scopes) or "-",
            )
        console.print(network_neighbors)

    versions = Table(title="Supported TLS versions and cipher suites", box=box.SIMPLE_HEAVY, collapse_padding=True)
    versions.add_column("Version", style="cyan", overflow="fold")
    versions.add_column("Status", overflow="fold")
    compact = console.width < 100
    if compact:
        versions.add_column("Handshake / accepted", overflow="fold")
    else:
        versions.add_column("Handshake", overflow="fold")
        versions.add_column("Accepted", overflow="fold")
        versions.add_column("Error", overflow="fold")
    for item in endpoint.versions:
        accepted = render_cipher_list(item.accepted_ciphers)
        status = Text("yes", style="green") if item.supported else Text("no", style="red")
        if compact:
            details = Text()
            if item.handshake_cipher:
                details.append(f"Handshake: {item.handshake_cipher}\n")
            if item.accepted_ciphers:
                details.append("Accepted:\n")
                details.append_text(accepted)
            if item.error:
                if details:
                    details.append("\n")
                details.append(item.error, style="dim")
            versions.add_row(item.version, status, details or Text("-"))
        else:
            versions.add_row(
                item.version,
                status,
                item.handshake_cipher or "-",
                accepted,
                item.error or "-",
            )
    console.print(versions)

    if endpoint.warnings:
        warning_text = Text()
        for index, warning in enumerate(endpoint.warnings, start=1):
            if index > 1:
                warning_text.append("\n")
            warning_text.append(f"- {warning}", style="yellow")
        console.print(Panel(warning_text, title="Warnings", border_style="yellow"))


def render_cipher_list(items) -> Text:
    if not items:
        return Text("-")
    text = Text()
    for index, item in enumerate(items, start=1):
        if index > 1:
            text.append("\n")
        style = "bold green" if item.preferred else None
        label = item.standard_name
        if item.preferred:
            label += " [BEST]"
        text.append(label, style=style)
    return text
