from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

TargetKind = Literal["ip", "domain"]


@dataclass
class RecordResult:
    record_type: str
    values: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class WhoisEntity:
    handle: str | None = None
    roles: list[str] = field(default_factory=list)
    name: str | None = None
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)


@dataclass
class RDAPSummary:
    handle: str | None = None
    name: str | None = None
    country: str | None = None
    start: str | None = None
    end: str | None = None
    status: list[str] = field(default_factory=list)
    object_class: str | None = None
    events: dict[str, str] = field(default_factory=dict)
    nameservers: list[str] = field(default_factory=list)
    remarks: list[str] = field(default_factory=list)
    entities: list[WhoisEntity] = field(default_factory=list)
    raw_source: str | None = None
    error: str | None = None


@dataclass
class RipeStatSummary:
    prefix: str | None = None
    asns: list[str] = field(default_factory=list)
    holders: list[str] = field(default_factory=list)
    block: str | None = None
    block_desc: str | None = None
    announced: bool | None = None
    abuse_contacts: list[str] = field(default_factory=list)
    authoritative_rir: str | None = None
    geolocation: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


@dataclass
class DomainIntel:
    records: dict[str, RecordResult] = field(default_factory=dict)
    rdap: RDAPSummary | None = None


@dataclass
class IPIntel:
    ip: str
    ptr: list[str] = field(default_factory=list)
    rdap: RDAPSummary | None = None
    ripe: RipeStatSummary | None = None
    scope_neighbors: list["PortScopeNeighbors"] = field(default_factory=list)


@dataclass
class Target:
    raw: str
    kind: TargetKind
    normalized: str
    canonical_name: str | None
    ips: list[str]
    sni: str | None
    sni_source: str | None
    ptr_records: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class CertInfo:
    subject: str | None = None
    issuer: str | None = None
    san: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    serial: str | None = None
    fingerprint: str | None = None
    chain_subjects: list[str] = field(default_factory=list)


@dataclass
class NeighborService:
    sni: str | None = None
    ips: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    same_endpoint_ip: bool = False


@dataclass
class NetworkNeighborService:
    sni: str | None = None
    port: int | None = None
    ip: str | None = None
    ptr: str | None = None
    subject: str | None = None
    group: str | None = None
    distance: int | None = None
    ips: list[str] = field(default_factory=list)
    in_scope_ips: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    match_scopes: list[str] = field(default_factory=list)
    network_handle: str | None = None
    network_prefix: str | None = None
    score: int = 0


@dataclass
class PortScopeNeighbors:
    port: int
    transport: str = "direct"
    neighbors: list[NetworkNeighborService] = field(default_factory=list)


@dataclass
class CipherInfo:
    standard_name: str
    openssl_name: str
    protocol_label: str
    key_exchange: str | None = None
    authentication: str | None = None
    encryption: str | None = None
    mac: str | None = None
    preferred: bool = False


@dataclass
class VersionScanResult:
    version: str
    supported: bool
    handshake_cipher: str | None = None
    accepted_ciphers: list[CipherInfo] = field(default_factory=list)
    error: str | None = None


@dataclass
class EndpointScan:
    ip: str
    port: int
    service: str
    transport: str
    protocol: str | None = None
    best_cipher: str | None = None
    best_version: str | None = None
    sni: str | None = None
    sni_source: str | None = None
    alpn: str | None = None
    verification: str | None = None
    temp_key: str | None = None
    score: int = 0
    warnings: list[str] = field(default_factory=list)
    cert: CertInfo | None = None
    neighbors: list[NeighborService] = field(default_factory=list)
    network_neighbors: list[NetworkNeighborService] = field(default_factory=list)
    versions: list[VersionScanResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    target: Target
    open_ports: dict[str, list[int]] = field(default_factory=dict)
    domain_intel: DomainIntel | None = None
    ip_intel: list[IPIntel] = field(default_factory=list)
    endpoints: list[EndpointScan] = field(default_factory=list)
