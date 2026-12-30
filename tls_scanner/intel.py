from __future__ import annotations

import ipaddress
import json
import urllib.parse
import urllib.request
from typing import Iterable

import dns.exception
import dns.name
import dns.resolver
import dns.reversename

from tls_scanner.models import (
    DomainIntel,
    IPIntel,
    RDAPSummary,
    RecordResult,
    RipeStatSummary,
    Target,
    WhoisEntity,
)

DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA", "HTTPS", "SVCB")
SPECIAL_DNS_QUERIES = {
    "TLSA_443_TCP": ("_443._tcp.{domain}", "TLSA"),
    "TLSA_853_TCP": ("_853._tcp.{domain}", "TLSA"),
    "SRV_SUBMISSION": ("_submission._tcp.{domain}", "SRV"),
    "SRV_IMAPS": ("_imaps._tcp.{domain}", "SRV"),
    "SRV_XMPP_CLIENT": ("_xmpp-client._tcp.{domain}", "SRV"),
    "SRV_XMPP_SERVER": ("_xmpp-server._tcp.{domain}", "SRV"),
}
USER_AGENT = "tls-scanner/0.1"


def build_resolver(timeout: float) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


def normalize_domain(value: str) -> str:
    domain = value.strip().rstrip(".")
    if not domain:
        raise ValueError("Empty domain name")
    return domain.encode("idna").decode("ascii").lower()


def resolve_target(raw: str, sni_override: str | None, resolver: dns.resolver.Resolver) -> Target:
    candidate = raw.strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        domain = normalize_domain(candidate)
        ips = resolve_domain_ips(domain, resolver)
        canonical_name = resolve_canonical_name(domain, resolver)
        ptr_records = {ip: resolve_ptr_records(ip, resolver) for ip in ips}
        sni = normalize_domain(sni_override) if sni_override else domain
        sni_source = "user" if sni_override else "target-domain"
        return Target(
            raw=raw,
            kind="domain",
            normalized=domain,
            canonical_name=canonical_name,
            ips=ips,
            sni=sni,
            sni_source=sni_source,
            ptr_records=ptr_records,
        )

    ip_text = str(ip_obj)
    ptr_records = {ip_text: resolve_ptr_records(ip_text, resolver)}
    auto_sni = normalize_domain(sni_override) if sni_override else _pick_ptr_hostname(ptr_records[ip_text])
    sni_source = "user" if sni_override else ("ptr" if auto_sni else "none")
    return Target(
        raw=raw,
        kind="ip",
        normalized=ip_text,
        canonical_name=ptr_records[ip_text][0] if ptr_records[ip_text] else None,
        ips=[ip_text],
        sni=auto_sni,
        sni_source=sni_source,
        ptr_records=ptr_records,
    )


def resolve_domain_ips(domain: str, resolver: dns.resolver.Resolver) -> list[str]:
    values: list[str] = []
    for record_type in ("A", "AAAA"):
        try:
            answers = resolver.resolve(domain, record_type)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        for answer in answers:
            values.append(answer.to_text())
    return list(dict.fromkeys(values))


def resolve_canonical_name(domain: str, resolver: dns.resolver.Resolver) -> str | None:
    try:
        name = resolver.canonical_name(domain)
    except Exception:
        return None
    text = name.to_text(omit_final_dot=True)
    normalized = normalize_domain(text)
    return normalized if normalized != domain else None


def resolve_ptr_records(ip_text: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        reverse_name = dns.reversename.from_address(ip_text)
        answers = resolver.resolve(reverse_name, "PTR")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    return [answer.to_text().rstrip(".") for answer in answers]


def collect_domain_intel(
    domain: str,
    resolver: dns.resolver.Resolver,
    api_timeout: float,
) -> DomainIntel:
    records: dict[str, RecordResult] = {}
    for record_type in DNS_RECORD_TYPES:
        records[record_type] = query_record(domain, record_type, resolver)
    for label, (template, record_type) in SPECIAL_DNS_QUERIES.items():
        fqdn = template.format(domain=domain)
        records[label] = query_record(fqdn, record_type, resolver)
    rdap = fetch_rdap("domain", domain, api_timeout)
    return DomainIntel(records=records, rdap=rdap)


def collect_ip_intel(ip_text: str, resolver: dns.resolver.Resolver, api_timeout: float) -> IPIntel:
    return IPIntel(
        ip=ip_text,
        ptr=resolve_ptr_records(ip_text, resolver),
        rdap=fetch_rdap("ip", ip_text, api_timeout),
        ripe=fetch_ripe_stat(ip_text, api_timeout),
    )


def query_record(name: str, record_type: str, resolver: dns.resolver.Resolver) -> RecordResult:
    try:
        answers = resolver.resolve(name, record_type, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return RecordResult(record_type=record_type, error="NXDOMAIN")
    except dns.resolver.NoNameservers as exc:
        return RecordResult(record_type=record_type, error=f"No nameservers: {exc}")
    except dns.exception.Timeout:
        return RecordResult(record_type=record_type, error="DNS timeout")
    except Exception as exc:
        return RecordResult(record_type=record_type, error=str(exc))

    if answers.rrset is None:
        return RecordResult(record_type=record_type, values=[])

    values = []
    for answer in answers:
        if record_type == "TXT" and hasattr(answer, "strings"):
            values.append("".join(part.decode("utf-8", errors="replace") for part in answer.strings))
        else:
            values.append(answer.to_text())
    return RecordResult(record_type=record_type, values=sorted(dict.fromkeys(values)))


def fetch_rdap(kind: str, resource: str, timeout: float) -> RDAPSummary:
    encoded = urllib.parse.quote(resource, safe="")
    url = f"https://rdap.org/{kind}/{encoded}"
    try:
        payload = fetch_json(url, timeout)
    except Exception as exc:
        return RDAPSummary(raw_source=url, error=str(exc))

    events = {}
    for item in payload.get("events", []):
        action = item.get("eventAction")
        date = item.get("eventDate")
        if action and date:
            events[str(action)] = str(date)

    remarks = []
    for item in payload.get("remarks", []):
        for desc in item.get("description", []):
            if desc:
                remarks.append(str(desc))

    nameservers = [
        str(item.get("ldhName"))
        for item in payload.get("nameservers", [])
        if item.get("ldhName")
    ]

    return RDAPSummary(
        handle=_as_text(payload.get("handle")),
        name=_as_text(payload.get("name") or payload.get("ldhName")),
        country=_as_text(payload.get("country")),
        start=_as_text(payload.get("startAddress")),
        end=_as_text(payload.get("endAddress")),
        status=[str(item) for item in payload.get("status", []) if item],
        object_class=_as_text(payload.get("objectClassName")),
        events=events,
        nameservers=nameservers,
        remarks=remarks,
        entities=parse_entities(payload.get("entities", [])),
        raw_source=url,
    )


def fetch_ripe_stat(resource: str, timeout: float) -> RipeStatSummary:
    try:
        network = fetch_json(
            f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(resource)}",
            timeout,
        ).get("data", {})
        prefix = fetch_json(
            f"https://stat.ripe.net/data/prefix-overview/data.json?resource={urllib.parse.quote(resource)}",
            timeout,
        ).get("data", {})
        abuse = fetch_json(
            f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={urllib.parse.quote(resource)}",
            timeout,
        ).get("data", {})
        geo = fetch_json(
            f"https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={urllib.parse.quote(resource)}",
            timeout,
        ).get("data", {})
    except Exception as exc:
        return RipeStatSummary(error=str(exc))

    holder_rows = prefix.get("asns", [])
    geo_rows = []
    for item in geo.get("located_resources", []):
        for location in item.get("locations", []):
            geo_rows.append(
                {
                    "resource": item.get("resource"),
                    "country": location.get("country"),
                    "city": location.get("city"),
                    "latitude": location.get("latitude"),
                    "longitude": location.get("longitude"),
                    "covered_percentage": location.get("covered_percentage"),
                }
            )

    return RipeStatSummary(
        prefix=_as_text(network.get("prefix") or prefix.get("resource")),
        asns=[str(item) for item in network.get("asns", []) if item is not None],
        holders=[str(item.get("holder")) for item in holder_rows if item.get("holder")],
        block=_as_text(prefix.get("block", {}).get("resource")),
        block_desc=_as_text(prefix.get("block", {}).get("desc")),
        announced=prefix.get("announced"),
        abuse_contacts=[str(item) for item in abuse.get("abuse_contacts", []) if item],
        authoritative_rir=_as_text(abuse.get("authoritative_rir")),
        geolocation=geo_rows,
    )


def fetch_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return json.loads(response.read().decode(charset))


def parse_entities(items: Iterable[dict]) -> list[WhoisEntity]:
    parsed: list[WhoisEntity] = []

    def walk(entity_rows: Iterable[dict]) -> None:
        for entity in entity_rows:
            if not isinstance(entity, dict):
                continue
            parsed.append(
                WhoisEntity(
                    handle=_as_text(entity.get("handle")),
                    roles=[str(role) for role in entity.get("roles", []) if role],
                    name=vcard_lookup(entity.get("vcardArray"), "fn"),
                    emails=vcard_lookup_all(entity.get("vcardArray"), "email"),
                    phones=vcard_lookup_all(entity.get("vcardArray"), "tel"),
                )
            )
            walk(entity.get("entities", []))

    walk(items)

    deduped: list[WhoisEntity] = []
    seen: set[tuple[str | None, str | None, tuple[str, ...]]] = set()
    for item in parsed:
        key = (item.handle, item.name, tuple(item.roles))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def vcard_lookup(vcard: object, key: str) -> str | None:
    values = vcard_lookup_all(vcard, key)
    return values[0] if values else None


def vcard_lookup_all(vcard: object, key: str) -> list[str]:
    if not isinstance(vcard, list) or len(vcard) != 2 or not isinstance(vcard[1], list):
        return []
    values: list[str] = []
    for row in vcard[1]:
        if not isinstance(row, list) or len(row) < 4:
            continue
        if row[0] != key:
            continue
        value = row[3]
        if isinstance(value, str) and value:
            values.append(value)
    return values


def _pick_ptr_hostname(ptr_records: list[str]) -> str | None:
    for value in ptr_records:
        if value and not _looks_like_ip(value):
            return normalize_domain(value)
    return None


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _as_text(value: object) -> str | None:
    return str(value) if value not in (None, "") else None
