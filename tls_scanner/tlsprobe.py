from __future__ import annotations

import datetime as dt
import ipaddress
import re
import shutil
import socket
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache

from tls_scanner.models import CertInfo, CipherInfo, EndpointScan, VersionScanResult
from tls_scanner.progress import ProgressReporter

TLS_VERSION_FLAGS = {
    "TLSv1.3": "-tls1_3",
    "TLSv1.2": "-tls1_2",
    "TLSv1.1": "-tls1_1",
    "TLSv1.0": "-tls1",
}
DIRECT_SERVICE_HINTS = {
    443: "https",
    465: "smtps",
    563: "nntps",
    585: "imap3s",
    636: "ldaps",
    853: "dot",
    989: "ftps-data",
    990: "ftps",
    992: "telnets",
    993: "imaps",
    994: "ircs",
    995: "pop3s",
    2083: "cpanel-ssl",
    2087: "whm-ssl",
    2096: "webmail-ssl",
    2376: "docker-tls",
    2484: "oracle-tcps",
    5671: "amqps",
    5986: "winrm-https",
    6443: "kubernetes-api",
    6514: "syslog-tls",
    6697: "ircs",
    8443: "https-alt",
    8883: "mqtts",
    9200: "elasticsearch-https",
    9443: "https-alt",
    10443: "https-alt",
    15671: "rabbitmq-https",
}
STARTTLS_PROTOCOLS = {
    21: "ftp",
    23: "telnet",
    25: "smtp",
    110: "pop3",
    119: "nntp",
    143: "imap",
    389: "ldap",
    587: "smtp",
    3306: "mysql",
    4190: "sieve",
    5222: "xmpp",
    5269: "xmpp-server",
    5432: "postgres",
}
STARTTLS_NAME_PROTOCOLS = {"smtp", "lmtp", "xmpp", "xmpp-server"}
COMMON_PORTS = sorted(set(DIRECT_SERVICE_HINTS) | set(STARTTLS_PROTOCOLS))
AUTO_PORTS = sorted(
    set(range(1, 1025))
    | set(COMMON_PORTS)
    | {3306, 4190, 5222, 5269, 5432, 5671, 5986, 6443, 6514, 8443, 8883, 9200, 9443, 10443, 15671}
)
ALPN_OFFER = "h2,http/1.1,http/1.0,mqtt,imap,pop3,smtp,ftp,xmpp-client,xmpp-server"


def require_openssl() -> None:
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl not found in PATH")


def parse_port_spec(spec: str) -> list[int]:
    value = spec.strip().lower()
    if value == "auto":
        return AUTO_PORTS
    if value == "common":
        return COMMON_PORTS
    if value == "all":
        return list(range(1, 65536))

    ports: set[int] = set()
    for chunk in value.split(","):
        part = chunk.strip()
        if not part:
            continue
        if "-" in part:
            left, right = part.split("-", 1)
            start = int(left)
            end = int(right)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    invalid = [port for port in ports if not 1 <= port <= 65535]
    if invalid:
        raise ValueError(f"Invalid ports: {', '.join(map(str, sorted(invalid)))}")
    return sorted(ports)


def scan_open_ports(
    ip_text: str,
    ports: list[int],
    timeout: float,
    workers: int,
    progress: ProgressReporter | None = None,
) -> list[int]:
    family = socket.AF_INET6 if ipaddress.ip_address(ip_text).version == 6 else socket.AF_INET

    def probe(port: int) -> int | None:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            address = (ip_text, port, 0, 0) if family == socket.AF_INET6 else (ip_text, port)
            try:
                result = sock.connect_ex(address)
            except OSError:
                return None
            return port if result == 0 else None

    task_key = f"tcp:{ip_text}"
    if progress is not None:
        progress.start_task(task_key, f"TCP scan {ip_text}", len(ports))

    results: list[int] = []
    open_count = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {executor.submit(probe, port): port for port in ports}
        for future in as_completed(futures):
            port = future.result()
            if port is not None:
                results.append(port)
                open_count += 1
            if progress is not None:
                progress.advance(task_key, detail=f"open={open_count}")

    if progress is not None:
        progress.done(task_key, detail=f"open={open_count}")
    return sorted(results)


def scan_tls_on_ports(
    ip_text: str,
    open_ports: list[int],
    sni: str | None,
    sni_source: str | None,
    timeout: float,
    enumerate_ciphers: bool,
    enum_workers: int,
    progress: ProgressReporter | None = None,
) -> list[EndpointScan]:
    def work(port: int) -> list[EndpointScan]:
        if progress is not None:
            progress.note(f"TLS probe {ip_text}:{port}")
        return probe_port(
            ip_text=ip_text,
            port=port,
            sni=sni,
            sni_source=sni_source,
            timeout=timeout,
            enumerate_ciphers=enumerate_ciphers,
            enum_workers=enum_workers,
            progress=progress,
        )

    task_key = f"tls:{ip_text}"
    if progress is not None and open_ports:
        progress.start_task(task_key, f"TLS probe {ip_text}", len(open_ports))

    grouped: list[list[EndpointScan]] = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(open_ports)))) as executor:
        futures = [executor.submit(work, port) for port in open_ports]
        for future in as_completed(futures):
            result = future.result()
            grouped.append(result)
            if progress is not None and open_ports:
                found = sum(len(item) for item in grouped)
                progress.advance(task_key, detail=f"tls-endpoints={found}")

    endpoints = [item for group in grouped for item in group]
    if progress is not None and open_ports:
        progress.done(task_key, detail=f"tls-endpoints={len(endpoints)}")
    return sorted(endpoints, key=lambda row: (row.ip, row.port, row.transport))


def probe_port(
    ip_text: str,
    port: int,
    sni: str | None,
    sni_source: str | None,
    timeout: float,
    enumerate_ciphers: bool,
    enum_workers: int,
    progress: ProgressReporter | None = None,
) -> list[EndpointScan]:
    results: list[EndpointScan] = []
    sni_candidates = [(sni, sni_source)]
    if sni and sni_source not in {"user", "target-domain"}:
        sni_candidates.append((None, "none"))
    if not sni_candidates:
        sni_candidates = [(None, "none")]

    transport_candidates: list[tuple[str, str | None]] = [("direct", None)]
    if port in STARTTLS_PROTOCOLS:
        transport_candidates.append(("starttls", STARTTLS_PROTOCOLS[port]))

    for transport, starttls_protocol in transport_candidates:
        endpoint: EndpointScan | None = None
        for sni_value, sni_origin in sni_candidates:
            endpoint = probe_endpoint(
                ip_text=ip_text,
                port=port,
                sni=sni_value,
                sni_source=sni_origin,
                timeout=timeout,
                transport=transport,
                starttls_protocol=starttls_protocol,
                enumerate_ciphers=enumerate_ciphers,
                enum_workers=enum_workers,
                progress=progress,
            )
            if endpoint is not None:
                break
        if endpoint is not None:
            results.append(endpoint)
    return results


def probe_endpoint(
    ip_text: str,
    port: int,
    sni: str | None,
    sni_source: str | None,
    timeout: float,
    transport: str,
    starttls_protocol: str | None,
    enumerate_ciphers: bool,
    enum_workers: int,
    progress: ProgressReporter | None,
) -> EndpointScan | None:
    detail_output = run_s_client(
        ip_text=ip_text,
        port=port,
        timeout=timeout,
        sni=sni,
        starttls_protocol=starttls_protocol,
        brief=False,
    )
    protocol = parse_protocol(detail_output)
    if protocol is None:
        return None

    endpoint = EndpointScan(
        ip=ip_text,
        port=port,
        service=service_name(port, transport, starttls_protocol),
        transport=f"{transport}:{starttls_protocol}" if starttls_protocol else transport,
        protocol=protocol,
        best_cipher=parse_cipher(detail_output),
        best_version=protocol,
        sni=sni,
        sni_source=sni_source,
        alpn=parse_alpn(detail_output),
        verification=parse_verification(detail_output),
        temp_key=parse_temp_key(detail_output),
        cert=parse_certificate(detail_output),
    )

    versions = []
    for version in TLS_VERSION_FLAGS:
        versions.append(
            probe_version(
                ip_text=ip_text,
                port=port,
                version=version,
                sni=sni,
                starttls_protocol=starttls_protocol,
                timeout=timeout,
                enumerate_ciphers=enumerate_ciphers,
                enum_workers=enum_workers,
                progress=progress,
            )
        )
    endpoint.versions = versions

    best_version, best_cipher = choose_best_combo(endpoint.versions)
    if best_version:
        endpoint.best_version = best_version
    if best_cipher:
        endpoint.best_cipher = best_cipher.standard_name

    mark_preferred_cipher(endpoint.versions, best_version, best_cipher.standard_name if best_cipher else None)
    endpoint.warnings = build_warnings(endpoint)
    endpoint.score = compute_score(endpoint)
    return endpoint


def probe_version(
    ip_text: str,
    port: int,
    version: str,
    sni: str | None,
    starttls_protocol: str | None,
    timeout: float,
    enumerate_ciphers: bool,
    enum_workers: int,
    progress: ProgressReporter | None,
) -> VersionScanResult:
    output = run_s_client(
        ip_text=ip_text,
        port=port,
        timeout=timeout,
        sni=sni,
        starttls_protocol=starttls_protocol,
        version=version,
        brief=True,
    )
    protocol = parse_protocol(output)
    if protocol != version:
        return VersionScanResult(version=version, supported=False, error=extract_error(output))

    handshake_cipher = parse_cipher(output)
    result = VersionScanResult(version=version, supported=True, handshake_cipher=handshake_cipher)
    if not enumerate_ciphers:
        if handshake_cipher:
            result.accepted_ciphers = [
                CipherInfo(
                    standard_name=handshake_cipher,
                    openssl_name=handshake_cipher,
                    protocol_label=version,
                )
            ]
        return result

    accepted = enumerate_version_ciphers(
        ip_text=ip_text,
        port=port,
        version=version,
        sni=sni,
        starttls_protocol=starttls_protocol,
        timeout=timeout,
        workers=enum_workers,
        progress=progress,
    )
    result.accepted_ciphers = accepted
    if handshake_cipher and not any(item.standard_name == handshake_cipher for item in accepted):
        result.accepted_ciphers.insert(
            0,
            CipherInfo(
                standard_name=handshake_cipher,
                openssl_name=handshake_cipher,
                protocol_label=version,
            ),
        )
    return result


def enumerate_version_ciphers(
    ip_text: str,
    port: int,
    version: str,
    sni: str | None,
    starttls_protocol: str | None,
    timeout: float,
    workers: int,
    progress: ProgressReporter | None,
) -> list[CipherInfo]:
    catalog = list_version_ciphers(version)
    task_key = f"cipher:{ip_text}:{port}:{starttls_protocol or 'direct'}:{version}"
    if progress is not None and len(catalog) > 1:
        progress.start_task(task_key, f"Cipher scan {ip_text}:{port} {version}", len(catalog))

    def probe(cipher: CipherInfo) -> CipherInfo | None:
        output = run_s_client(
            ip_text=ip_text,
            port=port,
            timeout=timeout,
            sni=sni,
            starttls_protocol=starttls_protocol,
            version=version,
            brief=True,
            cipher=cipher,
        )
        protocol = parse_protocol(output)
        chosen_cipher = parse_cipher(output)
        if protocol == version and chosen_cipher:
            return CipherInfo(
                standard_name=chosen_cipher,
                openssl_name=cipher.openssl_name,
                protocol_label=version,
                key_exchange=cipher.key_exchange,
                authentication=cipher.authentication,
                encryption=cipher.encryption,
                mac=cipher.mac,
            )
        return None

    results: list[CipherInfo | None] = []
    accepted_count = 0
    with ThreadPoolExecutor(max_workers=min(16, max(1, workers), max(1, len(catalog)))) as executor:
        futures = [executor.submit(probe, cipher) for cipher in catalog]
        for future in as_completed(futures):
            item = future.result()
            results.append(item)
            if item is not None:
                accepted_count += 1
            if progress is not None and len(catalog) > 1:
                progress.advance(task_key, detail=f"accepted={accepted_count}")

    accepted: list[CipherInfo] = []
    seen: set[str] = set()
    for item in results:
        if item is None or item.standard_name in seen:
            continue
        seen.add(item.standard_name)
        accepted.append(item)
    if progress is not None and len(catalog) > 1:
        progress.done(task_key, detail=f"accepted={len(accepted)}")
    return accepted


@lru_cache(maxsize=None)
def list_version_ciphers(version: str) -> tuple[CipherInfo, ...]:
    if version == "TLSv1.3":
        cmd = ["openssl", "ciphers", "-stdname", "-s", "-tls1_3"]
    elif version == "TLSv1.2":
        cmd = ["openssl", "ciphers", "-stdname", "-s", "-tls1_2", "ALL:@SECLEVEL=0"]
    elif version == "TLSv1.1":
        cmd = ["openssl", "ciphers", "-stdname", "-s", "-tls1_1", "ALL:@SECLEVEL=0"]
    elif version == "TLSv1.0":
        cmd = ["openssl", "ciphers", "-stdname", "-s", "-tls1", "ALL:@SECLEVEL=0"]
    else:
        return ()

    output = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    rows: list[CipherInfo] = []
    for line in output.stdout.splitlines():
        match = re.match(
            r"^(?P<std>\S+)\s+-\s+(?P<ossl>\S+)\s+(?P<proto>\S+)\s+Kx=(?P<kx>\S+)\s+Au=(?P<au>\S+)\s+Enc=(?P<enc>\S+)\s+Mac=(?P<mac>\S+)$",
            line.strip(),
        )
        if not match:
            continue
        rows.append(
            CipherInfo(
                standard_name=match.group("std"),
                openssl_name=match.group("ossl"),
                protocol_label=canonicalize_protocol(match.group("proto")),
                key_exchange=match.group("kx"),
                authentication=match.group("au"),
                encryption=match.group("enc"),
                mac=match.group("mac"),
            )
        )
    return tuple(rows)


def run_s_client(
    ip_text: str,
    port: int,
    timeout: float,
    sni: str | None,
    starttls_protocol: str | None,
    version: str | None = None,
    brief: bool = True,
    cipher: CipherInfo | None = None,
) -> str:
    cmd = ["openssl", "s_client", "-connect", f"{ip_text}:{port}", "-no-interactive", "-legacy_server_connect"]
    if brief:
        cmd.append("-brief")
    else:
        cmd.extend(["-showcerts", "-status"])

    if sni:
        cmd.extend(["-servername", sni])
    else:
        cmd.append("-noservername")

    if starttls_protocol:
        cmd.extend(["-starttls", starttls_protocol])
        if starttls_protocol in STARTTLS_NAME_PROTOCOLS:
            cmd.extend(["-name", sni or "scanner.local"])
    else:
        cmd.extend(["-alpn", ALPN_OFFER])

    if version:
        cmd.append(TLS_VERSION_FLAGS[version])
        if version != "TLSv1.3" and cipher is None:
            cmd.extend(["-cipher", "ALL:@SECLEVEL=0"])

    if cipher is not None:
        if version == "TLSv1.3":
            cmd.extend(["-ciphersuites", cipher.standard_name])
        else:
            cmd.extend(["-cipher", cipher.openssl_name])

    try:
        proc = subprocess.run(
            cmd,
            check=False,
            input="",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        partial = _decode_maybe_bytes(exc.stdout) + _decode_maybe_bytes(exc.stderr)
        return partial + "\nTIMEOUT"
    return (proc.stdout or "") + (proc.stderr or "")


def _decode_maybe_bytes(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def parse_protocol(output: str) -> str | None:
    patterns = [
        r"^Protocol version:\s*(.+)$",
        r"^Protocol:\s*(.+)$",
        r"^New,\s*(TLSv1(?:\.3|\.2|\.1)?)\s*,",
    ]
    for pattern in patterns:
        match = re.search(pattern, output, flags=re.MULTILINE)
        if match:
            return canonicalize_protocol(match.group(1).strip())
    return None


def parse_cipher(output: str) -> str | None:
    patterns = [
        r"^Ciphersuite:\s*(.+)$",
        r"^Cipher is\s+(.+)$",
    ]
    for pattern in patterns:
        match = re.search(pattern, output, flags=re.MULTILINE)
        if match:
            return match.group(1).strip()
    return None


def parse_alpn(output: str) -> str | None:
    match = re.search(r"^ALPN protocol:\s*(.+)$", output, flags=re.MULTILINE)
    if match:
        return match.group(1).strip()
    if "No ALPN negotiated" in output:
        return "none"
    return None


def parse_verification(output: str) -> str | None:
    for pattern in (r"^Verification:\s*(.+)$", r"^Verify return code:\s*(.+)$"):
        match = re.search(pattern, output, flags=re.MULTILINE)
        if match:
            return match.group(1).strip()
    return None


def parse_temp_key(output: str) -> str | None:
    for pattern in (r"^Server Temp Key:\s*(.+)$", r"^Negotiated TLS1\.3 group:\s*(.+)$"):
        match = re.search(pattern, output, flags=re.MULTILINE)
        if match:
            return match.group(1).strip()
    return None


def parse_certificate(output: str) -> CertInfo | None:
    pem_match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        output,
        flags=re.DOTALL,
    )
    if pem_match is None:
        return None
    pem_text = pem_match.group(0)

    chain_subjects = [match.group(1).strip() for match in re.finditer(r"^\s*\d+\s+s:(.+)$", output, flags=re.MULTILINE)]

    with tempfile.NamedTemporaryFile("w+", delete=True) as handle:
        handle.write(pem_text)
        handle.flush()
        proc = subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                handle.name,
                "-noout",
                "-subject",
                "-issuer",
                "-startdate",
                "-enddate",
                "-serial",
                "-fingerprint",
                "-sha1",
                "-ext",
                "subjectAltName",
            ],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )

    text = (proc.stdout or "") + (proc.stderr or "")
    cert = CertInfo(
        subject=extract_simple_value(text, "subject="),
        issuer=extract_simple_value(text, "issuer="),
        not_before=extract_simple_value(text, "notBefore="),
        not_after=extract_simple_value(text, "notAfter="),
        serial=extract_simple_value(text, "serial="),
        fingerprint=extract_simple_value(text, "sha1 Fingerprint="),
        chain_subjects=chain_subjects,
    )
    san_match = re.search(r"X509v3 Subject Alternative Name:\s*\n\s*(.+)", text, flags=re.MULTILINE)
    if san_match:
        cert.san = [item.strip() for item in san_match.group(1).split(",") if item.strip()]
    return cert


def extract_simple_value(text: str, prefix: str) -> str | None:
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def extract_error(output: str) -> str | None:
    candidates = []
    for line in output.splitlines():
        lowered = line.lower()
        if any(token in lowered for token in ("error", "alert", "wrong version", "handshake failure", "timeout")):
            compact = line.strip()
            match = re.search(r"SSL routines:([^:]+):([^:]+)", compact)
            if match:
                compact = f"{match.group(1)}: {match.group(2)}"
            elif compact == "TIMEOUT":
                compact = "timeout"
            candidates.append(compact)
    if candidates:
        return candidates[-1]
    if output.strip():
        return output.strip().splitlines()[-1].strip()
    return None


def canonicalize_protocol(value: str) -> str:
    text = value.strip()
    if text == "TLSv1":
        return "TLSv1.0"
    return text


def service_name(port: int, transport: str, starttls_protocol: str | None) -> str:
    if transport == "starttls" and starttls_protocol:
        return starttls_protocol
    return DIRECT_SERVICE_HINTS.get(port, "tls")


def choose_best_combo(versions: list[VersionScanResult]) -> tuple[str | None, CipherInfo | None]:
    best_version = None
    best_cipher = None
    best_score = -10_000
    for version in versions:
        if not version.supported:
            continue
        if version.accepted_ciphers:
            candidates = version.accepted_ciphers
        elif version.handshake_cipher:
            candidates = [CipherInfo(version.handshake_cipher, version.handshake_cipher, version.version)]
        else:
            candidates = []
        for cipher in candidates:
            score = version_score(version.version) + cipher_score(cipher.standard_name)
            if score > best_score:
                best_score = score
                best_version = version.version
                best_cipher = cipher
    return best_version, best_cipher


def mark_preferred_cipher(versions: list[VersionScanResult], best_version: str | None, best_cipher: str | None) -> None:
    if not best_version or not best_cipher:
        return
    for version in versions:
        for cipher in version.accepted_ciphers:
            if version.version == best_version and cipher.standard_name == best_cipher:
                cipher.preferred = True


def build_warnings(endpoint: EndpointScan) -> list[str]:
    warnings: list[str] = []
    supported_versions = {version.version for version in endpoint.versions if version.supported}
    if "TLSv1.0" in supported_versions:
        warnings.append("Legacy TLS 1.0 supported")
    if "TLSv1.1" in supported_versions:
        warnings.append("Legacy TLS 1.1 supported")

    accepted_names = [
        cipher.standard_name
        for version in endpoint.versions
        for cipher in version.accepted_ciphers
    ]
    if any(is_insecure_cipher(name) for name in accepted_names):
        warnings.append("Weak or obsolete cipher suites detected")

    if endpoint.cert and endpoint.cert.not_after:
        expires = parse_certificate_date(endpoint.cert.not_after)
        if expires is not None:
            now = dt.datetime.now(dt.UTC)
            if expires <= now:
                warnings.append("Certificate has expired")
            elif expires - now <= dt.timedelta(days=30):
                warnings.append("Certificate expires within 30 days")

    if endpoint.verification and "ok" not in endpoint.verification.lower() and endpoint.verification.upper() != "OK":
        warnings.append(f"Certificate chain verification: {endpoint.verification}")
    return warnings


def compute_score(endpoint: EndpointScan) -> int:
    score = 0
    score += version_score(endpoint.best_version or "")
    if endpoint.best_cipher:
        score += cipher_score(endpoint.best_cipher)
    score -= 15 * sum(1 for item in endpoint.warnings if "TLS 1." in item)
    if any("weak" in item.lower() for item in endpoint.warnings):
        score -= 30
    if endpoint.cert and endpoint.cert.not_after:
        expires = parse_certificate_date(endpoint.cert.not_after)
        if expires is not None:
            now = dt.datetime.now(dt.UTC)
            if expires <= now:
                score -= 60
    return max(0, min(100, score // 5))


def version_score(version: str) -> int:
    return {
        "TLSv1.3": 400,
        "TLSv1.2": 300,
        "TLSv1.1": 150,
        "TLSv1.0": 100,
    }.get(version, 0)


def cipher_score(name: str) -> int:
    score = 0
    upper = name.upper()
    if "CHACHA20" in upper:
        score += 120
    if "AES_256_GCM" in upper or "AES256-GCM" in upper:
        score += 115
    if "AES_128_GCM" in upper or "AES128-GCM" in upper:
        score += 105
    if "CCM" in upper:
        score += 90
    if "ECDHE" in upper or upper.startswith("TLS_AES_") or upper.startswith("TLS_CHACHA20"):
        score += 60
    if "DHE" in upper and "ECDHE" not in upper:
        score += 40
    if "_RSA_" in upper or upper.startswith("AES") or upper.startswith("CAMELLIA"):
        score -= 15
    if "CBC" in upper:
        score -= 40
    if any(token in upper for token in ("3DES", "DES", "RC4", "NULL", "MD5", "EXPORT", "ANON", "ADH", "AECDH")):
        score -= 150
    if "SHA" in upper and "SHA256" not in upper and "SHA384" not in upper:
        score -= 50
    return score


def is_insecure_cipher(name: str) -> bool:
    upper = name.upper()
    return any(token in upper for token in ("3DES", "DES", "RC4", "NULL", "MD5", "EXPORT", "ANON", "ADH", "AECDH"))


def parse_certificate_date(value: str) -> dt.datetime | None:
    for pattern in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = dt.datetime.strptime(value, pattern)
        except ValueError:
            continue
        return parsed.replace(tzinfo=dt.UTC)
    return None
