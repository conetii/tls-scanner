# TLS Scanner

A Python CLI for inspecting TLS and STARTTLS services on an IP address or domain. Started as a coursework project to bring TCP port discovery, TLS probing and network information into a single report.

It checks supported TLS versions and cipher suites, reports certificate details (including SANs and the certificate chain), SNI, ALPN and possible configuration issues. DNS, RDAP, BGP and certificate transparency data help put the results in context and find related services.

## Installation

You'll need Python 3.11 or newer and a recent OpenSSL CLI (with `s_client -no-interactive` support) in your PATH. From the project directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

## Usage

```sh
tls-scanner example.com --ports 443 --fast
tls-scanner 192.0.2.10 --sni example.com --ports 443,8443
tls-scanner example.com --ports common --json-out report-example.json
```

These are syntax examples, not intended scan targets. Use a network you have permission to test.

By default, `--ports auto` checks ports 1-1024 plus common service ports. Use `common` for a smaller set, `all` for ports 1-65535, or pass a custom list/range (e.g. `443,8000-8080`). SNI defaults to the target domain or a reverse DNS name for IP targets, and can be overridden with `--sni`.

The terminal report shows open TCP ports followed by a summary and details for detected TLS endpoints. On recognized service ports the scanner also tries STARTTLS. Use `--fast` to skip full cipher enumeration, `--json-out` to save the report, or `tls-scanner --help` for timeout and concurrency settings.

## Scope and limitations

The scanner also looks for nearby TLS services using nearby addresses, BGP prefixes and RDAP ranges. It can actively probe neighboring IPs in addition to the target, even with `--fast`. Make sure you have permission for that wider scope. It queries DNS and external services (rdap.org, RIPEstat and crt.sh), so it is not an offline scanner. Review reports before sharing them, as registration data can include contact information.

Full cipher enumeration can be slow and results depend on the capabilities of your local OpenSSL build, SNI and server-side rate limits. Service names are inferred from port numbers and protocol probes. The scores and neighbor rankings are heuristics, not proof of security or shared ownership. Certificate chain verification is reported, but the tool does not perform full hostname verification. Treat the output as a starting point for investigation rather than a full security audit.
