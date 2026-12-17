from datetime import datetime, timezone
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse

MAX_REDIRECTS = 5


def is_public_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return addr.is_global


def resolve_and_validate_host(host: str, port: int) -> list[str]:
    if not host:
        raise ValueError("Missing hostname")
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ValueError(f"Could not resolve host: {host}")
    for ip_str in ips:
        if not is_public_ip(ip_str):
            raise ValueError(f"Blocked non-public IP address: {ip_str}")
    return ips


def trace_redirects(
    raw_url: str,
    max_redirects: int = MAX_REDIRECTS,
    timeout: float = 5.0,
) -> dict:
    current = raw_url.strip()
    if "://" not in current:
        current = "https://" + current

    chain = [current]
    blocked_reason = None
    error = None

    for _ in range(max_redirects + 1):
        parsed = urlparse(current)
        if parsed.scheme not in {"http", "https"}:
            blocked_reason = f"Unsupported scheme: {parsed.scheme}"
            break

        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        try:
            resolve_and_validate_host(host, port)
        except ValueError as exc:
            blocked_reason = str(exc)
            break
        except OSError as exc:
            error = f"DNS lookup failed: {exc}"
            break

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn_cls = (
            http.client.HTTPSConnection
            if parsed.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(host, port=port, timeout=timeout)
        try:
            conn.request(
                "HEAD",
                path,
                headers={"User-Agent": "india-scam-triage/0.1", "Connection": "close"},
            )
            resp = conn.getresponse()
            location = resp.getheader("Location")
            if resp.status in {301, 302, 303, 307, 308} and location:
                next_url = urljoin(current, location)
                chain.append(next_url)
                current = next_url
                continue
            break
        except OSError as exc:
            error = f"Connection failed: {exc}"
            break
        finally:
            conn.close()

    return {
        "chain": chain,
        "hops": len(chain) - 1,
        "final_url": chain[-1],
        "blocked_reason": blocked_reason,
        "error": error,
    }


def inspect_tls_certificate(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    resolve_and_validate_host(host, port)
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert() or {}

    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    age_days = None
    days_left = None
    now = datetime.now(timezone.utc)

    if not_before:
        issued = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        age_days = (now - issued).days
    if not_after:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_left = (expiry - now).days

    issuer_parts = dict(item[0] for item in cert.get("issuer", ()) if item)
    return {
        "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
        "cert_age_days": age_days,
        "days_until_expiry": days_left,
    }
