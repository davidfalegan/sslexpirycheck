"""Core logic for checking a website's SSL/TLS certificate.

This module deliberately has no CLI-parsing or print statements in it —
it's pure logic that returns structured data (or raises an exception).
Keeping this separate from cli.py means we can unit test it without
touching stdout, and reuse it elsewhere later if we want to.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse


# Certificates encode their expiry as a string like "Jun  1 12:00:00 2027 GMT".
# This is the exact format OpenSSL/Python's ssl module emits, so we parse
# with a fixed format string rather than a generic date parser.
_CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y GMT"

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_HTTPS_PORT = 443


@dataclass
class CertificateInfo:
    hostname: str
    expires_at: datetime
    issuer: str

    @property
    def days_remaining(self) -> int:
        delta = self.expires_at - datetime.now(timezone.utc)
        return delta.days


class CertificateCheckError(Exception):
    """Raised when a certificate is invalid, expired, or unreachable.

    We keep this as ONE exception type (rather than letting ssl/socket
    exceptions leak out) so cli.py only has to catch one thing and doesn't
    need to know about the internals of the ssl/socket modules.
    """


def _extract_hostname(target: str) -> str:
    """Accepts either a bare hostname or a full URL and returns the hostname.

    e.g. "https://events.canonical.com/foo" -> "events.canonical.com"
         "events.canonical.com"              -> "events.canonical.com"
    """
    if "://" in target:
        parsed = urlparse(target)
        if not parsed.hostname:
            raise CertificateCheckError(f"Could not parse a hostname from '{target}'")
        return parsed.hostname
    return target


def check_certificate(
    target: str,
    port: int = DEFAULT_HTTPS_PORT,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> CertificateInfo:
    """Connect to `target` over TLS and return its certificate info.

    Raises CertificateCheckError if the connection fails, the handshake
    fails (e.g. expired/self-signed/hostname-mismatched cert), or the
    host is unreachable.
    """
    hostname = _extract_hostname(target)

    # create_default_context() gives us the same trust store and verification
    # behaviour as a real browser: hostname checking + CA chain validation
    # are both ON by default. We do NOT disable them — that's the whole
    # point of this tool.
    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        # This is the specific "cert is bad" case: expired, self-signed,
        # wrong hostname, untrusted CA, etc.
        raise CertificateCheckError(f"Certificate verification failed for {hostname}: {exc.verify_message}") from exc
    except (socket.gaierror, socket.timeout, ConnectionRefusedError, OSError) as exc:
        # This is the "couldn't even connect" case: DNS failure, host down,
        # firewall, wrong port, etc.
        raise CertificateCheckError(f"Could not connect to {hostname}:{port} — {exc}") from exc

    if not cert or "notAfter" not in cert:
        raise CertificateCheckError(f"Server at {hostname} did not present a usable certificate")

    expires_at = datetime.strptime(cert["notAfter"], _CERT_DATE_FORMAT).replace(tzinfo=timezone.utc)

    # issuer is a tuple-of-tuples structure; flatten it into a readable string.
    issuer_parts = [f"{key}={value}" for rdn in cert.get("issuer", ()) for key, value in rdn]
    issuer = ", ".join(issuer_parts) or "Unknown"

    return CertificateInfo(hostname=hostname, expires_at=expires_at, issuer=issuer)
