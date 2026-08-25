"""Command-line entrypoint for sslexpirycheck.

This module owns everything user-facing: argument parsing, printing,
and process exit codes. All the actual TLS work lives in core.py.
"""

from __future__ import annotations

import argparse
import sys

from sslexpirycheck.core import (
    DEFAULT_HTTPS_PORT,
    DEFAULT_TIMEOUT_SECONDS,
    CertificateCheckError,
    check_certificate,
)

# Exit codes: 0 = success is a Unix convention. We pick 1 for "cert invalid"
# and 2 for "usage/argument error" (argparse's own default) so scripts
# calling this tool can distinguish "bad cert" from "you typo'd a flag".
EXIT_OK = 0
EXIT_CERT_INVALID = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sslexpirycheck",
        description="Check whether a website's SSL/TLS certificate is valid, and when it expires.",
    )
    parser.add_argument(
        "target",
        help="Website to check, e.g. https://events.canonical.com or just the hostname",
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=DEFAULT_HTTPS_PORT,
        help=f"Port to connect on (default: {DEFAULT_HTTPS_PORT})",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Connection timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        info = check_certificate(args.target, port=args.port, timeout=args.timeout)
    except CertificateCheckError as exc:
        print(f"✗ Certificate is INVALID for {args.target}")
        print(f"  Reason: {exc}")
        return EXIT_CERT_INVALID

    print(f"✓ Certificate is VALID for {info.hostname}")
    print(f"  Expires: {info.expires_at.strftime('%Y-%m-%d %H:%M:%S UTC')} ({info.days_remaining} days remaining)")
    print(f"  Issuer:  {info.issuer}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
