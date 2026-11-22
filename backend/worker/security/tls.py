"""Inspect a site's HTTPS certificate and which TLS versions it accepts.

Only handshakes are made: nothing is sent after the connection is encrypted.
The caller runs the target guard before each connection (see checks.py).
"""

import socket
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime


@dataclass
class TlsReport:
    host: str
    port: int
    reachable: bool = True
    # Set when a normal, fully verified handshake fails (expired, self-signed, wrong name ...).
    verify_error: str | None = None
    not_after: datetime | None = None
    issuer: str | None = None
    protocol: str | None = None  # negotiated with modern settings, e.g. "TLSv1.3"
    legacy_accepted: list[str] = field(default_factory=list)  # e.g. ["TLSv1", "TLSv1.1"]
    legacy_testable: bool = True  # False when this machine's OpenSSL cannot even offer old versions

    @property
    def days_left(self) -> int | None:
        if self.not_after is None:
            return None
        return (self.not_after - datetime.now(UTC)).days


def _name(parts: object) -> str:
    """The issuer's organisation (or common name) from Python's nested certificate tuples."""
    values: dict[str, str] = {}
    if isinstance(parts, tuple):
        for group in parts:
            for item in group if isinstance(group, tuple) else ():
                if isinstance(item, tuple) and len(item) == 2:
                    values[str(item[0])] = str(item[1])
    return values.get("organizationName") or values.get("commonName") or "unknown"


def inspect_tls(host: str, port: int, timeout_s: float = 10.0) -> TlsReport:
    report = TlsReport(host=host, port=port)

    # 1. A normal handshake, exactly as a browser would verify it.
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            report.protocol = tls.version()
            cert = tls.getpeercert() or {}
            not_after = cert.get("notAfter")
            if isinstance(not_after, str):
                try:
                    report.not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)
                except (ValueError, OverflowError, OSError):
                    report.not_after = None  # unreadable date: skip the expiry check, keep the scan going
            issuer = cert.get("issuer")
            if isinstance(issuer, tuple):
                report.issuer = _name(issuer)
    except ssl.SSLCertVerificationError as exc:
        report.verify_error = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError):
        report.reachable = False
        return report

    # 2. Old protocol versions that browsers no longer accept.
    for name, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy.check_hostname = False
        legacy.verify_mode = ssl.CERT_NONE  # only asking "would you talk TLS 1.0?", not trusting the answer
        try:
            legacy.minimum_version = version
            legacy.maximum_version = version
            legacy.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            report.legacy_testable = False
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout_s) as raw, legacy.wrap_socket(raw, server_hostname=host) as tls:
                if tls.version() == name:
                    report.legacy_accepted.append(name)
        except ssl.SSLError as exc:
            if "no protocols available" in str(exc).lower():
                report.legacy_testable = False  # our own OpenSSL would not offer it, so the server was never asked
            # any other handshake error: the server refused the old version, which is what we want
        except OSError:
            pass  # connection problems: nothing to conclude
    return report
