"""Fail-closed validation for explicitly authorized private IPv4 scan scopes."""

import ipaddress
import os


MAX_SCAN_ADDRESSES = 256
RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
TRUTHY_VALUES = {"1", "true", "yes", "on"}


class ScanScopeError(ValueError):
    """Raised when a requested scan target is outside the configured lab scope."""


def live_scanning_enabled():
    """Live Nmap execution is opt-in and disabled when the setting is absent."""
    return os.getenv("PORTSCOPE_LIVE_SCANNING", "false").strip().lower() in TRUTHY_VALUES


def _parse_private_network(value, *, setting_name):
    value = (value or "").strip()
    if not value:
        raise ScanScopeError(f"{setting_name} must contain a valid IPv4 address or CIDR.")

    try:
        network = ipaddress.ip_network(value if "/" in value else f"{value}/32", strict=True)
    except ValueError as exc:
        raise ScanScopeError(f"{setting_name} is not a valid IPv4 address or CIDR.") from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ScanScopeError(f"{setting_name} must use IPv4.")
    if not any(network.subnet_of(private_range) for private_range in RFC1918_NETWORKS):
        raise ScanScopeError(f"{setting_name} must be inside an RFC1918 private IPv4 range.")
    if network.num_addresses > MAX_SCAN_ADDRESSES:
        raise ScanScopeError(
            f"{setting_name} is too broad. PortScope accepts at most 256 IPv4 addresses per scope."
        )

    return network


def configured_authorized_networks(raw_value=None):
    """Read the local allowlist; every entry is limited to a private /24 or smaller."""
    if raw_value is None:
        raw_value = os.getenv("PORTSCOPE_AUTHORIZED_CIDRS", "")

    entries = [entry.strip() for entry in raw_value.split(",") if entry.strip()]
    if not entries:
        raise ScanScopeError(
            "No authorized lab scope is configured. Set PORTSCOPE_AUTHORIZED_CIDRS in your local .env."
        )

    return tuple(
        _parse_private_network(entry, setting_name="PORTSCOPE_AUTHORIZED_CIDRS")
        for entry in entries
    )


def validate_scan_target(target, authorized_cidrs=None):
    """Return a normalized target only when it fits an explicitly configured lab scope."""
    requested = _parse_private_network(target, setting_name="Target")
    allowed_networks = configured_authorized_networks(authorized_cidrs)

    if not any(requested.subnet_of(allowed) for allowed in allowed_networks):
        raise ScanScopeError(
            "Target is outside the configured authorized lab scope. Update the local allowlist only for a network you own or administer."
        )

    return requested.with_prefixlen
