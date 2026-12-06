"""IP -> location lookup, plus distance math for impossible-travel detection.

A real deployment would use a GeoIP database (e.g. MaxMind) and a threat-intel feed
for anonymizers. Here we use a tiny table over the RFC 5737 documentation ranges,
so nothing maps to a real network.
"""

import ipaddress
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Geo:
    country: str
    city: str
    lat: float | None
    lon: float | None


UNKNOWN = Geo("??", "unknown", None, None)

_TABLE = [
    (ipaddress.ip_network("203.0.113.0/24"), Geo("US", "Austin", 30.27, -97.74)),
    (ipaddress.ip_network("198.51.100.0/24"), Geo("SG", "Singapore", 1.35, 103.82)),
    (ipaddress.ip_network("192.0.2.0/24"), Geo("DE", "Frankfurt", 50.11, 8.68)),
    (ipaddress.ip_network("127.0.0.0/8"), Geo("US", "Austin", 30.27, -97.74)),
]

# Stand-in for a Tor-exit / commercial-VPN feed.
_ANONYMIZERS = [ipaddress.ip_network("100.64.0.0/24")]


def _parse(ip: str):
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


def lookup(ip: str) -> Geo:
    addr = _parse(ip)
    if addr is None:
        return UNKNOWN
    for net, geo in _TABLE:
        if addr in net:
            return geo
    return UNKNOWN


def is_anonymizer(ip: str) -> bool:
    addr = _parse(ip)
    return addr is not None and any(addr in net for net in _ANONYMIZERS)


def distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance (haversine formula)."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))
