from functools import lru_cache
import ipaddress
import json
import re
import urllib.request

# IPv4 or bracketed/unbracketed IPv6 token candidates
_IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_IPV6_RE = re.compile(r"(?:\[([0-9a-fA-F:]+)\]|(?<![0-9a-fA-F:])([0-9a-fA-F]{0,4}:[0-9a-fA-F:]{2,})(?![0-9a-fA-F:]))")


_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def _classify_non_global_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a status string if the IP is not publicly routable on the global Internet."""
    if ip_obj.is_reserved or ip_obj.is_multicast or any(ip_obj in net for net in _DOC_NETWORKS):
        return "reserved_or_documentation"
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
        return "private_network"
    if not ip_obj.is_global:
        return "reserved_or_documentation"
    return None


@lru_cache(maxsize=512)
def _cached_lookup(ip_str: str) -> dict:
    """Query HTTPS geolocation endpoint first, falling back to ip-api.com."""
    # 1) HTTPS via ipwho.is
    try:
        url = f"https://ipwho.is/{ip_str}"
        req = urllib.request.Request(url, headers={"User-Agent": "SIH-Email-Forensics/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("success") is True:
            conn = data.get("connection") or {}
            asn = conn.get("asn")
            org = conn.get("org") or ""
            return {
                "ip": ip_str,
                "status": "success",
                "country": data.get("country", ""),
                "city": data.get("city", ""),
                "lat": data.get("latitude"),
                "lon": data.get("longitude"),
                "isp": conn.get("isp") or org,
                "as": f"AS{asn} {org}".strip() if asn else "",
            }
    except Exception:
        pass

    # 2) Fallback to ip-api.com
    try:
        url = f"http://ip-api.com/json/{ip_str}?fields=status,country,city,lat,lon,isp,as"
        with urllib.request.urlopen(url, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        data.setdefault("ip", ip_str)
        return data
    except Exception:
        return {"ip": ip_str, "status": "lookup_failed"}


def geolocate_ip(ip: str) -> dict:
    """Validate an IPv4/IPv6 address and query public IP intelligence for ISP and location."""
    clean_ip = (ip or "").strip().strip("[]")
    if not clean_ip:
        return {"ip": ip, "status": "private_network"}
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"ip": ip, "status": "invalid_ip"}

    non_global = _classify_non_global_ip(ip_obj)
    if non_global:
        return {"ip": str(ip_obj), "status": non_global}

    return dict(_cached_lookup(str(ip_obj)))


def _extract_ips_from_header(header: str) -> list[str]:
    """Extract valid IPv4 and IPv6 addresses from a single Received header."""
    candidates: list[str] = []
    for match in _IPV4_RE.findall(header):
        candidates.append(match)
    for g1, g2 in _IPV6_RE.findall(header):
        token = g1 or g2
        if token and ":" in token and not token.startswith("::ffff:"):
            candidates.append(token)
        elif token and token.startswith("::ffff:"):
            candidates.append(token)

    valid: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        try:
            ip_obj = ipaddress.ip_address(cand)
            norm = str(ip_obj)
            if norm not in seen:
                seen.add(norm)
                valid.append(norm)
        except ValueError:
            continue
    return valid


def trace_received_hops(received_headers: list) -> list:
    """Reconstruct geographic route from bottom (originating) to top (receiving) MTA hops."""
    hops: list[dict] = []
    for rec in reversed(received_headers or []):
        ips = _extract_ips_from_header(str(rec))
        if not ips:
            continue

        # Prefer the first global IP in the header rather than internal loopback/private NAT IPs
        chosen_ip = ips[0]
        for candidate in ips:
            try:
                if _classify_non_global_ip(ipaddress.ip_address(candidate)) is None:
                    chosen_ip = candidate
                    break
            except ValueError:
                continue

        hops.append(geolocate_ip(chosen_ip))
    return hops
