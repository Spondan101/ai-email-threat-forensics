import re
import json
import urllib.request

def geolocate_ip(ip: str) -> dict:
    """Queries public IP intelligence endpoint for ISP and location."""
    if ip.startswith(("10.", "192.168.", "127.", "172.")) or not ip:
        return {"ip": ip, "status": "private_network"}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,isp,as"
        with urllib.request.urlopen(url, timeout=2) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return {"ip": ip, "status": "lookup_failed"}

def trace_received_hops(received_headers: list) -> list:
    """Reconstructs geographic route from bottom to top MTA hops."""
    hops = []
    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    for rec in reversed(received_headers):
        found = re.findall(ip_pattern, rec)
        if found:
            hops.append(geolocate_ip(found[0]))
    return hops