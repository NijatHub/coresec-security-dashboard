import requests
from user_agents import parse as parse_ua

def get_network_info(ip):
    # Return reasonable defaults
    result = {
        "ip": ip,
        "country": "Unknown",
        "city": "Unknown",
        "region": "Unknown",
        "timezone": "Unknown",
        "isp": "Unknown",
        "asn": "Unknown",
        "lat": None,
        "lon": None,
        "is_vpn": False,
    }

    # LOCALHOST should not call API
    if ip.startswith("127.") or ip == "localhost":
        result["country"] = "Localhost"
        result["city"] = "Local Machine"
        result["timezone"] = "Local System"
        return result

    try:
        url = (
            f"http://ip-api.com/json/{ip}"
            f"?fields=status,message,country,city,regionName,isp,org,as,lat,lon,proxy,timezone"
        )

        data = requests.get(url, timeout=3).json()

        if data.get("status") == "success":
            result["country"] = data.get("country", "Unknown")
            result["city"] = data.get("city", "Unknown")
            result["region"] = data.get("regionName", "Unknown")
            result["timezone"] = data.get("timezone", "Unknown")
            result["isp"] = data.get("isp", "Unknown")
            result["asn"] = data.get("as", "Unknown")
            result["lat"] = data.get("lat")
            result["lon"] = data.get("lon")
            result["is_vpn"] = data.get("proxy", False)

    except Exception as e:
        print("Network info error:", e)

    return result

def enrich_device_from_user_agent(device, user_agent: str):
    """
    Fills Device fields using the user-agent string.
    """
    ua = parse_ua(user_agent)

    device.os_name = ua.os.family or ""
    device.os_version = ua.os.version_string or ""
    device.browser_name = ua.browser.family or ""
    device.browser_version = ua.browser.version_string or ""

    if ua.is_mobile:
        device.device_type = "mobile"
    elif ua.is_tablet:
        device.device_type = "tablet"
    elif ua.is_pc:
        device.device_type = "desktop"
    elif ua.is_bot:
        device.device_type = "bot"
    else:
        device.device_type = "unknown"

    device.save()