"""Where the vendors behind the exploit feed are headquartered.

This exists so the globe can plot something **true**. The feeds carry no
location at all -- CISA does not say where a vulnerability is being exploited
and NVD does not say where anyone is -- so the only honest thing to position a
dot by is a fact about the vendor itself. A dot here means "this organisation,
which is headquartered at this place, has a CVE in the feed". It does not mean
anything is happening there.

The table is deliberately hand-written and deliberately incomplete. 70 vendors
cover about 80% of CISA's catalogue; the long tail is left unmapped and those
CVEs simply get no dot, which is better than inventing a country for them.
Community projects with no company behind them are mapped only where the
foundation that holds them has a real address, and skipped otherwise.
"""

from __future__ import annotations

import re


# name -> (place, latitude, longitude)
HQ: dict[str, tuple[str, float, float]] = {
    # -- United States, west --------------------------------------------------
    "microsoft": ("Redmond, US", 47.67, -122.12),
    "cisco": ("San Jose, US", 37.34, -121.89),
    "apple": ("Cupertino, US", 37.33, -122.03),
    "adobe": ("San Jose, US", 37.33, -121.89),
    "google": ("Mountain View, US", 37.42, -122.08),
    "android": ("Mountain View, US", 37.42, -122.08),
    "fortinet": ("Sunnyvale, US", 37.37, -122.04),
    "juniper networks": ("Sunnyvale, US", 37.37, -122.04),
    "jfrog": ("Sunnyvale, US", 37.37, -122.04),
    "palo alto networks": ("Santa Clara, US", 37.35, -121.96),
    "arista": ("Santa Clara, US", 37.35, -121.96),
    "nvidia": ("Santa Clara, US", 37.35, -121.96),
    "servicenow": ("Santa Clara, US", 37.35, -121.96),
    "wso2": ("Santa Clara, US", 37.35, -121.96),
    "sonicwall": ("Milpitas, US", 37.43, -121.90),
    "trellix": ("Milpitas, US", 37.43, -121.90),
    "vmware": ("Palo Alto, US", 37.44, -122.14),
    "broadcom": ("Palo Alto, US", 37.44, -122.14),
    "hewlett packard enterprise": ("Spring, US", 30.08, -95.42),
    "netgear": ("San Jose, US", 37.34, -121.89),
    "zoom": ("San Jose, US", 37.34, -121.89),
    "qualcomm": ("San Diego, US", 32.72, -117.16),
    "barracuda networks": ("Campbell, US", 37.29, -121.95),
    "plex": ("Los Gatos, US", 37.23, -121.96),
    "netflix": ("Los Gatos, US", 37.23, -121.96),
    "mozilla": ("San Francisco, US", 37.77, -122.42),
    "gitlab": ("San Francisco, US", 37.77, -122.42),
    "splunk": ("San Francisco, US", 37.77, -122.42),
    "salesforce": ("San Francisco, US", 37.77, -122.42),
    "hashicorp": ("San Francisco, US", 37.77, -122.42),
    "berriai": ("San Francisco, US", 37.77, -122.42),
    "linux": ("San Francisco, US", 37.77, -122.42),
    "jenkins": ("San Francisco, US", 37.77, -122.42),
    "wordpress": ("San Francisco, US", 37.77, -122.42),
    "automattic": ("San Francisco, US", 37.77, -122.42),
    "meta platforms": ("Menlo Park, US", 37.45, -122.18),
    "f5": ("Seattle, US", 47.61, -122.33),
    "watchguard": ("Seattle, US", 47.61, -122.33),
    "veeam": ("Kirkland, US", 47.68, -122.21),
    "liferay": ("Diamond Bar, US", 34.03, -117.81),
    "drupal": ("Portland, US", 45.52, -122.68),
    "osgeo": ("Beaverton, US", 45.49, -122.80),
    "craft cms": ("Bend, US", 44.06, -121.32),
    "ivanti": ("South Jordan, US", 40.56, -111.93),
    "langflow": ("Santa Clara, US", 37.35, -121.96),
    "accellion": ("Palo Alto, US", 37.44, -122.14),
    # -- United States, central and east --------------------------------------
    "oracle": ("Austin, US", 30.27, -97.74),
    "solarwinds": ("Austin, US", 30.27, -97.74),
    "dell": ("Round Rock, US", 30.51, -97.68),
    "fortra": ("Eden Prairie, US", 44.85, -93.47),
    "rockwell automation": ("Milwaukee, US", 43.04, -87.91),
    "progress": ("Burlington, US", 42.50, -71.20),
    "n-able": ("Burlington, US", 42.50, -71.20),
    "gnu": ("Boston, US", 42.36, -71.06),
    "red hat": ("Raleigh, US", 35.78, -78.64),
    "ibm": ("Armonk, US", 41.11, -73.72),
    "ubiquiti": ("New York, US", 40.71, -74.01),
    "mongodb": ("New York, US", 40.71, -74.01),
    "grafana labs": ("New York, US", 40.71, -74.01),
    "synacor": ("Buffalo, US", 42.89, -78.88),
    "apache": ("Wilmington, US", 39.74, -75.55),
    "citrix": ("Fort Lauderdale, US", 26.12, -80.14),
    "gladinet": ("Boca Raton, US", 26.37, -80.10),
    "kaseya": ("Miami, US", 25.76, -80.19),
    "connectwise": ("Tampa, US", 27.95, -82.46),
    "beyondtrust": ("Johns Creek, US", 34.03, -84.20),
    "nagios": ("Saint Paul, US", 44.95, -93.09),
    # -- Europe ---------------------------------------------------------------
    "sap": ("Walldorf, DE", 49.31, 8.64),
    "siemens": ("Munich, DE", 48.14, 11.58),
    "nextcloud": ("Stuttgart, DE", 48.78, 9.18),
    "rarlab": ("Berlin, DE", 52.52, 13.40),
    "jetbrains": ("Prague, CZ", 50.08, 14.44),
    "kentico": ("Brno, CZ", 49.20, 16.61),
    "arm": ("Cambridge, GB", 52.21, 0.14),
    "exim": ("Cambridge, GB", 52.21, 0.14),
    "sophos": ("Abingdon, GB", 51.67, -1.28),
    "mikrotik": ("Riga, LV", 56.95, 24.11),
    "zabbix": ("Riga, LV", 56.95, 24.11),
    "sitecore": ("Copenhagen, DK", 55.68, 12.57),
    "acronis": ("Schaffhausen, CH", 47.70, 8.63),
    "schneider electric": ("Rueil-Malmaison, FR", 48.88, 2.18),
    "check point": ("Tel Aviv, IL", 32.08, 34.78),
    "danfoss": ("Nordborg, DK", 55.06, 9.75),
    # -- Asia-Pacific ---------------------------------------------------------
    "d-link": ("Taipei, TW", 25.03, 121.57),
    "qnap": ("Taipei, TW", 25.03, 121.57),
    "delta electronics": ("Taipei, TW", 25.03, 121.57),
    "advantech": ("Taipei, TW", 25.03, 121.57),
    "asus": ("Taipei, TW", 25.03, 121.57),
    "gigabyte": ("New Taipei, TW", 25.01, 121.47),
    "zyxel": ("Hsinchu, TW", 24.80, 120.97),
    "draytek": ("Hsinchu, TW", 24.80, 120.97),
    "tp-link": ("Shenzhen, CN", 22.54, 114.06),
    "tenda": ("Shenzhen, CN", 22.54, 114.06),
    "huawei": ("Shenzhen, CN", 22.54, 114.06),
    "hikvision": ("Hangzhou, CN", 30.27, 120.15),
    "dahua": ("Hangzhou, CN", 30.27, 120.15),
    "samsung": ("Suwon, KR", 37.27, 127.01),
    "lg": ("Seoul, KR", 37.57, 126.98),
    "trend micro": ("Tokyo, JP", 35.68, 139.69),
    "fujitsu": ("Tokyo, JP", 35.68, 139.69),
    "zoho": ("Chennai, IN", 13.08, 80.27),
    "atlassian": ("Sydney, AU", -33.87, 151.21),
    "papercut": ("Melbourne, AU", -37.81, 144.96),
    # -- Canada ---------------------------------------------------------------
    "mitel": ("Ottawa, CA", 45.42, -75.70),
    "sangoma": ("Markham, CA", 43.86, -79.34),
    "blackberry": ("Waterloo, CA", 43.46, -80.52),
}

# Vendor strings in CISA's catalogue are not tidy: "Microsoft Corporation",
# "Cisco Systems", "Palo Alto Networks, Inc.". Strip the corporate furniture
# before looking a name up.
_NOISE = re.compile(
    r"\b(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|ag|sa|plc|"
    r"technologies|technology|systems|software|networks|labs|group|company|"
    r"foundation|project|the)\b",
    re.IGNORECASE,
)


def normalise(raw: str) -> str:
    text = _NOISE.sub(" ", str(raw or "").replace(",", " ").replace(".", " "))
    return " ".join(text.split()).lower()


# Both sides of the lookup go through `normalise`, so a key may be written the
# way the vendor writes it ("Palo Alto Networks") without the noise-stripper
# then failing to find it.
_LOOKUP: dict[str, tuple[str, float, float]] = {}


def _build() -> None:
    for name, place in HQ.items():
        _LOOKUP[normalise(name)] = place


def locate(vendor: str) -> dict[str, object] | None:
    """Where a vendor is headquartered, or None when we do not know.

    None is a real answer here: an unmapped vendor gets no dot rather than a
    guessed one.
    """
    name = normalise(vendor)
    if not name:
        return None
    hit = _LOOKUP.get(name)
    if hit is None:
        # "Fortinet FortiOS" and the like: the vendor field sometimes carries
        # the product too, so try the leading words.
        words = name.split()
        for size in (3, 2, 1):
            if len(words) > size and (hit := _LOOKUP.get(" ".join(words[:size]))):
                break
        else:
            return None
    place, lat, lon = hit
    return {"place": place, "lat": lat, "lon": lon}


_build()
