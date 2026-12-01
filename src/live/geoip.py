"""
Geolocation for the context layer.

Order of preference:
  1. A MaxMind GeoLite2-Country database if one is available (real country
     lookup for public IPs). Set GEOIP_DB or drop GeoLite2-Country.mmdb into
     the project root / data/.
  2. A real structural signal that needs no database and works in the isolated
     lab: tenant/internal subnets are local (low anomaly); other private ranges
     are internal-but-unknown; public addresses are external (higher anomaly);
     the reserved documentation ranges used by the attacker simulation are
     treated as external/foreign.

Returns {country, region, anomaly in [0,1]}.
"""

import ipaddress
import os

_DB_CANDIDATES = [
    os.environ.get("GEOIP_DB", ""),
    "GeoLite2-Country.mmdb",
    "data/GeoLite2-Country.mmdb",
    "/usr/share/GeoIP/GeoLite2-Country.mmdb",
    "/var/lib/GeoIP/GeoLite2-Country.mmdb",
]

# a small, honest "home country" set for the demo; countries outside it are
# treated as higher geographic anomaly for a cloud tenant based in India
_HOME_COUNTRIES = {"IN"}

# documentation / TEST-NET ranges (RFC 5737) used to represent external attackers
_DOC_NETS = [ipaddress.ip_network(c) for c in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class GeoLocator:
    def __init__(self, db_path=None):
        self.reader = None
        self.db_path = None
        paths = ([db_path] if db_path else []) + _DB_CANDIDATES
        for p in paths:
            if p and os.path.exists(p):
                try:
                    import geoip2.database
                    self.reader = geoip2.database.Reader(p)
                    self.db_path = p
                    break
                except Exception:
                    self.reader = None

    def lookup(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"country": "?", "region": "unknown", "anomaly": 0.5}

        # TEST-NET / documentation ranges stand in for external attackers in the
        # simulation and are not real internal networks -> treat as foreign.
        for net in _DOC_NETS:
            if addr in net:
                return {"country": "EXT", "region": "external", "anomaly": 0.8}

        if addr.is_private:
            # tenant subnets are trusted/local; other private space is internal-unknown
            if ip.startswith("10.0.") or ip.startswith("10.10."):
                return {"country": "LAN", "region": "tenant-subnet", "anomaly": 0.05}
            return {"country": "LAN", "region": "internal", "anomaly": 0.3}

        # real country lookup when a database is present
        if self.reader is not None:
            try:
                iso = self.reader.country(ip).country.iso_code or "??"
                anomaly = 0.2 if iso in _HOME_COUNTRIES else 0.85
                return {"country": iso, "region": f"geo:{iso}", "anomaly": anomaly}
            except Exception:
                pass

        # no DB: public address is external. Documentation ranges (used by the
        # attacker simulation) and other public space are treated as foreign.
        return {"country": "EXT", "region": "external", "anomaly": 0.8}

    @property
    def mode(self):
        return f"maxmind:{os.path.basename(self.db_path)}" if self.reader else "structural"
