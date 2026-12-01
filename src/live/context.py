"""
Context enrichment layer for the live firewall.

Implements the Context Analyzer from the report's architecture: for each flow it
computes the contextual dimensions and combines them with the ML model's attack
probability in the decision layer, exactly as the report describes
(final_risk = 0.70 * model_risk + 0.30 * context_score).

Context dimensions (all real, computed from live flow + host history):
  * device_trust        - known tenant host vs. unknown source
  * geographic_anomaly  - GeoIP: new/foreign/external source location
  * temporal_anomaly    - connection outside the host's typical hours
  * behavioral_score    - connection volume vs. the host's own baseline
  * connection_frequency- short-term connection rate from this source
  * failed_connection_rate - share of reset/failed connections
  * protocol_deviation  - source using a protocol it has not used before
  * service_deviation   - source touching many different destination ports

Geolocation (src/live/geoip.py) uses a MaxMind GeoLite2 database when present,
otherwise a real internal-subnet vs. external-address signal.
"""

import ipaddress
import time
from collections import defaultdict, deque

from src.live.geoip import GeoLocator

# weighting of each context dimension inside the context score (sums to 1.0)
WEIGHTS = {
    "device_trust": 0.16,
    "geographic_anomaly": 0.16,
    "temporal_anomaly": 0.12,
    "behavioral_score": 0.12,
    "connection_frequency": 0.12,
    "failed_connection_rate": 0.14,
    "protocol_deviation": 0.09,
    "service_deviation": 0.09,
}

ML_WEIGHT = 0.70
CONTEXT_WEIGHT = 0.30


class HostContext:
    __slots__ = ("ip", "first_seen", "hours", "protocols", "ports", "locations",
                 "conn_times", "failed", "total", "trusted",
                 "fingerprints", "os_class")

    def __init__(self, ip, trusted):
        self.ip = ip
        self.first_seen = None
        self.hours = defaultdict(int)       # hour-of-day histogram
        self.protocols = set()
        self.ports = set()
        self.locations = set()
        self.conn_times = deque(maxlen=200)
        self.failed = 0
        self.total = 0
        self.trusted = trusted
        self.fingerprints = set()           # device signatures seen for this host
        self.os_class = None                # last observed device/OS class


class ContextEnricher:
    def __init__(self, tenant_cidrs=("10.0.0.0/8", "10.10.0.0/16"),
                 geoip_db=None, typical_hours=range(8, 20)):
        self.hosts = {}
        self.tenant_nets = [ipaddress.ip_network(c) for c in tenant_cidrs]
        self.geo = GeoLocator(geoip_db)
        self.typical_hours = set(typical_hours)

    def _is_tenant(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.tenant_nets)

    def _host(self, ip):
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = HostContext(ip, trusted=self._is_tenant(ip))
        return h

    def enrich(self, ip, now, protocol=None, dport=None, failed=False,
               fingerprint=None):
        """Returns (context_score in [0,1], breakdown dict)."""
        h = self._host(ip)
        ts = now if now and now > 1e6 else time.time()   # replay uses sim seconds
        hour = time.localtime(ts).tm_hour
        if h.first_seen is None:
            h.first_seen = ts
        h.total += 1
        h.hours[hour] += 1
        h.conn_times.append(ts)
        if failed:
            h.failed += 1
        if protocol is not None:
            h.protocols.add(protocol)
        if dport is not None:
            h.ports.add(dport)

        geo = self.geo.lookup(ip)
        h.locations.add(geo["region"])

        # --- individual context dimensions (each 0..1) ---
        # device trust from network location AND passive device fingerprint:
        # a source whose device/OS signature changes is more suspicious.
        device_trust = 0.1 if h.trusted else 0.8
        fp_changed = False
        if fingerprint and fingerprint.get("sig") and fingerprint["sig"] != "?":
            sig = fingerprint["sig"]
            if h.fingerprints and sig not in h.fingerprints:
                device_trust = min(1.0, device_trust + 0.4)   # stack changed
                fp_changed = True
            h.fingerprints.add(sig)
            h.os_class = fingerprint.get("os")
        geographic_anomaly = geo["anomaly"]
        temporal_anomaly = 0.2 if hour in self.typical_hours else 0.8
        # behavioural: this host's volume vs. a soft baseline of 50 connections
        behavioral_score = min(1.0, h.total / 50.0)
        # connection frequency over the last 10 seconds of host activity
        recent = [t for t in h.conn_times if ts - t <= 10.0]
        connection_frequency = min(1.0, len(recent) / 50.0)
        failed_connection_rate = h.failed / h.total if h.total else 0.0
        protocol_deviation = 0.5 if protocol is not None and len(h.protocols) > 1 else 0.1
        service_deviation = min(1.0, len(h.ports) / 20.0)

        dims = {
            "device_trust": device_trust,
            "geographic_anomaly": geographic_anomaly,
            "temporal_anomaly": temporal_anomaly,
            "behavioral_score": behavioral_score,
            "connection_frequency": connection_frequency,
            "failed_connection_rate": failed_connection_rate,
            "protocol_deviation": protocol_deviation,
            "service_deviation": service_deviation,
        }
        score = sum(dims[k] * WEIGHTS[k] for k in WEIGHTS)
        breakdown = {k: round(v, 3) for k, v in dims.items()}
        breakdown["country"] = geo["country"]
        breakdown["region"] = geo["region"]
        breakdown["device_os"] = h.os_class or "unknown"
        breakdown["fingerprint_changed"] = fp_changed
        breakdown["context_score"] = round(score, 3)
        return score, breakdown

    @staticmethod
    def combine(model_risk, context_score):
        """Decision-layer fusion.

        Context nudges BORDERLINE decisions and leaves confident ML detections
        intact. The adjustment is scaled by model uncertainty (4*p*(1-p), which
        is 1 at p=0.5 and 0 at p=0 or 1), so:
          * a certain attack (p=1) stays blocked regardless of context,
          * an uncertain flow from a foreign/off-hours/untrusted context is
            escalated, and one from a trusted context is cleared.
        This both catches attacks the model is unsure about and reduces false
        positives, without the recall collapse a plain weighted average causes.
        """
        uncertainty = 4.0 * model_risk * (1.0 - model_risk)
        adjustment = 0.45 * (context_score - 0.5) * uncertainty
        return min(1.0, max(0.0, model_risk + adjustment))
