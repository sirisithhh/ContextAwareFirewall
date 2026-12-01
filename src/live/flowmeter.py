"""
Live flow meter: turns captured packets into CICFlowMeter-style flow records
with the same 77 features (and order) as the CSE-CIC-IDS2018 training data,
plus the 14 context features from context_engine.py.

Simplifications vs. CICFlowMeter (documented for the report):
  * flows end on RST, ~1 s after a FIN, after IDLE_TIMEOUT s of silence,
    or are cut after ACTIVE_TIMEOUT s (so long attacks like Slowloris are
    still scored while they run)
  * bulk-transfer features are always 0 (they are 0 in the training data too)
  * one subflow per flow (Subflow = totals, as in the training data)
"""

import math
import threading
import time

BASE_FEATURES = [
    'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Fwd Packets Length Total', 'Bwd Packets Length Total', 'Fwd Packet Length Max',
    'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean',
    'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean',
    'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
    'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags',
    'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length', 'Bwd Header Length',
    'Fwd Packets/s', 'Bwd Packets/s', 'Packet Length Min', 'Packet Length Max',
    'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
    'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
    'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count', 'ECE Flag Count',
    'Down/Up Ratio', 'Avg Packet Size', 'Avg Fwd Segment Size', 'Avg Bwd Segment Size',
    'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate',
    'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets',
    'Subflow Bwd Bytes', 'Init Fwd Win Bytes', 'Init Bwd Win Bytes',
    'Fwd Act Data Packets', 'Fwd Seg Size Min', 'Active Mean', 'Active Std',
    'Active Max', 'Active Min', 'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min',
]
CONTEXT_FEATURES = [
    'ctx_packet_imbalance', 'ctx_byte_imbalance', 'ctx_forward_packet_ratio',
    'ctx_backward_packet_ratio', 'ctx_average_bytes_per_packet',
    'ctx_log_flow_duration_seconds', 'ctx_log_packet_rate', 'ctx_log_byte_rate',
    'ctx_active_time_ratio', 'ctx_syn_flag_ratio', 'ctx_rst_flag_ratio',
    'ctx_packet_size_variability', 'ctx_protocol_tcp', 'ctx_protocol_udp',
]
ALL_FEATURES = BASE_FEATURES + CONTEXT_FEATURES

# from processed/context_features.json (training-set 0.999 quantiles)
RATE_CAPS = {'Flow Packets/s': 307692.3125, 'Flow Bytes/s': 2401274.0}

IDLE_TIMEOUT = 3.0        # s of silence -> flow finished
ACTIVE_TIMEOUT = 15.0     # s -> long flow is emitted and restarted
FIN_GRACE = 1.0           # s after first FIN
ACTIVITY_TIMEOUT_US = 5_000_000   # CICFlowMeter active/idle split


def _stats(v):
    """mean, sample std, max, min (CICFlowMeter conventions)."""
    if not v:
        return 0.0, 0.0, 0.0, 0.0
    n = len(v)
    m = sum(v) / n
    sd = math.sqrt(sum((a - m) ** 2 for a in v) / (n - 1)) if n > 1 else 0.0
    return m, sd, max(v), min(v)


def _div(a, b):
    return a / b if b > 0 else 0.0


class Flow:
    __slots__ = ("key", "src", "dst", "sport", "dport", "proto", "start", "last",
                 "fwd_len", "bwd_len", "fwd_hdr", "bwd_hdr", "times", "fwd_times",
                 "bwd_times", "flags", "fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg",
                 "init_fwd_win", "init_bwd_win", "fin_at", "rst", "active", "idle",
                 "act_start", "act_last", "fwd_data", "fwd_seg_min", "ttl", "mss")

    def __init__(self, key, src, dst, sport, dport, proto, ts):
        self.key, self.src, self.dst = key, src, dst
        self.sport, self.dport, self.proto = sport, dport, proto
        self.start = self.last = ts
        self.fwd_len, self.bwd_len, self.fwd_hdr, self.bwd_hdr = [], [], [], []
        self.times, self.fwd_times, self.bwd_times = [], [], []
        self.flags = dict(F=0, S=0, R=0, P=0, A=0, U=0, C=0, E=0)
        self.fwd_psh = self.bwd_psh = self.fwd_urg = self.bwd_urg = 0
        self.init_fwd_win = self.init_bwd_win = -1
        self.fin_at = None
        self.rst = False
        self.active, self.idle = [], []
        self.act_start = self.act_last = ts
        self.fwd_data = 0
        self.fwd_seg_min = None
        self.ttl = None          # initial TTL from the first forward packet
        self.mss = None          # TCP MSS option, for device fingerprinting

    def add(self, ts, forward, payload, hdr, flags, win):
        gap_us = (ts - self.act_last) * 1e6
        if gap_us > ACTIVITY_TIMEOUT_US:
            self.active.append((self.act_last - self.act_start) * 1e6)
            self.idle.append(gap_us)
            self.act_start = ts
        self.act_last = ts
        self.last = ts
        self.times.append(ts)
        if forward:
            self.fwd_len.append(payload); self.fwd_hdr.append(hdr); self.fwd_times.append(ts)
            if payload > 0:
                self.fwd_data += 1
            self.fwd_seg_min = hdr if self.fwd_seg_min is None else min(self.fwd_seg_min, hdr)
            if self.init_fwd_win < 0 and win is not None:
                self.init_fwd_win = win
        else:
            self.bwd_len.append(payload); self.bwd_hdr.append(hdr); self.bwd_times.append(ts)
            if self.init_bwd_win < 0 and win is not None:
                self.init_bwd_win = win
        if flags:
            for f in "FSRPAUCE":
                if f in flags:
                    self.flags[f] += 1
            if "P" in flags:
                if forward: self.fwd_psh += 1
                else: self.bwd_psh += 1
            if "U" in flags:
                if forward: self.fwd_urg += 1
                else: self.bwd_urg += 1
            if "F" in flags and self.fin_at is None:
                self.fin_at = ts
            if "R" in flags:
                self.rst = True

    def features(self):
        dur_us = (self.last - self.start) * 1e6
        dur_s = dur_us / 1e6
        nf, nb = len(self.fwd_len), len(self.bwd_len)
        n = nf + nb
        bf, bb = sum(self.fwd_len), sum(self.bwd_len)
        iat = [(b - a) * 1e6 for a, b in zip(self.times, self.times[1:])]
        fiat = [(b - a) * 1e6 for a, b in zip(self.fwd_times, self.fwd_times[1:])]
        biat = [(b - a) * 1e6 for a, b in zip(self.bwd_times, self.bwd_times[1:])]
        allp = self.fwd_len + self.bwd_len
        fm, fsd, fmax, fmin = _stats(self.fwd_len)
        bm, bsd, bmax, bmin = _stats(self.bwd_len)
        pm, psd, pmax, pmin = _stats(allp)
        im, isd, imax, imin = _stats(iat)
        fim, fisd, fimax, fimin = _stats(fiat)
        bim, bisd, bimax, bimin = _stats(biat)
        am, asd, amax, amin = _stats(self.active)
        dm, dsd, dmax, dmin = _stats(self.idle)
        bytes_s = (bf + bb) / dur_s if dur_s > 0 else float("inf")
        pkts_s = n / dur_s if dur_s > 0 else float("inf")
        f = self.flags
        base = [
            self.proto, dur_us, nf, nb, bf, bb, fmax, fmin, fm, fsd, bmax, bmin, bm, bsd,
            bytes_s, pkts_s, im, isd, imax, imin,
            sum(fiat), fim, fisd, fimax, fimin, sum(biat), bim, bisd, bimax, bimin,
            self.fwd_psh, self.bwd_psh, self.fwd_urg, self.bwd_urg,
            sum(self.fwd_hdr), sum(self.bwd_hdr),
            nf / dur_s if dur_s > 0 else 0.0, nb / dur_s if dur_s > 0 else 0.0,
            pmin, pmax, pm, psd, psd ** 2,
            f["F"], f["S"], f["R"], f["P"], f["A"], f["U"], f["C"], f["E"],
            _div(nb, nf), _div(bf + bb, n), fm, bm,
            0, 0, 0, 0, 0, 0,
            nf, bf, nb, bb,
            self.init_fwd_win, self.init_bwd_win, self.fwd_data, self.fwd_seg_min or 0,
            am, asd, amax, amin, dm, dsd, dmax, dmin,
        ]
        # context features (same formulas as context_engine.py)
        def rate(v, cap):
            return cap if math.isinf(v) else max(v, 0.0)
        ctx = [
            _div(abs(nf - nb), n), _div(abs(bf - bb), bf + bb), _div(nf, n), _div(nb, n),
            _div(bf + bb, n), math.log1p(dur_s),
            math.log1p(rate(pkts_s, RATE_CAPS['Flow Packets/s'])),
            math.log1p(rate(bytes_s, RATE_CAPS['Flow Bytes/s'])),
            _div(am, am + dm), _div(f["S"], n), _div(f["R"], n), _div(psd, pm),
            1.0 if self.proto == 6 else 0.0, 1.0 if self.proto == 17 else 0.0,
        ]
        return base + ctx


class FlowMeter:
    """Thread-safe flow table fed by a packet sniffer."""

    def __init__(self, local_ips=()):
        self.flows = {}
        self.lock = threading.Lock()
        self.local_ips = set(local_ips)
        self.packets = 0

    def add_packet(self, pkt, ts=None):
        from scapy.layers.inet import IP, TCP, UDP
        if IP not in pkt:
            return
        ip = pkt[IP]
        mss = None
        if TCP in pkt:
            l4, proto = pkt[TCP], 6
            hdr = l4.dataofs * 4 if l4.dataofs else 20
            flags, win = str(l4.flags), l4.window
            for name, val in (l4.options or []):
                if name == "MSS":
                    mss = val
        elif UDP in pkt:
            l4, proto = pkt[UDP], 17
            hdr, flags, win = 8, "", None
        else:
            return
        payload = max(0, ip.len - ip.ihl * 4 - hdr)
        ts = ts or float(pkt.time)
        a, b = (ip.src, l4.sport), (ip.dst, l4.dport)
        key = (min(a, b), max(a, b), proto)
        with self.lock:
            self.packets += 1
            fl = self.flows.get(key)
            if fl is None:
                fl = self.flows[key] = Flow(key, ip.src, ip.dst, l4.sport, l4.dport, proto, ts)
            forward = ip.src == fl.src and l4.sport == fl.sport
            if forward and fl.ttl is None:
                fl.ttl = ip.ttl
                fl.mss = mss
            fl.add(ts, forward, payload, hdr, flags, win)

    def collect(self, now=None, flush=False):
        """Return finished flows (removed from the table)."""
        now = now or time.time()
        done = []
        with self.lock:
            for k, fl in list(self.flows.items()):
                if (flush or fl.rst
                        or (fl.fin_at is not None and now - fl.fin_at > FIN_GRACE)
                        or now - fl.last > IDLE_TIMEOUT
                        or now - fl.start > ACTIVE_TIMEOUT):
                    done.append(self.flows.pop(k))
        return done
