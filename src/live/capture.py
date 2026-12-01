"""
Live-capture feeder (optional, needs root + scapy).

Sniffs packets on the lab veth interfaces, assembles them into CICFlowMeter-style
flows (src/live/flowmeter.py), scores finished flows with the context-enhanced
DNN (src/live/detector.py) and pushes them into the same FirewallRuntime as the
replay feeder. Loaded only when the dashboard is started with --allow-live and
the user switches to live mode.
"""

import threading
import time


class LiveFeeder:
    def __init__(self, runtime, ifaces, local_ips=("10.10.1.1", "10.10.2.1")):
        self.rt = runtime
        self.ifaces = ifaces
        self.local_ips = set(local_ips)
        self._paused = threading.Event()
        self._stop = threading.Event()
        self._sniffer = None
        self._thread = None
        self._fm = None
        self._det = None

    def start(self):
        from scapy.all import AsyncSniffer
        from src.live.flowmeter import FlowMeter
        from src.live.detector import Detector
        self._fm = FlowMeter(local_ips=self.local_ips)
        self._det = Detector()          # loads the model (a few seconds)
        self._sniffer = AsyncSniffer(iface=self.ifaces, prn=self._fm.add_packet,
                                     store=False)
        self._sniffer.start()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            time.sleep(1.0)
            if self._paused.is_set():
                continue
            now = time.time()
            flows = self._fm.collect(now=now)
            if not flows:
                continue
            scored = self._det.score([f.features() for f in flows])
            from src.live.fingerprint import classify
            for fl, (risk, attack_p, pred) in zip(flows, scored):
                # source = the side that is not one of our local (victim) IPs
                ip = fl.src if fl.src not in self.local_ips else fl.dst
                failed = fl.rst or fl.flags.get("R", 0) > 0
                fp = classify(fl.ttl, fl.init_fwd_win, fl.mss)
                self.rt.step(ip, now, risk / 100.0, true_label=None,
                             predicted=pred, attack_prob=attack_p,
                             protocol=fl.proto, dport=fl.dport, failed=failed,
                             fingerprint=fp,
                             meta={"category": "live", "dport": fl.dport,
                                   "device_os": fp["os"]})

    def pause(self):
        self._paused.set()

    def resume(self):
        self._paused.clear()

    def stop(self):
        self._stop.set()
        if self._sniffer:
            self._sniffer.stop()

    @property
    def status(self):
        return {"mode": "live", "ifaces": self.ifaces,
                "packets": self._fm.packets if self._fm else 0,
                "open_flows": len(self._fm.flows) if self._fm else 0,
                "paused": self._paused.is_set()}
