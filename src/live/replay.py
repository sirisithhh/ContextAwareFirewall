"""
Replay feeder: streams the real CSE-CIC-IDS2018 test flows through the runtime
in real time. Uses the precomputed per-flow risk scores and simulated source
IPs from simulate_cic.load_stream, so no model inference is needed and the
behaviour matches the offline evaluation exactly.

Controls (thread-safe): play / pause, speed (flows per second), restart.
"""

import threading
import time

from src.firewall.simulate_cic import load_stream

TEST_CSV = "results/risk_assessment_test_v2.csv"


class ReplayFeeder:
    def __init__(self, runtime, csv_path=TEST_CSV, fps=25.0, loop=True):
        self.rt = runtime
        self.df = load_stream(csv_path)
        self.n = len(self.df)
        self.fps = fps
        self.loop = loop
        self.idx = 0
        self._paused = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        # pre-extract columns for speed
        self._ip = self.df.src_ip.tolist()
        self._t = self.df.t.tolist()
        self._risk = self.df.flow_risk.tolist()
        self._label = self.df.attack_type.tolist()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._paused.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            if self._paused.is_set():
                time.sleep(0.05)
                continue
            if self.idx >= self.n:
                if not self.loop:
                    self._paused.set()
                    continue
                self.idx = 0
            i = self.idx
            self.rt.step(self._ip[i], self._t[i], self._risk[i],
                         true_label=self._label[i],
                         predicted=self._label[i],
                         meta={"category": _cat(self._label[i])})
            self.idx += 1
            time.sleep(1.0 / max(1e-3, self.fps))

    # controls
    def pause(self):
        self._paused.set()

    def resume(self):
        self._paused.clear()

    def set_speed(self, fps):
        self.fps = max(1.0, min(2000.0, float(fps)))

    def restart(self):
        self.idx = 0

    def stop(self):
        self._stop.set()

    @property
    def status(self):
        return {"mode": "replay", "position": self.idx, "total": self.n,
                "fps": self.fps, "paused": self._paused.is_set(),
                "percent": round(100 * self.idx / self.n, 1) if self.n else 0}


_DOS = {"DoS attacks-Hulk", "DoS attacks-GoldenEye", "DoS attacks-Slowloris",
        "DoS attacks-SlowHTTPTest", "DDOS attack-HOIC", "DDOS attack-LOIC-UDP",
        "DDoS attacks-LOIC-HTTP"}
_BRUTE = {"SSH-Bruteforce", "FTP-BruteForce", "Brute Force -Web", "Brute Force -XSS"}


def _cat(label):
    if label == "Benign":
        return "Benign"
    if label in _DOS:
        return "DoS/DDoS"
    if label in _BRUTE:
        return "Brute force"
    if label == "Bot":
        return "Botnet"
    if label == "Infilteration":
        return "Infiltration"
    if label == "SQL Injection":
        return "Web attack"
    return "Other"
