import numpy as np
import pandas as pd
from datetime import datetime, timedelta

class ScenarioGenerator:
    def __init__(self, y_test_path="data/processed/y_test.npy"):
        self.y_test = np.load(y_test_path)
        self.normal_indices = np.where(self.y_test == 0)[0]
        self.attack_indices = np.where(self.y_test == 1)[0]
        
    def _create_event(self, kdd_index, timestamp, device_id, scenario_name, expected_behavior):
        return {
            "timestamp": timestamp,
            "device_id": device_id,
            "kdd_index": int(kdd_index),
            "true_label": int(self.y_test[kdd_index]),
            "scenario": scenario_name,
            "expected_behavior": expected_behavior
        }

    def generate_normal_traffic(self, device_id="dev_trusted_01", start_time=None, count=50):
        events = []
        current_time = start_time or datetime.now()
        indices = np.random.choice(self.normal_indices, count, replace=True)
        for idx in indices:
            events.append(self._create_event(idx, current_time, device_id, "normal", "ALLOW"))
            current_time += timedelta(seconds=10)
        return events

    def generate_dos_burst(self, device_id="dev_attacker_01", start_time=None, count=100):
        events = []
        current_time = start_time or datetime.now()
        indices = np.random.choice(self.attack_indices, count, replace=True)
        for idx in indices:
            events.append(self._create_event(idx, current_time, device_id, "dos_like", "BLOCK"))
            current_time += timedelta(milliseconds=100)
        return events
        
    def generate_trusted_anomaly(self, device_id="dev_exec_01", start_time=None):
        events = []
        current_time = start_time or datetime.now()
        for idx in np.random.choice(self.normal_indices, 20):
            events.append(self._create_event(idx, current_time, device_id, "trusted_anomaly", "ALLOW"))
            current_time += timedelta(seconds=15)
        for idx in np.random.choice(self.attack_indices, 10):
            events.append(self._create_event(idx, current_time, device_id, "trusted_anomaly", "TEMP_BLOCK"))
            current_time += timedelta(seconds=1)
        return events