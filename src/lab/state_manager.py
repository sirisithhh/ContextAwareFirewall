import time
from collections import deque
from datetime import datetime, timedelta

class DeviceState:
    def __init__(self, device_id):
        self.device_id = device_id
        self.event_timestamps = deque(maxlen=100)
        self.historical_risk_scores = deque(maxlen=50)
        self.current_status = "ALLOW"
        self.status_expiry = None
        self.total_blocks = 0
        
    def add_event(self, timestamp: datetime, risk_score: float):
        self.event_timestamps.append(timestamp)
        self.historical_risk_scores.append(risk_score)
        
    def get_connection_rate(self, window_seconds=10):
        if len(self.event_timestamps) < 2:
            return 0.0
        now = self.event_timestamps[-1]
        recent_events = [t for t in self.event_timestamps if (now - t).total_seconds() <= window_seconds]
        return len(recent_events) / window_seconds if window_seconds > 0 else 0.0

    def get_average_recent_risk(self):
        if not self.historical_risk_scores:
            return 0.0
        return sum(self.historical_risk_scores) / len(self.historical_risk_scores)

class ContextStateManager:
    def __init__(self):
        self.devices = {}
        
    def get_device(self, device_id: str) -> DeviceState:
        if device_id not in self.devices:
            self.devices[device_id] = DeviceState(device_id)
        return self.devices[device_id]
    
    def update_status(self, device_id: str, new_status: str, duration_seconds: int = None, current_time: datetime = None):
        device = self.get_device(device_id)
        device.current_status = new_status
        if duration_seconds and current_time:
            device.status_expiry = current_time + timedelta(seconds=duration_seconds)
            if new_status in ["TEMP_BLOCK", "BLOCK", "QUARANTINE"]:
                device.total_blocks += 1
        else:
            device.status_expiry = None
            
    def check_recovery(self, device_id: str, current_time: datetime):
        device = self.get_device(device_id)
        if device.status_expiry and current_time >= device.status_expiry:
            if device.current_status == "TEMP_BLOCK":
                device.current_status = "MONITOR"
            elif device.current_status == "RATE_LIMIT":
                device.current_status = "ALLOW"
            device.status_expiry = None
        return device.current_status