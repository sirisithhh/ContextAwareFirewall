class AdaptivePolicyEngine:
    def __init__(self, state_manager):
        self.state_manager = state_manager
        
    def evaluate_event(self, event_data, ml_probability):
        device_id = event_data["device_id"]
        current_time = event_data["timestamp"]
        device = self.state_manager.get_device(device_id)
        
        current_status = self.state_manager.check_recovery(device_id, current_time)
        if current_status in ["BLOCK", "QUARANTINE"]:
            return current_status, 1.0, "Blocked by active policy"

        conn_rate = device.get_connection_rate(window_seconds=10)
        hist_risk = device.get_average_recent_risk()
        
        rate_penalty = min(0.3, conn_rate * 0.05) 
        history_penalty = min(0.2, hist_risk * 0.5 + (device.total_blocks * 0.05))
        base_ml_risk = ml_probability * 0.6
        
        risk_score = min(1.0, base_ml_risk + rate_penalty + history_penalty)
        device.add_event(current_time, risk_score)

        new_status = current_status
        reason = "Behavior Normal"
        duration = None
        
        if risk_score > 0.85:
            if current_status == "TEMP_BLOCK":
                new_status = "QUARANTINE"
                duration = 3600
                reason = "Escalated to QUARANTINE"
            else:
                new_status = "BLOCK"
                duration = 600
                reason = "Critical anomaly"
        elif risk_score > 0.70:
            new_status = "TEMP_BLOCK"
            duration = 60
            reason = "High risk threshold"
        elif risk_score > 0.55:
            new_status = "RATE_LIMIT"
            duration = 30
            reason = "Rate anomaly"
        elif risk_score > 0.40:
            new_status = "MONITOR"
            reason = "Elevated risk"
        else:
            new_status = "ALLOW"
            
        self.state_manager.update_status(device_id, new_status, duration, current_time)
        return new_status, risk_score, reason