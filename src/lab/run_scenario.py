import time
import json
import numpy as np
import pandas as pd
from datetime import datetime, timedelta

from state_manager import ContextStateManager
from scenarios import ScenarioGenerator
from policy_engine import AdaptivePolicyEngine

def run_lab():
    print("[*] Initializing Isolated Security Test Laboratory...")
    
    try:
        dnn_probs = np.load("results/evaluation/dnn_probabilities.npy")
        print(f"[*] Loaded {len(dnn_probs)} pre-computed DNN probabilities.")
    except FileNotFoundError:
        print("[!] pre-computed probabilities not found. Please ensure V1 baseline evaluation was run.")
        return

    state_manager = ContextStateManager()
    policy_engine = AdaptivePolicyEngine(state_manager)
    generator = ScenarioGenerator()
    
    print("[*] Generating scenario traffic streams...")
    start_time = datetime.now()
    events = []
    events.extend(generator.generate_normal_traffic("dev_trusted_01", start_time))
    events.extend(generator.generate_dos_burst("dev_attacker_01", start_time + timedelta(seconds=10)))
    events.extend(generator.generate_trusted_anomaly("dev_exec_01", start_time + timedelta(seconds=20)))
    
    events.sort(key=lambda x: x["timestamp"])
    
    results = []
    print(f"[*] Simulating firewall ingestion for {len(events)} events...")
    
    for event in events:
        t0 = time.perf_counter()
        
        ml_prob = float(dnn_probs[event["kdd_index"]][1] if dnn_probs.ndim > 1 else dnn_probs[event["kdd_index"]])
        action, risk_score, reason = policy_engine.evaluate_event(event, ml_prob)
        
        t1 = time.perf_counter()
        latency_ms = (t1 - t0) * 1000
        
        results.append({
            "timestamp": event["timestamp"].isoformat(),
            "device_id": event["device_id"],
            "scenario": event["scenario"],
            "true_label": event["true_label"],
            "ml_probability": ml_prob,
            "risk_score": risk_score,
            "action": action,
            "reason": reason,
            "latency_ms": latency_ms,
            "expected_behavior": event["expected_behavior"]
        })

    df_results = pd.DataFrame(results)
    df_results.to_csv("results/lab/scenario_results.csv", index=False)
    
    with open("logs/lab/lab_events.jsonl", "w") as f:
        for r in results:
            f.write(json.dumps(r) + "\n")
            
    print(f"[*] Simulation complete. Average Policy Engine Latency: {df_results['latency_ms'].mean():.3f} ms")
    print("[*] Results saved to results/lab/scenario_results.csv")
    
    print("\n=== Laboratory Run Summary ===")
    summary = df_results.groupby(["scenario", "action"]).size().unstack(fill_value=0)
    print(summary)

if __name__ == "__main__":
    run_lab()