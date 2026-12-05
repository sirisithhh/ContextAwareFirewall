# Live Demo — Context-Aware Adaptive Firewall

An interactive web dashboard that streams network flows through the real
context-enhanced DNN + adaptive firewall engine and shows decisions, rules,
and host reputation live.

## Quick start (replay mode — the reliable demo)

```bash
cd "/mnt/f/ContextAwareFirewall(Thirshith)"
~/venvs/firewall/bin/python -m src.web.app --port 5000
# open http://127.0.0.1:5000
```

No root, no network, no attack tools. It replays the real held-out
CSE-CIC-IDS2018 test flows (34,526) through the engine with their validated
risk scores (precomputed by the DNN). The metric tiles climb toward the reported numbers
(recall ≈ 99 %, FPR ≈ 5 %) as flows stream.

Controls (top bar): pause/resume (or Spacebar), speed slider, restart, light/dark toggle.

## Views (left sidebar)

- **Overview** — stat tiles (recall, FPR, active rules, quarantined, latency), the
  live decision feed, the decisions-over-time chart, and the context analyzer.
- **Live Flows** — a searchable, filterable decision log (search by IP or attack
  type; filter by action). Click any flow to see its context breakdown.
- **Hosts** — every source host as a card (sort by reputation / flows / strikes).
  Click a host to drill down: reputation-over-time sparkline, its firewall rules,
  and every flow it sent. The "story of one attacker" view.
- **Analytics** — block rate by attack class, the live confusion matrix with
  recall / precision / FPR / accuracy, the decision-risk distribution histogram,
  and decision-latency percentiles. All computed live from flows processed so far.

API (polled by the page): `/api/snapshot`, `/api/events`, `/api/flows`,
`/api/hosts`, `/api/host/<ip>`, `/api/analytics`, `/api/status`, `/api/control`.

## Two modes

| | Replay (default) | Live capture (`--allow-live`) |
|---|---|---|
| Source | real CIC-IDS2018 test flows | packets captured on the lab veth links |
| Scores | precomputed, validated risk scores | computed live by the DNN |
| Needs root | no | yes (packet capture) |
| Reliability | guaranteed, reproducible | depends on the lab + tuning |
| Use it for | the main demo and the backup video | the "it works on real packets" moment |

## Live mode (optional) — isolated namespace lab

Everything stays on this machine; nothing touches the real network. Reserved
documentation IP ranges are used (`10.10.x.x`, `203.0.113.x`).

> **Status:** the lab is implemented but **not yet validated** end-to-end. The
> comments below describe the *expected* behaviour; no lab results are reported.
> Live mode loads `context_dnn.keras`, which needs a Keras 3 / TensorFlow ≥ 2.16
> environment.

```bash
sudo bash lab/setup_lab.sh                                   # attacker + client namespaces
sudo ~/venvs/firewall/bin/python lab/victim_server.py --host 10.10.1.1 --host 10.10.2.1 --port 8080 &
sudo ~/venvs/firewall/bin/python -m src.web.app --allow-live --iface veth-att --iface veth-cli
# click "Live capture" on the page, then generate traffic:

# normal browsing (expected to stay ALLOW):
sudo ip netns exec fw-client bash -c 'for i in $(seq 20); do curl -s -o /dev/null http://10.10.2.1:8080/; sleep 0.5; done'
# standard port scan (expected: one source, many flows -> reputation rises -> host blocked):
sudo ip netns exec fw-attacker nmap -sS -T4 -p 1-1000 10.10.1.1
# SYN burst (bounded, lab only):
sudo ip netns exec fw-attacker hping3 -S -p 8080 -i u2000 -c 1500 10.10.1.1

sudo bash lab/teardown_lab.sh                                # clean up
```

Watch traffic in Wireshark on the `veth-att` / `veth-cli` interfaces alongside
the dashboard.

## Known limitation to state in the viva (live mode)

The DNN was trained on **CICFlowMeter** flow features. The live flow-meter
(`src/live/flowmeter.py`) recomputes those features from captured packets, but
it cannot reproduce CICFlowMeter's exact timing and header conventions. So
**raw per-flow scores in live mode are noisier than in replay** — some benign
flows score high, and a scan's individual probe-flows score only medium.

This is **train/serve skew**, a standard ML-deployment issue, and it is why the
adaptive layer is expected to matter: a port scan is many flows from *one*
source, so even when individual flows are ambiguous, the per-host **reputation**
and the "several suspicious flows in a window → escalate" logic should block the
scanning host. This has not been measured yet. All reported numbers come from
the replay evaluation.

## Context layer

A **Context Analyzer** (`src/live/context.py`) computes, per source host, the
contextual dimensions the report describes. In replay they are shown alongside
each decision; only the live `combine` mode feeds them into the decision:

| Dimension | Signal |
|---|---|
| geographic_anomaly | tenant / internal / external source (`src/live/geoip.py`) |
| device_trust | known tenant host vs. unknown source |
| temporal_anomaly | connection outside the host's typical hours |
| behavioural_score | connection volume vs. the host's baseline |
| connection_frequency | short-term connection rate |
| failed_connection_rate | share of reset/failed connections |
| protocol_deviation | source using a new protocol |
| service_deviation | source touching many destination ports |

**Geographic signal** (`src/live/geoip.py`): the code can use a MaxMind
**GeoLite2-Country** database if one is supplied (`GEOIP_DB=/path/GeoLite2-Country.mmdb`,
or drop it in `data/`). No database is bundled, and every run so far used the
**structural fallback**: tenant subnet (local) vs. internal vs. external address.
The header shows which mode is active (`geo: maxmind:…` or `geo: structural`).

**Fusion** (`display` vs `combine`, shown in the header):
- `display` (replay default): all context dimensions are computed and shown per
  flow and per host, but the block decision uses the validated model risk, so the
  replay metrics match the reported results (recall ≈ 99 %, FPR ≈ 5 %).
- `combine` (live default, or `--context combine`): context is fused into the
  decision. The adjustment is scaled by model uncertainty: the intent is that a
  confident attack stays blocked, an uncertain flow from an external / off-hours /
  untrusted context is escalated, and one from a trusted context is cleared. This
  mode has **not been evaluated**, so its effect on recall and FPR is unmeasured.

The dashboard's **Context analyzer** panel shows the dimension breakdown for the
latest flagged flow (ML risk → context score → decision risk), and the top-hosts
table shows each source's reputation, strikes and status.

## Files

- `src/web/app.py` — Flask dashboard backend (polled JSON API)
- `src/web/templates/index.html` — the dashboard (self-contained, works offline)
- `src/live/runtime.py` — shared firewall runtime both modes feed
- `src/live/context.py` — Context Analyzer (all context features + fusion)
- `src/live/geoip.py` — GeoIP (MaxMind GeoLite2 or structural fallback)
- `src/live/replay.py` — replay feeder (CIC test flows)
- `src/live/capture.py` — live-capture feeder (scapy → flow-meter → DNN)
- `src/live/flowmeter.py` — packets → CICFlowMeter-style flow features
- `src/live/detector.py` — context DNN scoring + risk engine
- `lab/setup_lab.sh`, `lab/teardown_lab.sh`, `lab/victim_server.py` — the lab
```
