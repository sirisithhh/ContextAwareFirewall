<div align="center">

# Context-Aware Adaptive Firewall

**A machine-learning firewall for cloud workloads that decides on *who* is talking, not just *what* a single flow looks like.**

A context-enhanced DNN scores every flow, and a stateful policy engine with per-host reputation
turns those scores into graduated, self-expiring nftables rules, escalating repeat offenders
all the way to quarantine. A context analyzer explains each decision with where/when/how signals.

![Python](https://img.shields.io/badge/python-3.10-3776AB?logo=python&logoColor=white)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.10-FF6F00?logo=tensorflow&logoColor=white)
![Flask](https://img.shields.io/badge/dashboard-Flask-000000?logo=flask&logoColor=white)
![Dataset](https://img.shields.io/badge/data-CSE--CIC--IDS2018%20%C2%B7%20NSL--KDD-6f42c1)
![Enforcement](https://img.shields.io/badge/enforcement-nftables-2ea44f)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20WSL2-lightgrey)

[Results](#-results) ·
[Quick start](#-quick-start) ·
[Dashboard](#-live-dashboard) ·
[How it works](#-how-it-works) ·
[Reproduce](#-reproducing-the-pipeline) ·
[Project layout](#-project-layout)

<img src="docs/images/dashboard-home.png" alt="Context-Aware Adaptive Firewall web app: headline results and a live decision feed" width="100%">

</div>

---

## ✨ Highlights

- **99.2 % of attacks blocked at a 4.9 % false-positive rate** on the held-out CSE-CIC-IDS2018 test set, against 89.6 % for the same model with a per-flow threshold. Missed attacks drop from 3,168 to 244 (**−92 %**).
- **Stateful, adaptive policy.** Per-host reputation (EWMA), thresholds that tighten after strikes, TTL blocks with exponential escalation, and permanent quarantine for repeat offenders.
- **Context-enhanced detection.** 14 extra contextual features on top of 77 CICFlowMeter features, classifying 15 traffic classes at **93.2 %** accuracy.
- **Graduated response, not just block/allow.** `ALLOW → MONITOR → RATE_LIMIT → BLOCK → QUARANTINE`, with false-positive controls that cut benign disruption from 24.3 % to **7.7 %**.
- **Real enforcement path.** Rule changes are emitted as nftables commands: dry-run by default, `--apply` to install them.
- **Operations console.** A live web dashboard replays 34,526 real test flows through the engine, with per-flow decision paths, host drill-downs, the active rule table and live analytics.
- **Microsecond decisions.** Mean policy-engine latency is about 1.2 µs per flow in batch evaluation, and roughly 15–30 µs per flow in the dashboard runtime with context analysis. Both exclude DNN inference (replay uses precomputed scores; batch DNN inference is about 5 µs per record).

## 📊 Results

All numbers below are on the **held-out test split** (34,526 flows: 30,526 attack, 4,000 benign). Policy thresholds and false-positive controls were selected on the validation split only and never tuned on test.

### Firewall: per-flow ML vs. adaptive firewall (CSE-CIC-IDS2018)

| Configuration | Attacks blocked (recall) | Benign blocked (FPR) | Precision | F1 | Benign disrupted¹ | Rules | Quarantined | Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A. Per-flow policy (block ≥ 0.79) | 89.6 % | **4.65 %** | 99.32 % | 0.942 | 24.3 % | — | — | — |
| B. Adaptive firewall | **99.3 %** | 11.85 % | 98.46 % | 0.989 | 12.0 % | 606 | 213 | 1.24 µs |
| **C. Adaptive + FP controls** ✅ | **99.2 %** | 4.88 % | **99.36 %** | **0.993** | **7.7 %** | 424 | 211 | 1.17 µs |

¹ Benign flows that were blocked *or* rate-limited.

Configuration C keeps the per-flow FPR budget (≈ 4.7 %) while blocking 9.6 pp more attacks. Of its 195 false drops, 109 come from benign flows that share a *simulated* source IP with an attacker, an artefact of IP assignment in the replay rather than a model error. 72 are direct model false alarms, and 14 are collateral during a host ban (`results/firewall_cic/false_positive_breakdown.json`).

### Detection model (CSE-CIC-IDS2018, 15 classes)

The context-enhanced DNN (77 flow features + 14 context features) reaches **93.2 %** accuracy across 15 classes. It is trained on a stratified split of 117,386 / 20,716 / 34,526 records (train / validation / test), seed 42, and its risk scores feed the firewall results above.

### Baselines on NSL-KDD (binary, `KDDTest+`)

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| DNN | 79.8 % | 96.9 % | 66.6 % | 0.789 | 2.9 % | 0.901 |
| RNN | 76.7 % | 92.3 % | 64.4 % | 0.759 | 7.1 % | 0.918 |
| LSTM | 78.6 % | 95.3 % | 65.6 % | 0.777 | 4.2 % | 0.903 |
| DNN + context risk engine | 77.9 % | — | 63.0 % | 0.764 | 2.5 % | — |

Adding the context risk engine to the DNN lowers the false-positive rate slightly (2.9 % → 2.5 %), but recall also falls (66.6 % → 63.0 %).

<details>
<summary>📈 More plots</summary>

| | |
|---|---|
| ![Firewall comparison](plots/firewall_cic/firewall_comparison.png) | ![Block rate by class](plots/firewall_cic/block_rate_by_class.png) |
| ![ML vs context risk](plots/context/ml_vs_context_risk.png) | ![Risk distribution](plots/context/risk_distribution.png) |

</details>

## 🚀 Quick start

> **Requirements:** Linux or WSL2, **Python 3.10** (TensorFlow 2.10 and SciPy 1.15 only overlap on 3.10). Root is needed only for live packet capture and nftables.

```bash
git clone <your-fork-url> ContextAwareFirewall && cd ContextAwareFirewall

# keep the venv outside the repo if the project sits on a Windows drive (/mnt/c, /mnt/f, ...)
python3.10 -m venv ~/venvs/firewall
source ~/venvs/firewall/bin/activate
pip install -r requirements.txt

# launch the dashboard in replay mode (no root, no network, no attack tools)
python -m src.web.app --host 0.0.0.0 --port 8501
```

Open **http://localhost:8501**. On WSL2, `localhost` is forwarded to Windows automatically.

Replay mode only needs the precomputed risk scores already in `results/`, so the dashboard runs straight after cloning. Datasets are needed only to [re-run the pipeline](#-reproducing-the-pipeline).

## 🖥 Live dashboard

`python -m src.web.app` streams the held-out test flows through the **real** firewall runtime (`src/live/runtime.py`), so the dashboard numbers converge on the results above.

The dashboard is a React app (source in [`dashboard/`](dashboard/README.md), prebuilt into `src/web/dist`, so no Node is needed to run it). It has four pages:

- **Home** (`/`)
- **Live demo** (`/demo`), the operations console
- **Results** (`/results`)
- **Method** (`/method`)

When no backend answers, for example on static hosting, the live demo falls back to replaying real exported engine output in the browser. The previous single-page console is still served at `/classic`.

<table>
<tr>
<td width="50%"><img src="docs/images/dashboard-results.png" alt="Results page"></td>
<td width="50%"><img src="docs/images/dashboard-method.png" alt="Method page"></td>
</tr>
<tr>
<td align="center"><sub>Results: per-flow vs. adaptive firewall on the held-out test split</sub></td>
<td align="center"><sub>Method: architecture, engine steps and context dimensions</sub></td>
</tr>
</table>

<img src="docs/images/dashboard-overview.png" alt="Live demo overview: KPIs with sparklines, live decision feed and context analyzer" width="100%">
<p align="center"><sub>Live demo (<code>/demo</code>): KPIs, live decision feed and the context analyzer, driven by the real engine through the Flask API</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/images/dashboard-analytics.png" alt="Analytics view"></td>
<td width="50%"><img src="docs/images/dashboard-flow-detail.png" alt="Flow detail drawer"></td>
</tr>
<tr>
<td align="center"><sub>Analytics: block rate per class, confusion matrix, risk histogram, latency</sub></td>
<td align="center"><sub>Flow drawer: ML risk vs. the host's adaptive threshold (tightened after strikes), the reason and the context meters</sub></td>
</tr>
</table>

| Live demo view | What it shows |
|---|---|
| **Overview** | Flows, recall, FPR, active rules, quarantined hosts and latency with sparklines; live decision feed; action mix; decisions over time; context analyzer; top hosts |
| **Flows** | Searchable, filterable log with true vs. predicted label, ML risk, decision risk, adaptive threshold, action, rule ID and reason |
| **Hosts** | Every source host by reputation, flows or strikes. Drill down into reputation history, issued rules and every flow it sent |
| **Firewall rules** | The rules the engine generates (block, rate-limit, quarantine) with hits and time-to-expiry. Dry-run in replay; installed in nftables only with `--apply-rules` |
| **Analytics** | Block rate by attack class, confusion matrix with recall, precision, FPR and accuracy, decision-risk histogram, latency percentiles |

Click any flow to open its **decision path**, which shows ML risk, decision risk and the adaptive threshold over the allow / rate-limit / block zones, along with the reason and the eight context meters.

**Keyboard:** <kbd>Space</kbd> pause/resume · <kbd>1</kbd>–<kbd>5</kbd> switch view · <kbd>/</kbd> search flows · <kbd>Esc</kbd> close panel. Light and dark themes are both available.

<details>
<summary>Command-line flags and JSON API</summary>

| Flag | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | Bind address (`0.0.0.0` to reach it from Windows or the LAN) |
| `--port` | `5000` | HTTP port |
| `--fps` | `25` | Replay speed in flows per second (also adjustable in the UI) |
| `--context` | `display` | `display` shows context only, `combine` fuses it into decisions, `off` disables it |
| `--allow-live` | off | Enable the live-capture toggle (root + scapy) |
| `--iface` | — | Interface to sniff in live mode (repeatable) |
| `--apply-rules` | off | Push real nftables rules (root) |

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/snapshot` | GET | Counters, metrics, active rules, top hosts, timeline |
| `/api/events?after=N` | GET | Flow events newer than sequence `N` |
| `/api/flows?q=&action=&limit=` | GET | Searchable flow log |
| `/api/hosts?sort=&limit=` | GET | Host list |
| `/api/host/<ip>` | GET | Host detail: reputation history, rules, flows |
| `/api/analytics` | GET | Per-class block rate, confusion matrix, histogram, latency |
| `/api/status` | GET | Replay or live feeder status |
| `/api/control` | POST | `{"action": "pause" \| "resume" \| "restart" \| "speed" \| "mode"}` |

</details>

### Live-capture mode (optional)

An isolated network-namespace lab lets the engine act on **real packets** without touching the real network. It uses reserved documentation ranges (`10.10.x.x`, `203.0.113.x`).

> **Status:** the lab and live capture are implemented but **not yet validated** end-to-end. No lab results are reported, and the reported metrics all come from the replay evaluation. Live mode also needs a Keras 3 environment (see [Known limitations](#️-known-limitations)).

```bash
sudo bash lab/setup_lab.sh                      # attacker + client namespaces
sudo ~/venvs/firewall/bin/python lab/victim_server.py --host 10.10.1.1 --host 10.10.2.1 --port 8080 &
sudo ~/venvs/firewall/bin/python -m src.web.app --allow-live --iface veth-att --iface veth-cli --host 0.0.0.0 --port 8501
# click "Live capture" in the UI, then generate traffic, e.g. a port scan:
sudo ip netns exec fw-attacker nmap -sS -T4 -p 1-1000 10.10.1.1
sudo bash lab/teardown_lab.sh                   # clean up
```

See [`DEMO_README.md`](DEMO_README.md) for the full demo script.

## 🧠 How it works

```mermaid
flowchart LR
    A[Network flow<br/>77 CICFlowMeter features] --> B[Context enrichment<br/>+14 context features]
    B --> C[Context-enhanced DNN<br/>attack probability]
    C --> D[Risk engine<br/>model risk 0-100]
    A -. source host .-> E[Context analyzer<br/>geo · device · time · behaviour<br/>failed conns · ports · protocols]
    D --> F{Stateful firewall engine}
    E -. live combine mode only .-> F
    F -->|host reputation EWMA<br/>adaptive threshold| G[ALLOW · MONITOR · RATE_LIMIT · BLOCK]
    G -->|repeat offender| H[QUARANTINE]
    G --> I[(nftables rules<br/>TTL + escalation)]
    H --> I
```

For every flow, the engine in `src/firewall/engine.py` does the following:

1. **Fast path.** If the source host already has an active block or quarantine rule, the flow is dropped by that rule with no inference needed.
2. **Risk fusion.** It combines the flow's model risk (weight 0.75) with the host's reputation (weight 0.25). Reputation is an EWMA of past risk with α = 0.3, plus a connection-rate penalty.
3. **Adaptive threshold.** The base block threshold is 0.79. It tightens by 0.05 per prior strike (floor 0.60, the rate-limit threshold), so hosts with earlier violations are blocked sooner.
4. **Graduated action.** The result is `ALLOW`, `MONITOR`, `RATE_LIMIT` or `BLOCK`, so suspicious traffic can be throttled instead of dropped outright.
5. **Rule lifecycle.** Blocks install a host rule with a TTL that doubles on each strike, up to 3,600 s. After 3 strikes with reputation ≥ 0.5 the host is **quarantined** permanently.
6. **False-positive controls**, selected on validation:
   - never ban hosts with reputation below 0.5
   - let very-low-risk flows (< 0.25) through during a ban
   - rate-limit, rather than drop, a reputable host's first alert
7. **Enforcement.** Rule changes are written as nftables commands, which are only applied with `--apply` / `--apply-rules`.

The context analyzer (`src/live/context.py`) scores eight dimensions per source. In the replay evaluation these scores are **display-only**: they explain each decision but do not change it, so the reported results come from the DNN plus the stateful engine. Only the live runtime's `combine` mode feeds them into the decision: it nudges uncertain scores by `0.45 × (context − 0.5) × 4p(1 − p)`, so confident model scores are left almost unchanged. That mode has not been evaluated yet. (The fixed `0.70 × ML + 0.30 × context` blend is used only by the NSL-KDD per-flow risk engine.) No GeoIP database is bundled, so the geographic signal uses the subnet-based fallback.

| Dimension | Signal |
|---|---|
| Geographic anomaly | Whether the source is a tenant, internal or external host |
| Device trust | Known tenant host vs. unknown source, and fingerprint changes |
| Temporal anomaly | Activity outside the host's usual hours |
| Behavioural score | Connection volume vs. the host's baseline |
| Connection frequency | Short-term connection rate |
| Failed-connection rate | Share of reset or failed connections |
| Protocol deviation | A source using a protocol it hasn't used before |
| Service deviation | A source touching many destination ports |

## 🔁 Reproducing the pipeline

### 1. Get the data

The datasets are **not** in the repository because of their size and licensing.

| Path | Contents | Source |
|---|---|---|
| `dataset/*.parquet` | 10 CSE-CIC-IDS2018 day files (`Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet`, …) | [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), parquet export |
| `data/raw/KDDTrain+.txt`, `KDDTest+.txt` | NSL-KDD | [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) |
### 2. Run the stages in order

Run each stage from the repository root with the venv active.

**CSE-CIC-IDS2018 (main pipeline)**

```bash
python prepare_dataset.py              # dataset/*.parquet -> processed/prepared_dataset.parquet
python context_engine.py               # -> processed/context_enriched_dataset.parquet (+14 features)
python train_baseline.py               # baseline DNN on 77 features
python train_context_model_local.py    # baseline vs. context DNN on identical splits
python risk_engine_validation.py       # risk scores on validation + test
python evaluate_policy.py              # grid-search thresholds on validation
python evaluate_selected_policy.py     # apply the chosen policy to the test split once
python -m src.firewall.tune_cic        # pick FP controls on validation
python -m src.firewall.simulate_cic    # per-flow vs. adaptive firewall on test
python visualize_results.py            # figures in plots/
```

**NSL-KDD (baselines)**

```bash
python src/preprocess.py && python src/create_sequences.py
python src/train_dnn.py && python src/train_rnn.py && python src/train_lstm.py
python src/evaluation/model_evaluation.py
python src/context/generate_predictions.py     # DNN probabilities for the context layer
python src/context/context_features.py
python -m src.firewall.simulate        # add --apply (root) to install the rules
```

> **Note:** pretrained models and all result files are already committed, so you only need to retrain if you change the data or the model.

## 🗂 Project layout

```
.
├── prepare_dataset.py · context_engine.py        # CIC data prep + context features
├── train_baseline.py · train_context_model*.py   # DNN training (baseline vs. context)
├── risk_engine*.py · evaluate_*policy.py         # risk scores + policy selection
├── visualize_results.py
├── src/
│   ├── firewall/      engine.py (stateful firewall) · simulate*.py · tune_cic.py
│   ├── live/          runtime · replay · capture · flowmeter · detector · context · geoip
│   ├── web/           app.py (Flask API) · dist/ (built dashboard) · templates/ (classic console)
│   ├── context/       NSL-KDD context features
│   ├── evaluation/    model evaluation
│   ├── lab/           scenario runner
│   └── train_{dnn,rnn,lstm}.py · preprocess.py · create_sequences.py
├── dashboard/         web dashboard source (React + Vite), builds into src/web/dist
├── lab/               network-namespace lab (setup/teardown, victim server)
├── models/            NSL-KDD DNN / RNN / LSTM
├── results/           trained CIC models, metrics, policies, firewall outputs
├── plots/             generated figures
├── docs/images/       README screenshots
└── ctxfw-enterprise/  scaffold for a service-oriented deployment (see roadmap)
```

## ⚠️ Known limitations

- **Simulated source IPs.** Neither dataset carries usable per-flow IPs for this setup, so the replay assigns simulated hosts. Per-host results depend on that assignment, and part of the remaining FPR comes from benign flows that share an IP with an attacker.
- **Model format.** `results/context_dnn.keras` was saved with Keras 3.15, which needs Python ≥ 3.11 and TensorFlow ≥ 2.16. The pinned TensorFlow 2.10 environment runs replay mode, the firewall simulations and the NSL-KDD models. **Live capture** needs a Keras 3 environment to load the CIC model.
- **Infiltration** is the hardest class: its flows look benign at the flow level, which is reflected in a much lower block rate.

## 🛣 Roadmap

- [x] Context-enhanced DNN on CSE-CIC-IDS2018
- [x] Stateful adaptive firewall with reputation, escalation, quarantine and FP controls
- [x] nftables backend (dry-run and apply)
- [x] Live operations dashboard (replay + live capture)
- [ ] Single environment that loads every model (migrate the NSL-KDD models to Keras 3)
- [ ] `ctxfw-enterprise`: ingest → features → scoring → policy → enforcement as services, with Kubernetes/Terraform deploy, drift monitoring and Grafana dashboards
- [ ] Unit tests for the policy engine and runtime

## 🤝 Contributing

Issues and pull requests are welcome. Please:

1. Keep datasets and virtual environments out of commits (`.gitignore` covers them).
2. Re-run the affected pipeline stage and include the changed numbers in the PR description.
3. Select thresholds and policy changes on **validation** only. The test split is evaluated once.

## 🙏 Acknowledgements

- **CSE-CIC-IDS2018:** I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"*, ICISSP 2018. Communications Security Establishment & Canadian Institute for Cybersecurity.
- **NSL-KDD:** M. Tavallaee, E. Bagheri, W. Lu, A. A. Ghorbani, *"A Detailed Analysis of the KDD CUP 99 Data Set"*, IEEE CISDA 2009.
## 📄 License

No license has been chosen yet. Until a `LICENSE` file is added, the code is *all rights reserved* by the authors. If you want others to reuse it, add one (for example MIT or Apache-2.0).

<div align="center"><sub>Built as a research project on context-aware, adaptive network security for cloud computing.</sub></div>
