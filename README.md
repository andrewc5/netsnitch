# NetSnitch

**A real-time hybrid machine learning intrusion detection and prevention system (IDS/IPS) for Linux infrastructure.**

NetSnitch captures live network traffic and groups packets into two-way, stateful flows. It computes behavioural heuristics per flow, then runs each flow through a three-stage detection pipeline: static rules, a supervised classifier and an unsupervised anomaly detector. When a threat is detected with high confidence, the IP is blocked in the kernel through `nftables` and the block expires automatically. Every decision goes out as an Elastic Common Schema (ECS) log line and as Prometheus metrics.

> [!NOTE]
> **Project status: Core pipeline complete (Phases 0–4).** Inline Docker testbed, ONNX model pipeline, NFStream → Redis Streams ingestion, 3-stage hybrid detection, `nftables` blocking, ECS logs, Prometheus/Grafana dashboards, benchmarks, and CI are all implemented. See the [Roadmap](#roadmap) for details and stretch goals.

---

## Why This Project

Most ML-based IDS projects stop at a classifier trained offline on a CSV. NetSnitch aims to close the gap between a model that scores well in a notebook and a system that defends a live network:

- **Real-time, not batch:** features come from live flows, so the model only uses features that can actually be computed at line rate.
- **Hybrid detection:** a supervised model catches *known* attack classes, and an unsupervised model flags *novel* behaviour that differs from the benign baseline.
- **Detection → response:** high-confidence alerts become kernel-level drops with TTLs, which turns the IDS into an IPS.
- **Observable by design:** structured ECS logs and Prometheus metrics from day one, visualised in Grafana.
- **Reproducible:** the whole lab (sensor, victim, attacker and telemetry stack) starts with one command.

---

## Architecture

```mermaid
flowchart TD
    A["Inline Gateway<br/>WAN interface"] -->|libpcap capture| B["NFStream Ingester<br/>Stateful Flow Aggregator"]
    B --> C["Feature Extractor<br/>IAT · TCP Flags · Entropy"]
    C --> D[("Redis Streams<br/>Flow Queue")]
    D --> E["Hybrid Detection Engine"]

    subgraph E["Hybrid Detection Engine"]
        E1["Stage 1: Fast-Path Rules<br/>port scans, bad subnets"]
        E2["Stage 2: Supervised ONNX<br/>LightGBM / XGBoost"]
        E3["Stage 3: Unsupervised ONNX<br/>Isolation Forest"]
        E1 --> E2 --> E3
    end

    E --> F["Active Mitigation<br/>nftables IP sets with TTL"]
    E --> G["Telemetry<br/>ECS JSON Logs + Prometheus"]
    G --> H["Grafana Dashboards"]
```

| Layer | Responsibility |
|---|---|
| **Ingestion** | Captures frames on a target interface with NFStream and keeps active/idle flow state tables. |
| **Feature Extraction** | Turns flows into feature vectors: packet counts, byte variance, inter-arrival times, payload entropy and TCP flag ratios. |
| **Queue** | Separates capture from inference with Redis Streams, so traffic bursts don't drop flows. |
| **Detection** | **Stage 1** runs cheap signature/heuristic checks. **Stage 2** classifies known attack categories (DDoS, brute-force, web attacks). **Stage 3** detects anomalies against a benign baseline. |
| **Response** | Inserts high-confidence offenders into `nftables` sets that time out automatically, with an IP whitelist. |
| **Telemetry** | Emits ECS-compliant JSON alerts and exposes Prometheus counters/histograms for Grafana. |

---

## Tech Stack

| Concern | Technology |
|---|---|
| Control plane & logic | Python 3.11+ |
| Packet capture & flow tracking | [NFStream](https://www.nfstream.org/) (libpcap-backed) |
| Feature processing | NumPy, Polars |
| ML inference | ONNX Runtime (LightGBM/XGBoost + Isolation Forest) |
| Message queue | Redis Streams |
| Active mitigation | `nftables` |
| Observability | Prometheus, Grafana, ECS JSON logging |
| Lab environment | Docker Compose, Makefile, `tcpreplay`, `nmap`, `hping3` |
| Training data | CIC-IDS2018 (primary), UNSW-NB15 (evaluation) |

---

## Quickstart

### Prerequisites

- Linux host (or WSL2) with **Docker Engine** and the **Docker Compose v2** plugin
- `make`

### Run the Testbed

```bash
git clone https://github.com/andrewc5/netsnitch.git
cd netsnitch

make up           # build images and start all services
make smoke-test   # check the services, routing and that the sensor sees the traffic
make trace        # traceroute attacker → victim; the sensor is the first hop
```

### Service Endpoints

Published ports bind to `127.0.0.1` only. The victim is deliberately **not** published to the host: the only way to reach it is from the attacker, through the sensor.

| Service | URL | Notes |
|---|---|---|
| Grafana | http://localhost:3000 | `admin` / `netsnitch` (lab credentials only) |
| Prometheus | http://localhost:9091 | Scrapes the sensor at `sensor:9090` |
| Sensor metrics | http://localhost:9090 | Prometheus exporter (Phase 3) |
| Redis | `localhost:6379` | Flow stream queue |

---

## Makefile Reference

Run `make help` to list every target.

| Target | Description |
|---|---|
| `make up` | Build images and start the full testbed |
| `make down` | Stop all containers |
| `make status` | Show container status |
| `make logs` | Tail sensor logs |
| `make smoke-test` | Validate the environment end-to-end, including the inline traffic path |
| `make trace` | Traceroute attacker → victim to show the sensor hop |
| `make capture` | Live `tcpdump` on the sensor's capture interface |
| `make shell-sensor` / `shell-attacker` / `shell-victim` | Open a shell in a container |
| `make attack-sim` | Run every attack simulation in sequence |
| `make attack-portscan` | Full TCP SYN scan of the victim |
| `make attack-syn-flood` | 10-second SYN flood against victim:80 |
| `make attack-http-flood` | 1,000 rapid HTTP requests to the victim |
| `make replay` | Replay PCAPs from `simulation/pcaps/` on the sensor interface |
| `make clean` | Remove containers, volumes and locally built images |

---

## Lab Topology

The sensor runs as an **inline routing gateway** between two isolated network segments, the way a perimeter IPS sits in a real network. The attacker and victim share no network. Each has a static route that points at the sensor, so every packet between them is forwarded by the sensor. That means it can be inspected and, from Phase 3, dropped with `nftables` before it reaches the victim.

```mermaid
flowchart LR
    subgraph wan["attack-net · 172.28.10.0/24 · untrusted"]
        ATK["attacker<br/>.10<br/>nmap · hping3 · tcpreplay"]
    end

    subgraph lan["victim-net · 172.28.20.0/24 · protected"]
        VIC["victim<br/>.10<br/>nginx"]
    end

    SEN{{"sensor<br/>inline gateway<br/>WAN .10.2 · LAN .20.2"}}

    subgraph mgmt["mgmt-net · 172.28.30.0/24 · management"]
        RED[("redis")]
        PRO["prometheus"]
        GRA["grafana"]
    end

    ATK <-->|routed via .10.2| SEN
    SEN <-->|routed via .20.2| VIC
    SEN --> RED
    PRO -->|scrape :9090| SEN
    GRA --> PRO
```

| Property | How it's achieved |
|---|---|
| **All traffic crosses the sensor** | Static routes on the attacker and victim; `net.ipv4.ip_forward=1` on the sensor. The smoke test checks this with the route tables, a TTL check (64 → 63) and a live packet capture. |
| **No bypass path** | `attack-net` and `victim-net` are Docker `internal` networks with no route through the host and no internet access. The victim isn't published to the host. |
| **Fails closed** | If the sensor goes down, the attacker can't reach the victim at all, which matches an inline IPS with no bypass. |
| **Out-of-band management** | Redis, Prometheus and Grafana live on a separate `mgmt-net`, out of the attacker's reach. |
| **Deterministic interfaces** | Docker doesn't guarantee `eth0`/`eth1` ordering on multi-homed containers, so the [sensor entrypoint](scripts/sensor-entrypoint.sh) finds the WAN and LAN interfaces by IP address at startup. |

---

## Project Structure

```text
.
├── compose.yaml              # Lab topology: inline sensor gateway between attack and victim segments
├── Dockerfile.sensor         # Sensor image: Python 3.11, libpcap, nftables, ML runtime
├── Makefile                  # Build, run, test and attack-simulation commands
├── requirements.txt
├── LICENSE
├── configs/
│   ├── netsnitch.yaml        # IDS parameters: mode, subnets, thresholds, whitelist, toggles
│   ├── prometheus.yml        # Prometheus scrape configuration
│   └── grafana/provisioning/ # Auto-provisioned datasources (and, later, dashboards)
├── scripts/
│   └── sensor-entrypoint.sh  # Maps WAN/LAN interfaces by IP before the sensor starts
├── src/
│   ├── main.py               # Sensor entrypoint
│   ├── ingester/             # Live capture & stateful flow management
│   ├── features/             # Temporal metrics, entropy, TCP flag ratios
│   ├── engine/               # Fast-path rules & ONNX inference
│   ├── response/             # nftables enforcement driver
│   └── telemetry/            # ECS logging & Prometheus exporter
├── ml_pipeline/              # Offline preprocessing, training and ONNX export
│   └── models/               # Exported .onnx models (git-ignored)
└── simulation/
    ├── Dockerfile.attacker   # Offensive toolkit container
    ├── smoke-test.sh         # End-to-end testbed validation
    └── pcaps/                # PCAPs for tcpreplay (git-ignored)
```

---

## Roadmap

- [x] **Phase 0: Lab Environment**
  - [x] Docker Compose testbed (sensor, victim, attacker, Redis, Prometheus, Grafana)
  - [x] Inline gateway topology: segmented attack/victim networks routed through the sensor
  - [x] Makefile automation and an end-to-end smoke test (routing, TTL and capture checks)
  - [x] Attack simulation targets (port scan, SYN flood, HTTP flood)
- [x] **Phase 1: Feature Definition & Model Pipeline**
  - [x] Select 20 features from the CIC-IDS2018 dataset that can be computed in real time with NFStream (`src/features/schema.py`)
  - [x] `ml_pipeline/preprocess.py`: dataset cleaning, unit alignment, and synthetic demo generator
  - [x] `ml_pipeline/train_supervised.py`: LightGBM classifier → `supervised_flow.onnx`
  - [x] `ml_pipeline/train_anomaly.py`: Isolation Forest anomaly model → `anomaly_flow.onnx`
- [x] **Phase 2: Packet Ingestion & Flow Feature Engine**
  - [x] `src/ingester/capture.py`: NFStream live capture & Redis Streams producer
  - [x] `src/features/temporal.py` and `src/features/payload_heuristics.py`
  - [x] Publish canonical 20-feature vectors and heuristics to Redis Streams (`netsnitch:flows`)
- [x] **Phase 3: Detection, Response & Telemetry**
  - [x] `src/engine/fast_path.py`: rule-based heuristics
  - [x] `src/engine/ml_inference.py` & `src/engine/consumer.py`: ONNX Runtime inference + Redis Streams consumer
  - [x] `src/response/nftables.py`: `nftables` dynamic blocking with TTLs & whitelist protection
  - [x] `src/telemetry/ecs_logger.py` & `src/telemetry/metrics.py`: ECS logger and Prometheus exporter (`:9090`)
- [x] **Phase 4: Integration, Evaluation & Dashboards**
  - [x] End-to-end attack detection test (`simulation/e2e-test.sh`, `make e2e-test`)
  - [x] Pre-built Grafana dashboard (`configs/grafana/provisioning/dashboards/netsnitch-overview.json`)
  - [x] Inference throughput & latency benchmark (`ml_pipeline/benchmark.py`, `make benchmark`)
  - [x] GitHub Actions CI pipeline (`.github/workflows/ci.yml`)
- [ ] **Stretch Goals**
  - [ ] eBPF/XDP kernel-space drop path
  - [ ] Single-process deployment mode for edge devices

---

## Design Decisions

| Decision | Rationale |
|---|---|
| **Inline gateway rather than a passive tap** | A passive sensor on a Docker bridge only sees its own traffic, and even with a SPAN-style tap it can only alert. Routing traffic through the sensor guarantees full visibility and lets `nftables` drop packets *before* they reach the protected host, which makes it a real IPS rather than an IDS that sends alerts. |
| **NFStream for flow aggregation** | C-backed bidirectional flow tracking avoids the per-packet overhead of pure-Python capture (e.g. Scapy) and produces flow statistics comparable to CICFlowMeter. |
| **ONNX Runtime for inference** | Separates training (scikit-learn/LightGBM) from serving. The model runs on an optimised C++ runtime with no training dependencies in the sensor image. |
| **Redis Streams as a buffer** | Absorbs traffic bursts and decouples capture from inference, so each stage can scale or restart independently. |
| **Hybrid supervised + unsupervised** | Supervised models are precise on known attacks but blind to new ones. An anomaly model trained on benign traffic covers that gap. |
| **User-space `nftables` first, eBPF later** | `nftables` sets with timeouts give production-grade blocking with low complexity. XDP is kept as an optimisation once the pipeline is proven. |
| **Real-time-computable features only** | Training only on features the live sensor can actually compute avoids training/serving skew, which is a common failure in dataset-driven IDS projects. |

---

## Disclaimer

This project contains offensive tooling (`nmap`, `hping3`, flood scripts) **for use only inside the isolated lab network it creates**. The attack segment is a Docker `internal` network with no internet access, but do not repurpose these tools against systems you do not own, or those which you lack permission to test on. The default credentials in `compose.yaml` are for local lab use only, and the published ports are bound to `127.0.0.1` so they aren't exposed to other machines.

---

## License

[MIT License](LICENSE)
