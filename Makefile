# ─────────────────────────────────────────────────────────────
#  NetSnitch — Makefile
# ─────────────────────────────────────────────────────────────
.DEFAULT_GOAL := help

.PHONY: help up down build logs status clean \
        shell-sensor shell-attacker shell-victim \
        smoke-test trace capture \
        attack-sim attack-portscan attack-syn-flood attack-http-flood \
        replay test ml-setup ml-demo benchmark e2e-test

# Sources the sensor's discovered interface names inside the container
SENSOR_NET_ENV := . /run/netsnitch/net.env
PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

# ── Core ────────────────────────────────────────────────────

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*##"}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

build: ## Build container images
	docker compose build

up: build ## Start the full testbed
	docker compose up -d
	@echo ""
	@echo "═══════════════════════════════════════════════════════"
	@echo "  NetSnitch testbed is running."
	@echo ""
	@echo "  attacker 172.28.10.10 ─▶ sensor ─▶ victim 172.28.20.10"
	@echo ""
	@echo "  Sensor logs:    make logs"
	@echo "  Grafana:        http://localhost:3000   (admin / netsnitch)"
	@echo "  Prometheus:     http://localhost:9091"
	@echo "═══════════════════════════════════════════════════════"
	@echo ""

down: ## Stop all containers
	docker compose down

status: ## Show container status
	@docker compose ps

logs: ## Tail sensor logs
	docker compose logs -f sensor

clean: ## Tear down containers, volumes, and local images
	docker compose down -v --rmi local --remove-orphans

# ── Shell Access ────────────────────────────────────────────

shell-sensor: ## Open a bash shell in the sensor container
	docker compose exec sensor /bin/bash

shell-attacker: ## Open a bash shell in the attacker container
	docker compose exec attacker /bin/bash

shell-victim: ## Open a shell in the victim container
	docker compose exec victim /bin/sh

# ── Validation & Inspection ─────────────────────────────────

smoke-test: up ## Validate the testbed, including the inline traffic path
	@bash simulation/smoke-test.sh

trace: ## Traceroute attacker → victim (shows the sensor hop)
	docker compose exec attacker traceroute -n victim

capture: ## Live tcpdump on the sensor's capture interface (Ctrl+C to stop)
	docker compose exec sensor sh -c '$(SENSOR_NET_ENV) && tcpdump -i "$$NETSNITCH_INTERFACE" -nn'

# ── Attack Simulations ─────────────────────────────────────

attack-sim: attack-portscan attack-syn-flood attack-http-flood ## Run all attack simulations

attack-portscan: ## Run a full TCP port scan against the victim
	@echo "[*] SYN scan: attacker → victim (all ports)..."
	docker compose exec attacker nmap -sS -sV -T4 -p- victim

attack-syn-flood: ## Run a 10-second SYN flood against the victim
	@echo "[*] SYN flood: attacker → victim:80 (10s)..."
	docker compose exec attacker timeout 10 hping3 -S --flood -p 80 victim || true
	@echo "[*] SYN flood complete."

attack-http-flood: ## Send rapid HTTP requests to the victim
	@echo "[*] HTTP flood: 1000 requests → victim:80..."
	docker compose exec attacker sh -c \
		'for i in $$(seq 1 1000); do curl -s -o /dev/null http://victim/; done'
	@echo "[*] HTTP flood complete."

# ── PCAP Replay ─────────────────────────────────────────────

replay: ## Replay PCAP files on the sensor's capture interface
	@echo "[*] Replaying PCAPs from simulation/pcaps/..."
	docker compose exec sensor sh -c '$(SENSOR_NET_ENV) && \
		if ls /app/pcaps/*.pcap >/dev/null 2>&1; then \
			tcpreplay -i "$$NETSNITCH_INTERFACE" /app/pcaps/*.pcap; \
		else \
			echo "No PCAP files found in simulation/pcaps/."; \
		fi'

# ── Tests & ML Pipeline ─────────────────────────────────────

ml-setup: ## Create .venv and install ML training dependencies
	python3 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -r ml_pipeline/requirements.txt

test: ## Run unit tests
	$(PYTHON) -m unittest discover -s tests -v

ml-demo: ## Run full ML pipeline on synthetic data (run 'make ml-setup' first)
	$(PYTHON) -m ml_pipeline.preprocess --synthetic --output ml_pipeline/data
	$(PYTHON) -m ml_pipeline.train_supervised --data-dir ml_pipeline/data --output ml_pipeline/models/supervised_flow.onnx
	$(PYTHON) -m ml_pipeline.train_anomaly --data-dir ml_pipeline/data --output ml_pipeline/models/anomaly_flow.onnx

benchmark: ## Benchmark detection engine throughput and per-flow latency
	$(PYTHON) -m ml_pipeline.benchmark --n-flows 5000

e2e-test: ## Run end-to-end integration test against the live testbed
	@bash simulation/e2e-test.sh
