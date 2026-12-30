SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

BIN_DIR := bin
FIPS_INSPECTOR := $(BIN_DIR)/fips-inspector
FIPS_INSPECTOR_FIPS := $(BIN_DIR)/fips-inspector-fips

.PHONY: help doctor build-tools build-tools-fips test-fips-runtime test-pqc lab-fips \
	lab-kind-baseline lab-kind-hardened lab-kind-delete \
	scan-manifests scan-cluster check-os lab-supply-chain lab-ai-demo verify clean

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

doctor: ## Check which local security/K8s CLI tools are installed
	@echo "=== Local Environment & Tooling Check ==="
	@echo "OS/Arch: $$(uname -s)/$$(uname -m)"
	@for cmd in go docker kind kubectl helm trivy kubescape kube-bench syft cosign openssl; do \
		if command -v $$cmd >/dev/null 2>&1; then \
			printf "  [OK]      %-12s -> %s\n" "$$cmd" "$$(command -v $$cmd)"; \
		else \
			printf "  [MISSING] %-12s\n" "$$cmd"; \
		fi; \
	done

build-tools: ## Build standard fips-inspector Go CLI
	@mkdir -p $(BIN_DIR)
	cd tools/fips-inspector && go build -o ../../$(FIPS_INSPECTOR) .
	@echo "Built $(FIPS_INSPECTOR)"

build-tools-fips: ## Build fips-inspector with Go 1.24+ native FIPS 140-3 module (GOFIPS140=v1.0.0)
	@mkdir -p $(BIN_DIR)
	cd tools/fips-inspector && GOFIPS140=v1.0.0 go build -o ../../$(FIPS_INSPECTOR_FIPS) .
	@echo "Built $(FIPS_INSPECTOR_FIPS) with GOFIPS140=v1.0.0"

test-fips-runtime: build-tools build-tools-fips ## Run fips-inspector in standard, fips140=on, and fips140=only modes + inspect binaries
	@printf "\n=== 1. Standard Build (non-FIPS) ===\n"
	./$(FIPS_INSPECTOR) runtime
	@printf "\n=== 2. Go 1.24 Native FIPS Build (GODEBUG=fips140=on) ===\n"
	GODEBUG=fips140=on ./$(FIPS_INSPECTOR_FIPS) runtime
	@printf "\n=== 3. Go 1.24 Strict FIPS Enforcement (GODEBUG=fips140=only) ===\n"
	GODEBUG=fips140=only ./$(FIPS_INSPECTOR_FIPS) runtime
	@printf "\n=== 4. Binary Inspection Comparison ===\n"
	./$(FIPS_INSPECTOR) binary ./$(FIPS_INSPECTOR)
	./$(FIPS_INSPECTOR) binary ./$(FIPS_INSPECTOR_FIPS)

test-pqc: build-tools-fips ## Run FIPS 203 Post-Quantum ML-KEM-768/1024 self-tests under GODEBUG=fips140=only
	@printf "\n=== Post-Quantum Cryptography (FIPS 203 ML-KEM) under GODEBUG=fips140=only ===\n"
	GODEBUG=fips140=only ./$(FIPS_INSPECTOR_FIPS) pqc

lab-fips: test-fips-runtime test-pqc ## Run Lab 01 Go native FIPS + PQC ML-KEM demos (see labs/01-fips-go-and-openssl/README.md for Docker labs)
	@printf "\nRun Docker OpenSSL 3 FIPS & BoringCrypto labs with:\n"
	@echo "  cd labs/01-fips-go-and-openssl && ./run-docker-labs.sh"

lab-kind-baseline: ## Create baseline (unhardened) Kind cluster for before/after comparison
	kind create cluster --name k8s-sec-baseline --config labs/02-kind-hardened-cluster/kind-baseline.yaml

lab-kind-hardened: ## Create hardened Kind cluster (STIG/CIS/NSA flags, etcd encryption, audit policy, FIPS ciphers)
	kind create cluster --name k8s-sec-hardened --config labs/02-kind-hardened-cluster/kind-hardened.yaml

lab-kind-delete: ## Delete both local lab Kind clusters
	-kind delete cluster --name k8s-sec-baseline
	-kind delete cluster --name k8s-sec-hardened

check-os: ## Run OS-level FIPS & STIG host inspection script
	bash tools/scripts/check-os-fips-stig.sh

scan-cluster: ## Run kube-bench, kubescape, and live kubectl compliance checks on active kube context
	bash tools/scripts/check-k8s-compliance.sh

scan-manifests: ## Run static security checks (trivy & kubescape) against lab manifests
	@printf "\n=== Trivy Config Scan: Lab 06 Insecure vs Remediated Manifests ===\n"
	trivy config --severity HIGH,CRITICAL labs/06-mitre-attack-scenarios/manifests/insecure || true
	@printf "\n=== Trivy Config Scan: Lab 06 Remediated Manifests ===\n"
	trivy config --severity HIGH,CRITICAL labs/06-mitre-attack-scenarios/manifests/remediated
	@printf "\n=== Trivy Config Scan: Lab 03 Compliant Pod ===\n"
	trivy config --severity HIGH,CRITICAL labs/03-policy-and-admission/workloads/good-pod.yaml
	@printf "\n=== Trivy Config Scan: Lab 08 Hardened AI Workload Manifests ===\n"
	trivy config --severity HIGH,CRITICAL labs/08-ai-ml-security/manifests

lab-supply-chain: ## Run Lab 05 Supply Chain lab (hardened Docker build, Syft SBOM, Trivy scan, Cosign sign/verify)
	bash labs/05-supply-chain-sbom-cosign/run-lab.sh

lab-ai-demo: ## Run Lab 08 safe Pickle vs SafeTensors AI security demonstration
	python3 labs/08-ai-ml-security/pickle-vs-safetensors-demo.py

verify: build-tools build-tools-fips ## Verify Go tools, shell script syntax, AI demo, and static manifest scans
	@echo "=== Syntax-checking all shell scripts ==="
	@for s in tools/scripts/*.sh labs/*/*.sh blueprints/os-hardening/*.sh; do \
		if [ -f "$$s" ]; then \
			bash -n "$$s" && echo "  [OK] $$s"; \
		fi; \
	done
	@echo "=== Running Go unit tests ==="
	cd tools/fips-inspector && go test -v ./...
	@$(MAKE) test-fips-runtime
	@$(MAKE) test-pqc
	@$(MAKE) lab-ai-demo
	@$(MAKE) scan-manifests

clean: ## Clean built binaries and temporary lab outputs
	rm -rf $(BIN_DIR) reports .lab-tmp
