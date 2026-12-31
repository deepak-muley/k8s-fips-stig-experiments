# Kubernetes Security Standards, FIPS, STIG, AI Security & Compliance Experiments

> A complete, hands-on public reference and lab repository for understanding, enabling, and verifying every major security standard, regulation, and certification required to run a high-security or federal-grade Kubernetes platform — from hardware and Linux OS through control plane, networking, supply chain, applications, and AI/GPU workloads.

**Start here if you want the TL;DR:** [`CHECKLIST.md`](CHECKLIST.md) — a single-page prioritized platform & app checklist with verification commands.
**Need full forms for any acronym (`FIPS`, `STIG`, `CMVP`, `SCAP`, `3PAO`, `KEV`, `PSA`, `CBOM`, etc.)?** See [`docs/glossary.md`](docs/glossary.md).

---

## Architecture: 10-Layer Kubernetes & AI Security Model

```mermaid
flowchart TB
    subgraph standards [Standards, Regulations & Certifications]
        S1["Crypto: FIPS 140-2/3 CMVP, CNSA 2.0, NIST SP 800-52"]
        S2["Hardening: DISA STIG, CIS Benchmarks, NSA/CISA, Iron Bank"]
        S3["Threats: MITRE ATT&CK, MITRE ATLAS, OWASP K8s & LLM/Agentic"]
        S4["Federal: NIST 800-53/190/204/207, FedRAMP, GovRAMP, DoD IL2-IL6, CMMC, CJIS, ITAR"]
        S5["Global & Privacy: Common Criteria, GDPR, OECD CRS/FATCA, ISO 27001/27017/27701/42001, SOC 2, PCI-DSS, HIPAA, DORA, CRA, EU AI Act"]
    end

    subgraph layers [Platform Layers]
        L0["L0-L1: Hardware, TPM, Confidential GPUs & Linux OS (FIPS, SELinux, STIG, auditd)"]
        L2["L2: Container Runtime (containerd/CRI-O, seccomp, gVisor/Kata)"]
        L3["L3-L4: Control Plane, etcd & Worker Kubelet (TLS, Encryption, Audit, RBAC)"]
        L5["L5-L6: Networking, Zero Trust Mesh, Admission Policy & Runtime Detection"]
        L7["L7-L8: Supply Chain (SBOM, ML-BOM, Cosign) & FIPS/AI Workloads"]
        L9["L9: Observability, Recovery, IR, ConMon, SIEM & ATO Evidence"]
    end

    standards --> layers
```

---

## Repository Map

| Directory / File | What's Inside |
| :--- | :--- |
| [`CHECKLIST.md`](CHECKLIST.md) | **TL;DR operational checklist** across all 10 layers + AI workloads (`P0` Quick Wins -> `P2` Federal) |
| [`docs/`](docs/) | **24 deep-dive guides + Glossary** covering every standard, certification, regulation, official K8s security concepts, AI security, Post-Quantum Crypto (PQC), offensive/AI pentesting, cloud/distro matrix, vendor pros/cons, security advisories, fix SLAs, daily CVE monitoring, tier-by-tier platform playbook, operate/recover/respond, ransomware protection and recovery, roadmap, tools & references |
| [`tools/fips-inspector/`](tools/fips-inspector/) | Custom **Go 1.24 CLI** to inspect live FIPS runtime enforcement, Go binaries (`GOFIPS140`/`BoringCrypto`), and TLS endpoints |
| [`tools/scripts/`](tools/scripts/) | Ready-to-run audit scripts for OS FIPS/STIG, cluster compliance (`kube-bench`/`kubescape`/`kubectl`), and supply chain |
| [`labs/`](labs/) | **8 hands-on labs**: Go/OpenSSL FIPS, hardened Kind cluster, PSA/CEL/Kyverno, Zero Trust NetworkPolicies, SBOM/Cosign, MITRE ATT&CK, Falco/Tetragon runtime, and AI/ML security |
| [`blueprints/`](blueprints/) | Production hardening blueprints for **RHEL 9**, **Ubuntu Pro FIPS**, `containerd`, **`kubeadm`**, and **Cluster API (CAPI)** |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Automated **GitHub Actions CI** running Go 1.24 FIPS enforcement tests, Trivy manifest gates, shell checks & Gitleaks |
| [`blog/`](blog/) | **Medium-ready blog posts** (1 unified overview article + a 3-part series with publishing notes) |
| [`prompts/`](prompts/) | **Reusable AI maintenance prompt** ([`prompts/refresh-standards-and-labs.md`](prompts/refresh-standards-and-labs.md)) to keep all docs and labs current |

---

## Knowledge Base (`docs/`) — Recommended Reading Order

1. [`docs/00-standards-landscape.md`](docs/00-standards-landscape.md) — Complete taxonomy of all federal, commercial, and AI security standards
2. [`docs/01-layer-by-layer-guide.md`](docs/01-layer-by-layer-guide.md) — What to do, how to enable, and how to verify at each of the 10 layers
3. [`docs/02-compliance-crosswalk.md`](docs/02-compliance-crosswalk.md) — Control mapping across DISA STIG, CIS, NSA/CISA, NIST 800-53, MITRE ATT&CK/ATLAS, GDPR, CRS, ISO, PCI-DSS, FedRAMP
4. [`docs/03-fips-deep-dive.md`](docs/03-fips-deep-dive.md) — FIPS 140-2/140-3 end-to-end (Linux kernel, OpenSSL 3, Go 1.24 `GOFIPS140` vs `BoringCrypto`, TLS, etcd, macOS vs Linux nuances)
5. [`docs/04-stig-cis-nsa-deep-dive.md`](docs/04-stig-cis-nsa-deep-dive.md) — DISA STIG (OS + K8s), CIS Benchmarks, NSA/CISA Hardening Guide, OpenSCAP, `kube-bench`, `kubescape`
6. [`docs/05-mitre-attack-k8s.md`](docs/05-mitre-attack-k8s.md) — MITRE ATT&CK for Containers & Kubernetes (tactics, misconfigurations, detections, preventions)
7. [`docs/06-supply-chain-and-zero-trust.md`](docs/06-supply-chain-and-zero-trust.md) — SLSA, SBOMs, Cosign, Iron Bank, and NIST SP 800-207 Zero Trust (mTLS, SPIFFE/SPIRE, NetworkPolicies)
8. [`docs/07-audit-and-ato-readiness.md`](docs/07-audit-and-ato-readiness.md) — **FISMA, FedRAMP (Rev 5 & 20x)**, NIST RMF, ATO/cATO, Authorization Boundary rules, ConMon deliverables, SSP/OSCAL, POA&M SLAs, and air-gapped operations
9. [`docs/08-certifications-and-regulations.md`](docs/08-certifications-and-regulations.md) — Global certifications & regulations (**Common Criteria, FIPS CMVP, CNCF Conformance, FedRAMP, DoD IL2–6, CMMC, CJIS, ITAR, GDPR, OECD CRS & FATCA, ISO 27001/27017/27701/42001, SOC 2, PCI-DSS, HIPAA, EU AI Act, DORA, CRA, NIS2, BSI C5, SecNumCloud, IRAP**)
10. [`docs/09-security-roadmap-quick-wins-vs-long-term.md`](docs/09-security-roadmap-quick-wins-vs-long-term.md) — Short-Term Quick Wins (Days 1–14) vs Medium-Term (Weeks 3–12) vs Long-Term High-Assurance (Months 3–12+) for Platform & App teams
11. [`docs/10-essential-tools-toolkit.md`](docs/10-essential-tools-toolkit.md) — The standard open-source & enterprise tools you need to get there quickly
12. [`docs/11-ai-ml-security-standards-and-k8s.md`](docs/11-ai-ml-security-standards-and-k8s.md) — Latest AI/ML, LLM & Agentic AI standards (NIST AI RMF/600-1/800-218A, ISO 42001, EU AI Act, MITRE ATLAS, OWASP LLM/Agentic Top 10, CSA AICM/MAESTRO) + GPU/K8s hardening
13. [`docs/12-references-and-learning-resources.md`](docs/12-references-and-learning-resources.md) — Curated official portals, engineering blogs, KubeCon talks/videos, books, and interactive playgrounds
14. [`docs/13-k8s-distros-and-cloud-fips-matrix.md`](docs/13-k8s-distros-and-cloud-fips-matrix.md) — Managed vs self-managed K8s FIPS/STIG/FedRAMP responsibility and out-of-the-box coverage matrix (EKS, AKS, GKE, GDC air-gapped, OpenShift, RKE2, UDS Core, NKP, VKS, CAPI/`kubeadm`)
15. [`docs/14-post-quantum-cryptography-pqc.md`](docs/14-post-quantum-cryptography-pqc.md) — Post-Quantum Cryptography (**FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, NSA CNSA 2.0, NIST IR 8547, CBOM**, Hybrid PQ TLS 1.3 & K8s migration roadmap)
16. [`docs/15-k8s-official-security-concepts.md`](docs/15-k8s-official-security-concepts.md) — Official Kubernetes Security Concepts Companion (**4C's model, API server bypass risks, RBAC escalation footguns, Secrets `tmpfs` vs env vars, bound ServiceAccount tokens, Multi-Tenancy, PSP removal, Linux constraints & Windows nodes**)
17. [`docs/16-offensive-testing-and-ai-pentesting.md`](docs/16-offensive-testing-and-ai-pentesting.md) — Continuous Offensive Validation, Purple Teaming & AI Pentesting (**OpenHack, ARTEX, Nuclei, OWASP ZAP, Stratus Red Team, Peirates, `garak`/`PyRIT`**, `CA-8`/PCI 11.4/DORA mapping & federal/GDPR LLM data-boundary guardrails)
18. [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](docs/17-vendor-pros-cons-and-secure-platform-path.md) — Pros and cons of using a vendor and of each platform, plus the general path to a maximally secure Kubernetes platform for adopters and builders
19. [`docs/18-vendor-security-advisories-and-cve-tracking.md`](docs/18-vendor-security-advisories-and-cve-tracking.md) — Public security advisory, CVE fix, and incident pages for every vendor, with how to find the release that fixes a CVE
20. [`docs/19-vendor-security-fix-policies-and-slas.md`](docs/19-vendor-security-fix-policies-and-slas.md) — How each vendor prioritizes security fixes, the role of CVSS, and typical remediation SLAs
21. [`docs/20-daily-vulnerability-monitoring-and-automation.md`](docs/20-daily-vulnerability-monitoring-and-automation.md) — Daily sources for platform and application vulnerabilities, and the tools to automate monitoring across Kubernetes platforms
22. [`docs/21-tier-by-tier-platform-playbook.md`](docs/21-tier-by-tier-platform-playbook.md) — Step-by-step platform implementation playbook & OSS CLI exit criteria for **Tier 1 (Minimum)** -> **Tier 2 (Enterprise Regulated)** -> **Tier 3 (Maximum / Federal / FIPS / PQC)** -> **Tier 4 (AI / Windows / Sectoral)**
23. [`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md) — Day-two operations: privileged access, GitOps, management-cluster security, fail-closed admission, **etcd/PV backups**, restore drills, and incident response
24. [`docs/23-ransomware-protection-and-recovery.md`](docs/23-ransomware-protection-and-recovery.md) — Ransomware **before/after** playbook: immutable backups, detection, containment, clean rebuild, restore, and credential rotation
- **Reference**: [`docs/glossary.md`](docs/glossary.md) — Full-form **Acronyms & Glossary** (with Minimum -> Maximum tiered filter) decoding every security, compliance, crypto, Kubernetes, AI, and vendor term used across all guides

---

## 5-Minute Quick Start

Check your local toolchain and run the Go 1.24 FIPS enforcement lab immediately (no cluster required):

```bash
# 1. Verify installed tools (go, docker, kind, kubectl, trivy, kubescape, kube-bench, syft, cosign)
make doctor

# 2. Build & run the custom Go 1.24 FIPS Inspector CLI (standard vs GOFIPS140=v1.0.0 vs GODEBUG=fips140=only)
make test-fips-runtime

# 3. Probe any TLS endpoint for FIPS 140-3 / NIST SP 800-52 Rev 2 compliance
./bin/fips-inspector tls kubernetes.io:443

# 4. Run Trivy static misconfiguration checks comparing insecure vs remediated K8s manifests
make scan-manifests

# 5. Inspect your local OS for FIPS & STIG posture (Linux host/container or macOS)
make check-os
```

### Hands-On Labs

| Lab | Focus | Run Command / Entry Point |
| :--- | :--- | :--- |
| [Lab 01](labs/01-fips-go-and-openssl/README.md) | Go 1.24 Native FIPS, BoringCrypto & OpenSSL 3 FIPS | `make lab-fips` & `labs/01-fips-go-and-openssl/run-docker-labs.sh` |
| [Lab 02](labs/02-kind-hardened-cluster/README.md) | Baseline vs Hardened Kind Cluster (STIG/CIS/NSA + etcd encryption + audit) | `make lab-kind-hardened` & `make scan-cluster` |
| [Lab 03](labs/03-policy-and-admission/README.md) | Pod Security Admission, CEL `ValidatingAdmissionPolicy` & Kyverno | Apply manifests in `labs/03-policy-and-admission/` |
| [Lab 04](labs/04-network-zero-trust/README.md) | Zero Trust Default-Deny `NetworkPolicy` & DNS/App Least Privilege | `labs/04-network-zero-trust/test-connectivity.sh` |
| [Lab 05](labs/05-supply-chain-sbom-cosign/README.md) | Distroless Build, Syft SBOM, Trivy Scan & Cosign Sign/Verify | `make lab-supply-chain` |
| [Lab 06](labs/06-mitre-attack-scenarios/README.md) | MITRE ATT&CK Misconfigurations vs Remediations (Safe Static Lab) | `make scan-manifests` |
| [Lab 07](labs/07-runtime-falco-tetragon/README.md) | Runtime Threat Detection & Blocking (Falco Rules + Tetragon eBPF) | Apply rules in `labs/07-runtime-falco-tetragon/` |
| [Lab 08](labs/08-ai-ml-security/README.md) | AI/ML & Agentic Security (Pickle vs SafeTensors, gVisor, GPU Quota & Egress) | `make lab-ai-demo` & `make scan-manifests` |

---

## Keeping This Repository Up To Date

Standards evolve quickly (new DISA STIG revisions, CIS K8s versions, Go FIPS updates, CNSA 2.0 timelines, EU AI Act / CRA deadlines). Use the reusable prompt in [`prompts/refresh-standards-and-labs.md`](prompts/refresh-standards-and-labs.md) with your AI coding assistant quarterly or before an audit to refresh all guides, labs, blueprints, and blog posts.

---

## Disclaimer & License

This repository is designed for **education, engineering reference, and defensive security validation**. Always consult your official Authorizing Official (AO), 3PAO, QSA, or legal/compliance counsel when certifying production systems against regulatory mandates.

Licensed under the [Apache License 2.0](LICENSE).
