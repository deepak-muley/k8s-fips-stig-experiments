# Security Standards Landscape for Kubernetes & AI Platforms

Running Kubernetes for federal, defense, financial, healthcare, or sovereign enterprise customers requires navigating overlapping cryptographic, hardening, threat, governance, supply-chain, privacy, and AI standards. This document maps **all of them**, explains **who mandates them**, and shows **which layer they govern**.

> **Need full forms for any acronym (`FIPS`, `STIG`, `CMVP`, `SCAP`, `3PAO`, `POA&M`, `KEV`, `CBOM`, `PSA`, etc.)?** See [`docs/glossary.md`](glossary.md).

---

## 1. Cryptographic & Transport Security Standards

| Standard | Issuing Body | What It Requires | Primary K8s Layers |
| :--- | :--- | :--- | :--- |
| **FIPS 140-2 / FIPS 140-3** | NIST / CSE (CMVP) | Mandates using **CMVP-validated cryptographic modules** and approved algorithms (AES-GCM, SHA-256/384/512, RSA >= 2048, ECDSA P-256/P-384; forbids MD5, SHA-1 for signing, RC4, 3DES, ChaCha20 in strict mode). FIPS 140-2 sunsets in favor of FIPS 140-3 (ISO/IEC 19790). | OS Kernel, OpenSSL, containerd, Control Plane, etcd, Ingress/Mesh, Apps |
| **NIST PQC Standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, SP 800-208, NIST IR 8547)** | NIST | Quantum-resistant key encapsulation (`ML-KEM-768/1024`) and signatures (`ML-DSA`, `SLH-DSA`, `LMS/XMSS`), plus CBOM inventory (OMB M-23-02) and deprecation of classical RSA-2048/ECDSA-256 (2030/2035). See [`docs/14-post-quantum-cryptography-pqc.md`](14-post-quantum-cryptography-pqc.md). | Hardware/Boot, OS OpenSSL 3.5+, Ingress/Mesh Hybrid PQ TLS 1.3, PKI, Signing, Apps |
| **CNSA 1.0 / CNSA 2.0** | NSA | Commercial National Security Algorithm Suite for National Security Systems (NSS). **CNSA 2.0** mandates transition to post-quantum algorithms (**ML-KEM-1024**, **ML-DSA-87**, **LMS/XMSS**) alongside **AES-256** and **SHA-384/512** across software/firmware signing, TLS, and infrastructure (2025–2033 milestones). | Hardware/Boot, PKI/TLS, Artifact Signing, Control Plane, Mesh |
| **NIST SP 800-52 Rev 2** | NIST | Guidelines for TLS implementations: requires TLS 1.2+ (prefer TLS 1.3), approved cipher suites, perfect forward secrecy (ECDHE), and FIPS-validated crypto. | API Server, etcd, Kubelet, Ingress/Gateway, Service Mesh, Apps |
| **NIST SP 800-57 / SP 800-131A** | NIST | Key management lifecycle (generation, rotation, destruction, HSM protection) and deprecation schedules for weak algorithms/key lengths. | PKI, `cert-manager`, etcd KMS v2, Vault/HSM |

---

## 2. Hardening Benchmarks & Technical Configuration Guides

| Standard | Issuing Body | What It Requires | Primary K8s Layers |
| :--- | :--- | :--- | :--- |
| **DISA STIG (OS, Container SRG, Kubernetes STIG)** | DISA (US DoD) | Prescriptive technical hardening rules categorized as **CAT I (High)**, **CAT II (Medium)**, **CAT III (Low)** across RHEL 8/9, Ubuntu 22.04/24.04, Kubernetes control plane/nodes, and container platforms. Mandatory for DoD IL4–IL6 and widely referenced in FedRAMP High. | OS, Runtime, Control Plane, etcd, Kubelet, RBAC, Audit |
| **CIS Benchmarks (Linux, Docker/containerd, Kubernetes)** | Center for Internet Security | Industry-standard Level 1 (practical baseline) and Level 2 (defense-in-depth) configuration checks for OS, container runtimes, and Kubernetes (including EKS/AKS/GKE/RKE2/OpenShift profiles). Automated via `kube-bench`. | OS, Runtime, Control Plane, etcd, Kubelet, Policies |
| **NSA / CISA Kubernetes Hardening Guide** | NSA & CISA | Threat-driven architectural hardening across Pod security, network separation, AuthN/AuthZ, audit logging, and upgrading/patching. Automated via `kubescape`. | Control Plane, Network, Admission, Workloads, Audit |
| **DoD Iron Bank / Platform One Hardening** | US Air Force / DoD Platform One | Hardened container image standards: minimal base OS (UBI/Distroless), non-root UID, zero unmitigated Critical/High CVEs, full SBOM, signed images, and written justifications for findings. | Supply Chain, Container Images, Apps |

---

## 3. Threat Modeling & Application Security Frameworks

| Standard | Issuing Body | What It Requires | Primary K8s Layers |
| :--- | :--- | :--- | :--- |
| **MITRE ATT&CK for Containers & Kubernetes** | MITRE | Adversarial tactics and techniques targeting K8s (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Impact). Used to design detection (Falco/Tetragon) and prevention (PSA/Kyverno/RBAC). | Runtime, Admission, RBAC, Network, Workloads, SIEM |
| **MITRE ATLAS** | MITRE | Adversarial Threat Landscape for AI Systems — tactics targeting ML models, datasets, RAG pipelines, and agents (poisoning, extraction, prompt injection, pickle exploits). | AI/ML Supply Chain, Inference, RAG, Agents |
| **OWASP Kubernetes Top 10 & Cheat Sheet** | OWASP | Top 10 K8s risks (`K01` Insecure Workload Configs through `K10` Outdated Components) and practical hardening patterns. | Control Plane, Supply Chain, Network, Workloads |
| **OWASP Top 10 for LLM & Agentic AI** | OWASP | Top 10 risks for GenAI/LLMs (`LLM01` Prompt Injection through `LLM10` Unbounded Consumption) plus Agentic AI / MCP tool-use threats. | AI Workloads, Gateways, Agents, Vector DBs |

---

## 4. Federal Governance, RMF & Architecture Frameworks

| Standard | Issuing Body | What It Requires | Primary K8s Layers |
| :--- | :--- | :--- | :--- |
| **NIST SP 800-53 Rev 5** | NIST | Master catalog of 20 security & privacy control families (`AC`, `AU`, `CM`, `IA`, `SC`, `SI`, `SR`, etc.). Backbone of FISMA, FedRAMP, and DoD RMF. | All 10 Layers |
| **NIST SP 800-190** | NIST | Application Container Security Guide covering image risks, registry risks, orchestrator risks, container runtime risks, and host OS risks. | OS, Runtime, Orchestrator, Supply Chain, Workloads |
| **NIST SP 800-204 / 204A / 204B / 204C / 204D** | NIST | Security strategies for microservices, service mesh (mTLS, AuthZ), DevSecOps CI/CD pipelines, and software supply chain assurance. | Network/Mesh, Supply Chain, CI/CD, Workloads |
| **NIST SP 800-207 (Zero Trust Architecture)** & **CISA ZTMM v2.0 / DoD ZTRA** | NIST / CISA / DoD | Never trust, always verify: strong cryptographic workload identity (SPIFFE/SPIRE), per-request authn/authz, mTLS everywhere, microsegmentation, and maturity progression across Identity, Devices, Networks, Applications & Data. | Network/Mesh, IAM/RBAC, Admission, Observability |
| **NIST CSF 2.0 (Cybersecurity Framework)** | NIST | Executive & board-level risk management framework across 6 functions (**Govern, Identify, Protect, Detect, Respond, Recover**); bridges leadership governance directly to NIST SP 800-53 technical controls. | Governance & All 10 Layers |
| **CISA BOD 26-04 (KEV) & EPSS** | CISA / FIRST | **BOD 26-04** (replaced BOD 22-01 in 2026) sets 3, 14, or 60 day deadlines by exposure and exploitability, with **KEV (Known Exploited Vulnerabilities)** entries due in 3–14 days; **EPSS** predicts 30-day exploitation probability to focus patching beyond raw CVSS scores. | Supply Chain, OS, ConMon / Vulnerability Mgmt |
| **FedRAMP (Low / Moderate / High) & GovRAMP** | GSA / FedRAMP PMO | Standardized federal/state cloud authorization built on NIST SP 800-53 + FIPS + Continuous Monitoring (ConMon) + 3PAO independent assessment. | All 10 Layers |
| **DoD Cloud Computing SRG (IL2 / IL4 / IL5 / IL6)** | DISA | Impact levels from public (`IL2`) to CUI (`IL4`), National Security Systems (`IL5`), and Secret/air-gapped classified (`IL6`). Requires FIPS, STIGs, US-only operations, and strict boundary isolation. | All 10 Layers + Physical/Air-Gap |
| **CMMC 2.0 (NIST SP 800-171 / 800-172)** | US DoD | Cybersecurity Maturity Model Certification for Defense Industrial Base contractors handling FCI/CUI. | OS, Crypto, IAM, Network, Audit, Supply Chain |

---

## 5. Software Supply Chain & Artifact Integrity

| Standard | Issuing Body | What It Requires | Primary K8s Layers |
| :--- | :--- | :--- | :--- |
| **SLSA (Levels 1–3+)** | OpenSSF / Linux Foundation | Build provenance, tamper-resistant hosted/hermetic CI builds, signed attestations verifying how every binary and container image was produced. | CI/CD, Supply Chain, Admission Verification |
| **NIST SSDF (SP 800-218 & 800-218A)** | NIST | Secure Software Development Framework (`PO`, `PS`, `PW`, `RV`) — and **800-218A** specifically for Generative AI & dual-use foundation models. | CI/CD, Supply Chain, Applications, AI Models |
| **US EO 14028 / CISA SBOM** | White House / CISA / NTIA | Machine-readable SBOMs (**SPDX**, **CycloneDX**), vulnerability exploitability exchange (**VEX**), and federal software self-attestation. | Supply Chain, Images, AI/ML Models (`ML-BOM`) |
| **Sigstore / Cosign & Notary v2** | OpenSSF / CNCF | Cryptographic signing and admission-time verification of container images, Helm charts, SBOMs, and AI model weights stored in OCI registries. | Supply Chain, Admission Control |

---

## 6. Global Certifications, Privacy & Regulated Industry Standards

> See [`docs/08-certifications-and-regulations.md`](08-certifications-and-regulations.md) for full requirements, audit artifacts, and Kubernetes implications of every certification below.

- **Product & Crypto Certifications**: Common Criteria (ISO/IEC 15408 / NIAP), FIPS 140-3 CMVP, CNCF Certified Kubernetes Conformance, DoD APL/JITC.
- **Privacy & Financial/Tax Reporting**: **GDPR (EU/UK)**, **OECD CRS (Common Reporting Standard) & FATCA**, CCPA/CPRA, LGPD (Brazil), PIPEDA (Canada), DPDP (India), PIPL (China).
- **Commercial & Financial**: **ISO/IEC 27001 / 27017 / 27018 / 27701**, **SOC 1 / SOC 2 Type II**, **PCI-DSS v4.0**, **HIPAA / HITECH / HITRUST CSF**, **CSA STAR**.
- **EU Cyber Resilience & Sovereign Cloud**: **EU DORA**, **EU CRA (Cyber Resilience Act)**, **EU NIS2**, **BSI C5 (Germany)**, **SecNumCloud (France)**, **ENS (Spain)**, **UK Cyber Essentials Plus**, **IRAP (Australia)**, **ISMAP (Japan)**, **MTCS (Singapore)**.
- **US Sectoral Mandates**: **FISMA**, **CJIS Security Policy**, **IRS Publication 1075**, **ITAR / EAR**.

---

## 7. AI / ML, LLM & Agentic Security Standards

> See [`docs/11-ai-ml-security-standards-and-k8s.md`](11-ai-ml-security-standards-and-k8s.md) for deep technical details and Kubernetes GPU/AI controls.

- **ISO/IEC 42001** (Certifiable AI Management System) & **ISO/IEC 23894** (AI Risk Management)
- **NIST AI RMF (AI 100-1)**, **NIST AI 600-1 (GenAI Profile)**, **NIST SP 800-218A**
- **EU AI Act** (Risk tiers, GPAI obligations, technical documentation, logging, cybersecurity)
- **NSA/CISA Guidelines for Secure AI System Development** & **NSA Deploying AI Systems Securely**
- **CSA AICM (AI Controls Matrix)** & **MAESTRO (Agentic AI Threat Modeling)**
- **MITRE ATLAS**, **OWASP Top 10 for LLM & Agentic AI**, **Google SAIF**

---

## How These Standards Fit Together (Mental Model)

A common mistake is treating every standard as an unrelated checklist. In reality, they stack cleanly:

1. **Regulations & Authorizations** (*FedRAMP, DoD IL5, GDPR, CRS, PCI-DSS, HIPAA, EU AI Act, DORA, ISO 27001, SOC 2*) define **what business/legal outcomes and governance controls** you must prove to auditors.
2. **Control Catalogs** (*NIST SP 800-53, NIST AI RMF, CSA CCM/AICM*) translate legal mandates into **structured security control families**.
3. **Technical Benchmarks** (*DISA STIG, CIS, NSA/CISA, FIPS 140-3, NIST SP 800-52, SLSA*) tell engineers the **exact flags, ciphers, OS settings, and policies** to implement.
4. **Threat Frameworks** (*MITRE ATT&CK, MITRE ATLAS, OWASP K8s & LLM Top 10*) validate your defenses against **real attacker behavior**.

Implementing **one strong technical baseline** (FIPS + DISA STIG/CIS + NSA/CISA + Zero Trust + Supply Chain + ConMon) typically satisfies **70–85% of the technical controls** across *all* of the regulatory frameworks simultaneously.
