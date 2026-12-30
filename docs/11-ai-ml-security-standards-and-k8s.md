# AI / ML, LLM & Agentic AI Security Standards on Kubernetes

Modern Kubernetes platforms increasingly run **GPU training clusters, LLM inference gateways (vLLM, Triton, TGI), RAG vector pipelines, and tool-using AI agents (MCP)**. Standard Kubernetes hardening (FIPS/STIG/CIS) is necessary — **but no longer sufficient** — because AI workloads introduce unique threats: poisoned weights, Pickle code execution, prompt injection, RAG data leakage, GPU side-channels, and over-privileged autonomous agents.

---

## 1. Latest AI Security Standards, Frameworks & Regulations (2024–2026)

### Governance, Risk & Certifiable Standards

| Standard / Regulation | Issuing Body | Key Requirements | Kubernetes / Platform Relevance |
| :--- | :--- | :--- | :--- |
| **ISO/IEC 42001** | ISO / IEC | World's first **certifiable AI Management System (AIMS)** standard (AI counterpart to ISO 27001). Requires AI risk assessments, data/model lifecycle governance, transparency, human oversight, and continuous monitoring. | Auditable model/dataset lineage, ML-BOMs, access control over training/inference clusters, immutable inference & decision audit logs. |
| **NIST AI RMF (AI 100-1) & Generative AI Profile (AI 600-1)** | NIST | 4 core functions (**Govern, Map, Measure, Manage**). **AI 600-1** adds 12 GenAI-specific risks (CBRN, confabulation, data privacy, information security, supply-chain/value-chain, harmful bias). | Guides AI system risk classification, red-teaming cadence, guardrails, and provenance controls on K8s AI platforms. |
| **NIST SP 800-218A** | NIST | **SSDF Community Profile for Generative AI & Dual-Use Foundation Models** — extends NIST SSDF to training data curation, model weight integrity, and secure inference deployment. | CI/CD gates for datasets, SafeTensors enforcement, model signing, and isolated training environments. |
| **EU AI Act** | European Union (phased 2025–2027) | Legally binding risk-tiered regulation: **Prohibited AI** (banned), **High-Risk AI** (strict conformity assessment, data governance, technical documentation, human oversight, **robustness & cybersecurity Art. 15**, automatic event logging Art. 12), and **GPAI / Foundation Model** obligations (model summaries, systemic risk adversarial testing). | High-Risk & GPAI systems hosted on K8s require tamper-evident audit logging, EU data residency, red-teaming records, model versioning, and resilient access/cybersecurity controls. |
| **NSA / CISA Guidelines for Secure AI System Development & NSA "Deploying AI Systems Securely"** | NSA, CISA, UK NCSC & 18 international agencies | Lifecycle guidance across Secure Design, Secure Development, Secure Deployment, and Secure Operation & Maintenance (emphasizing model weight protection, API hardening, zero-trust isolation, and incident response). | Strongly aligns with federal K8s platforms (FedRAMP/DoD CDAO Responsible AI). |
| **CSA AICM (AI Controls Matrix) & MAESTRO** | Cloud Security Alliance | **AICM**: cloud-specific AI control matrix mapped to ISO 42001, NIST AI RMF, and EU AI Act. **MAESTRO**: 7-layer threat modeling framework specifically for **Agentic AI** (foundation models, data, agent frameworks, deployment infra, observability, ecosystem). | Maps directly to K8s multi-tenant AI clusters, agent sandboxes, and MCP gateways. |
| **Google SAIF (Secure AI Framework)** | Google | 6 pragmatic engineering pillars: expand strong security foundations to AI, extend detection/response to AI, automate defenses, harmonize platform controls, adapt controls to feedback loops, contextualize AI risks. | Practical operational blueprint for platform & MLOps teams. |

### AI Threat Frameworks

| Framework | Scope | Key Threats Every K8s Platform Engineer Must Know |
| :--- | :--- | :--- |
| **MITRE ATLAS** (*Adversarial Threat Landscape for AI Systems*) | AI counterpart to MITRE ATT&CK | `AML.T0010` ML Supply Chain Compromise (malicious HuggingFace models / Pickle RCE), `AML.T0020` Poison Training Data, `AML.T0024` Exfiltration via ML Inference API / Model Extraction, `AML.T0051` LLM Prompt Injection, `AML.T0054` LLM Jailbreak. |
| **OWASP Top 10 for LLM Applications & GenAI (2025/2026)** | LLM & RAG apps | **LLM01** Prompt Injection · **LLM02** Sensitive Information Disclosure · **LLM03** Supply Chain · **LLM04** Data & Model Poisoning · **LLM05** Improper Output Handling · **LLM06** Excessive Agency · **LLM07** System Prompt Leakage · **LLM08** Vector & Embedding Weaknesses · **LLM09** Misinformation · **LLM10** Unbounded Consumption (GPU/token DoS). |
| **OWASP Agentic AI Threats & MCP Security** | Autonomous AI agents & Model Context Protocol (MCP) | Tool-call hijacking via indirect prompt injection, over-privileged agent tokens/kubeconfigs, unsandboxed code execution (`exec`/shell tools), untrusted MCP servers exfiltrating context, runaway agent loops. |

---

## 2. Securing AI / ML & GPU Workloads on Kubernetes (Layer by Layer)

### A. Model & Dataset Supply Chain (Mitigates `MITRE ATLAS AML.T0010` & `OWASP LLM03`)
- **Ban Untrusted Pickle Formats**: Python `.pkl`, `.pt`, and `.bin` checkpoints execute arbitrary Python code upon `torch.load()`. Enforce **SafeTensors (`.safetensors`)** or ONNX formats, and scan every model artifact in CI/CD with **`modelscan`**.
- **Generate an AI-BOM / ML-BOM**: Track base model, fine-tuning datasets, LoRA adapters, tokenizer, license, and CUDA/PyTorch stack using **CycloneDX 1.6 ML-BOM** or **SPDX 3.0 AI Profile**.
- **Sign & Mirror Models via OCI**: Store approved model weights as OCI artifacts in your private registry (**Harbor** / **ORAS** / **ModelPack**), sign them with **Sigstore `model-signing`** or **`cosign`**, and block direct downloads from public HuggingFace inside cluster egress `NetworkPolicy`.

### B. GPU Infrastructure & Confidential Computing (Layer 0–1)
- **NVIDIA GPU Operator Hardening**: Run GPU Operator components with least-privilege RBAC and pin driver/toolkit container digests (avoid `:latest` CUDA images which frequently carry high CVEs).
- **Multi-Tenant GPU Isolation (MIG)**: Never share a single physical GPU slice across untrusted tenants (GPU memory side-channels / OOM DoS). Use **NVIDIA MIG (Multi-Instance GPU)** hardware partitioning or dedicated node pools per security classification.
- **Confidential Computing / Confidential GPUs**: For highly sensitive proprietary weights or regulated/federal inference data, use **AMD SEV-SNP** or **Intel TDX** Confidential VMs paired with **NVIDIA H100/B200 Confidential Computing** so model weights and prompts stay encrypted even in RAM/VRAM and are attested cryptographically before key release.

### C. Sandboxing AI Agents & Tool Execution (Mitigates `OWASP LLM06` & Container Escape)
- **Never give an AI Agent pod `cluster-admin`, host access, or raw Docker sockets.**
- **MicroVM / Kernel Sandboxing**: Any AI agent that executes generated code, runs shell commands, or browses arbitrary URLs MUST run under a sandboxed Kubernetes `RuntimeClass` (**gVisor `runsc`** or **Kata Containers**), with `readOnlyRootFilesystem: true`, ephemeral `/tmp`, strict CPU/memory/PID limits, and zero `automountServiceAccountToken`.
- **MCP Gateway & Least-Privilege Tool Auth**: Route agent tool calls through a centralized **MCP Gateway** that enforces per-user OAuth/OIDC authorization (so an agent acts *only* with the invoking user's permissions, never a shared god-token), inspects arguments, and requires **Human-in-the-Loop (HITL)** approval for destructive actions.

### D. Securing RAG, Vector Databases & Inference Gateways (Mitigates `LLM01`, `LLM02`, `LLM08`, `LLM10`)
- **Vector DB Tenant Isolation**: Enforce document-level ACL metadata filtering (mirroring source RBAC permissions) so RAG retrieval never leaks User A's confidential chunks into User B's prompt (`LLM08` / `LLM02`).
- **FIPS TLS & Encryption**: Enforce mTLS + FIPS 140-3 ciphers between the Inference Gateway, vLLM/Triton pods, and Vector DBs; encrypt persistent vector indexes at rest.
- **Input/Output Guardrails & PII Redaction**: Place a guardrail proxy (**NeMo Guardrails**, **Microsoft Presidio**, or enterprise AI gateway) in front of LLMs to detect prompt injection, redact PII/PCI/PHI before prompts leave the trust boundary, and sanitize outputs before downstream execution (`LLM05`).
- **Prevent Unbounded Consumption (`LLM10`)**: Enforce per-tenant token budgets, request rate limits, max context length, and Kubernetes `ResourceQuota` on `nvidia.com/gpu` resources.

### E. Continuous AI Red-Teaming & Auditability
- Run automated adversarial testing in CI/CD before model promotion using **NVIDIA `garak`** or **Microsoft `PyRIT`**.
- Log prompt/response metadata, model version/digest, tool invocations, and guardrail triggers to your SIEM (with PII redacted/tokenized for GDPR compliance) to satisfy **EU AI Act Art. 12** and **ISO/IEC 42001**.
