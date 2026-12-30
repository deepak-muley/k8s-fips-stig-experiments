# Lab 08: Hands-On AI / ML & Agentic AI Security on Kubernetes

Pairs [`docs/11-ai-ml-security-standards-and-k8s.md`](../../docs/11-ai-ml-security-standards-and-k8s.md) with runnable local security demonstrations covering **MITRE ATLAS**, **OWASP Top 10 for LLM & Agentic AI**, **NIST AI RMF**, **ISO/IEC 42001**, and the **EU AI Act**.

---

## Part 1: Why Untrusted Python Pickle Model Files Are Dangerous (`MITRE ATLAS AML.T0010` / `OWASP LLM03`)

Run our safe, self-contained educational script locally (requires only `python3` stdlib):
```bash
python3 labs/08-ai-ml-security/pickle-vs-safetensors-demo.py
```

What you will see:
1. A simulated untrusted `.pkl` checkpoint uses Python's `__reduce__` hook to **execute arbitrary code the instant `pickle.loads()` runs** (printing a benign educational warning instead of running anything harmful).
2. A **SafeTensors-style pure-data tensor header + binary payload** deserializes strictly as typed data — **arbitrary code execution is structurally impossible**.

---

## Part 2: Hardened Kubernetes Manifests for AI / LLM Agents & GPU Workloads

Inspect and scan all three production-style AI manifests in [`manifests/`](manifests/):
- [`manifests/hardened-ai-agent-pod.yaml`](manifests/hardened-ai-agent-pod.yaml) — Sandboxed AI agent Deployment using `runtimeClassName: gvisor` (mitigates `OWASP LLM06` Excessive Agency / code-execution breakout), non-root, read-only rootfs, `automountServiceAccountToken: false`, dropped `ALL` caps, and explicit resource limits.
- [`manifests/ai-egress-networkpolicy.yaml`](manifests/ai-egress-networkpolicy.yaml) — Default-deny egress blocking public internet/HuggingFace/cloud IMDS (`169.254.169.254`), permitting egress **only** to internal DNS, private OCI model registry (`Harbor`), and internal MCP Gateway.
- [`manifests/gpu-resource-quota.yaml`](manifests/gpu-resource-quota.yaml) — Enforces `requests.nvidia.com/gpu` quotas per namespace (mitigates `OWASP LLM10` Unbounded Consumption / GPU wallet DoS).

Verify zero `HIGH`/`CRITICAL` misconfigurations with Trivy:
```bash
trivy config --severity HIGH,CRITICAL labs/08-ai-ml-security/manifests/
```
