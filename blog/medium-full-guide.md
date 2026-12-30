# From Default Cluster to Federal-Grade: A Practical Field Guide to Kubernetes & AI Security Standards

*Decoding FIPS 140-3, Post-Quantum Crypto (ML-KEM/CNSA 2.0), DISA STIG, CIS, NSA/CISA, MITRE ATT&CK/ATLAS, FISMA/FedRAMP, GDPR, CRS, ISO 27001/42001, and the EU AI Act — plus the quick wins and tools that get you 80% of the way there in two weeks.*

---

If you have ever been asked to make a Kubernetes platform "ready for federal, financial, healthcare, or regulated enterprise customers," you have probably hit the same wall: **an overwhelming alphabet soup of standards**.

FIPS 140-3. Post-Quantum Cryptography (**FIPS 203 ML-KEM, FIPS 204 ML-DSA, NSA CNSA 2.0**). DISA STIG. CIS Benchmarks. NSA/CISA. MITRE ATT&CK. NIST 800-53, CSF 2.0, 800-190, 800-207. **FISMA & FedRAMP (Rev 5 & 20x)**. DoD IL4/IL5. Common Criteria. GDPR. OECD CRS. PCI-DSS. HIPAA. SOX & NERC CIP. SOC 2. ISO 27001. EU DORA & CRA. And now, for AI workloads: **ISO 42001, NIST AI RMF, MITRE ATLAS, OWASP LLM Top 10, and the EU AI Act**.

The secret nobody tells you up front? **You don't build 20 different security architectures.** Almost every global regulation maps back to one strong, layered engineering baseline.

I built an open-source reference repository — **[k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)** — with **15 deep-dive guides**, a one-page TL;DR platform checklist, a custom **Go 1.24 FIPS & Post-Quantum (`ML-KEM` / `X25519MLKEM768`) inspector CLI**, **8 runnable labs**, and production RHEL/Ubuntu/kubeadm/Cluster API blueprints. Here is the high-level essence you can take away in five minutes.

---

## 1. How the Compliance Alphabet Soup Actually Stacks

Stop treating every standard as an unrelated checklist. Organize them into four clean buckets:

- **Regulations & Certifications (The "Why")**: *FISMA, FedRAMP (Rev 5 & 20x), DoD IL2–IL6, CMMC, Common Criteria, GDPR, OECD CRS/FATCA, PCI-DSS, HIPAA, SOX/NYDFS, NERC CIP, FDA 21 CFR Part 11, SOC 2, ISO 27001/42001, EU DORA, CRA, EU AI Act.* These define legal outcomes, Authorization Boundaries, data residency, breach SLAs (72h GDPR, 24h CRA/NIS2, 1h federal major incidents), and audit evidence.
- **Control Catalogs (The "What")**: *NIST SP 800-53 Rev 5, NIST CSF 2.0, NIST AI RMF (AI 100-1 / 600-1), CISA ZTMM v2.0, CSA CCM & AICM.* These translate legal mandates into structured control families (`AC`, `AU`, `CM`, `SC`, `SI`).
- **Technical Hardening & Crypto Standards (The "How")**: *FIPS 140-3 CMVP, Post-Quantum FIPS 203/204/205 & CNSA 2.0, DISA STIG, CIS Benchmarks, NSA/CISA Hardening Guide, SLSA, CISA KEV/EPSS, NIST SP 800-207 Zero Trust.* These tell engineers the exact OS flags, crypto modules, TLS ciphers, and admission policies to configure.
- **Threat Frameworks (The "Reality Check")**: *MITRE ATT&CK (Kubernetes), MITRE ATLAS (AI/ML), OWASP K8s & LLM/Agentic Top 10.* These test whether your controls actually break real attacker chains.

**Key insight:** Build *one* strong technical foundation (FIPS + STIG/CIS + Zero Trust + Supply Chain + ConMon) and you satisfy **70–85% of the technical controls across every single certification above**.

---

## 2. The 10-Layer Mental Model (Where Each Standard Applies)

Hardening Pods while leaving `etcd` unencrypted or the host OS non-FIPS fails both attackers and auditors. Security must be applied across all 10 layers:

1. **Hardware & Boot (L0)**: UEFI Secure Boot, TPM 2.0, LUKS disk encryption — and for sensitive AI models, Confidential VMs/GPUs (AMD SEV-SNP, Intel TDX, NVIDIA Confidential Computing).
2. **Host Linux OS (L1)**: Kernel FIPS mode (`fips=1`), OpenSSL 3 FIPS provider, DISA STIG / CIS via OpenSCAP or Ubuntu `usg`, SELinux/AppArmor enforcing, `auditd`, immutable golden node images.
3. **Container Runtime (L2)**: FIPS-compiled `containerd`/`CRI-O`, `seccomp: RuntimeDefault`, User Namespaces, and `gVisor`/`Kata Containers` for untrusted multi-tenant or code-executing AI agents.
4. **Control Plane & `etcd` (L3)**: FIPS-built K8s binaries, `--anonymous-auth=false`, `--profiling=false`, FIPS TLS 1.2/1.3 ciphers, `etcd` encryption at rest (**KMS v2 + HSM**), and Kubernetes Audit Policy.
5. **Worker Nodes & `kubelet` (L4)**: Webhook authz, `readOnlyPort: 0`, `protectKernelDefaults: true`, automated TLS rotation, strict `0600` file permissions.
6. **Networking & Service Mesh (L5)**: Default-deny `NetworkPolicy` per namespace, block cloud IMDS (`169.254.169.254`), transparent CNI encryption (**IPSec AES-GCM** for FIPS — *not* WireGuard/ChaCha20!), and Zero Trust mTLS with SPIFFE/SPIRE.
7. **Admission Control & Runtime Detection (L6)**: Pod Security Admission (`enforce: restricted`), native CEL `ValidatingAdmissionPolicy`, Kyverno/Gatekeeper (including Cosign signature checks), and Falco/Tetragon mapped to MITRE ATT&CK.
8. **Supply Chain & AI Models (L7)**: Minimal Distroless/Chainguard/Iron Bank images pinned by `@sha256:`, SBOMs (`syft`), ML-BOMs, CVE gates (`trivy`), Cosign/Sigstore signing, and **SafeTensors** (banning untrusted Python Pickle `.pkl`/`.pt` weights).
9. **Applications & AI Workloads (L8)**: `runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` capabilities, `automountServiceAccountToken: false`, external secrets (Vault/ESO), app-level FIPS (Go 1.24 `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS, Java BCFIPS), GDPR crypto-shredding, and LLM prompt/PII guardrails.
10. **Observability & ConMon (L9)**: Off-cluster tamper-evident SIEM, continuous scanning (`trivy-operator`, `kubescape`), and OSCAL/STIG automated evidence.

---

## 3. Short-Term Quick Wins vs Long-Term Goals

Don't try to boil the ocean on Day 1. Sequence your roadmap:

### Phase 1 — Short-Term Quick Wins (Days 1–14: ~80% Risk Reduction)
- Run baseline scans (`kube-bench`, `kubescape`, `trivy`) to get instant visibility.
- Turn on Pod Security Admission in `warn`/`audit` mode first, then enforce `restricted` on compliant namespaces.
- Disable anonymous auth, clean up `cluster-admin` / wildcard RBAC, and enable Kubernetes Audit Logging.
- Harden app `securityContext` (`runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL`, `automountServiceAccountToken: false`), switch to Distroless images, and add `trivy` + `syft` + `gitleaks` to CI.
- Apply default-deny `NetworkPolicy` to sensitive namespaces.

### Phase 2 — Medium-Term Hardening (Weeks 3–12: SOC 2 / ISO / PCI / GDPR Ready)
- Encrypt `etcd` via **KMS v2**, enforce Policy-as-Code (`ValidatingAdmissionPolicy`/Kyverno) + Cosign verification.
- Bake immutable FIPS/STIG golden OS images (RHEL 9 / Ubuntu Pro + OpenSCAP/USG + Packer/Image Builder).
- Deploy **Falco/Tetragon** + **Trivy Operator** wired to an off-cluster SIEM, plus **Vault + External Secrets Operator** and **`cert-manager`**.

### Phase 3 — Long-Term High-Assurance & Quantum Readiness (Months 3–12+: FedRAMP High / DoD IL5 / Zero Trust / PQC)
- End-to-end **FIPS 140-3** across OS, K8s, service mesh, IPSec CNI, and polyglot app runtimes (Go, Python, Java, Node.js, .NET).
- **Post-Quantum Cryptography (PQC) Readiness**: Upgrade data at rest to **AES-256 / SHA-384+**, build a **CBOM (Cryptographic Bill of Materials)**, enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** to defeat "Harvest Now, Decrypt Later" attacks, and plan **ML-DSA / LMS** PKI & signing migration for **NSA CNSA 2.0 (2026–2033)** and **NIST IR 8547 (2030/2035)**.
- Full **NIST SP 800-207 Zero Trust** (SPIFFE/SPIRE, strict L7 mTLS, TPM 2.0/Secure Boot attestation).
- **SLSA Level 3+** hermetic builds, air-gapped private registries (Harbor + Zarf), Confidential GPUs / gVisor agent sandboxes, and automated **OSCAL / FedRAMP 20x / cATO** compliance.

---

## 4. The Essential "First 6" Tools to Learn Quickly

If you want maximum leverage fast, start with these open-source standards:
1. **`trivy`** — Container CVEs, K8s/IaC misconfigs, secrets, and RBAC auditing (pair with **CISA KEV + EPSS + VEX** for smart prioritization).
2. **`kubescape`** — Live cluster & YAML scoring against NSA/CISA, MITRE ATT&CK, and CIS.
3. **`kube-bench`** — CIS Kubernetes control-plane, etcd, and worker node verification.
4. **`syft` + `cosign`** — SPDX/CycloneDX SBOM generation and cryptographic image signing.
5. **PSA + Kyverno / CEL** — Blocking insecure pods and unsigned images at admission.
6. **Falco / Tetragon** — Real-time eBPF runtime threat detection and blocking.

*(For OS/federal/AI/PQC depth, add **OpenSCAP**, **Cilium**, **SPIRE**, **Vault**, **`modelscan`**, **`garak`**, **Lula**, and our Go 1.24 **`fips-inspector`** CLI.)*

---

## 5. Try It Hands-On in 5 Minutes

All **15 deep-dive guides** (including a **Managed vs Self-Managed K8s FIPS/STIG matrix** across EKS GovCloud, AKS Gov, GKE, OpenShift, RKE2, and CAPI), the one-page **TL;DR Platform Checklist**, **8 runnable labs** (Go 1.24 `GODEBUG=fips140=only` + **FIPS 203 `ML-KEM` / Hybrid PQ TLS 1.3**, OpenSSL 3 FIPS, hardened Kind cluster, CEL/Kyverno, Falco/Tetragon runtime, SBOM/Cosign, and AI Pickle-vs-SafeTensors), plus production RHEL 9 / Ubuntu Pro / `kubeadm` / Cluster API blueprints are open-sourced here:

👉 **GitHub Repository:** [https://github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)

Clone it and run `make doctor && make test-fips-runtime && make test-pqc && make lab-ai-demo && make scan-manifests` to see FIPS, Post-Quantum ML-KEM, AI model safety, and static K8s compliance checks working locally in under two minutes.
