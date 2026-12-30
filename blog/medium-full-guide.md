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

- **Regulations & Certifications (The "Why")**: *FISMA, [FedRAMP (Rev 5 & 20x)](https://www.fedramp.gov/20x/), DoD IL2–IL6, CMMC, [Common Criteria](https://www.commoncriteriaportal.org/), [GDPR](https://gdpr-info.eu/), [OECD CRS](https://www.oecd.org/en/topics/sub-issues/automatic-exchange-of-information.html)/FATCA, [PCI-DSS](https://www.pcisecuritystandards.org/), HIPAA, SOX/NYDFS, NERC CIP, FDA 21 CFR Part 11, SOC 2, ISO 27001/42001, EU DORA, [CRA](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act), and the [EU AI Act](https://artificialintelligenceact.eu/).* These define legal outcomes, Authorization Boundaries, data residency, breach SLAs (72h GDPR, 24h CRA/NIS2, 1h federal major incidents), and audit evidence.
- **Control Catalogs (The "What")**: *[NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [NIST CSF 2.0](https://www.nist.gov/cyberframework), [NIST SP 800-190](https://csrc.nist.gov/publications/detail/sp/800-190/final), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [CISA ZTMM v2.0](https://www.cisa.gov/zero-trust-maturity-model), and [CSA AI Safety](https://cloudsecurityalliance.org/research/working-groups/ai-safety).* These translate legal mandates into structured control families (`AC`, `AU`, `CM`, `SC`, `SI`).
- **Technical Hardening & Crypto Standards (The "How")**: *[FIPS 140-3 CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program), Post-Quantum [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) & [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/), [DISA STIG](https://public.cyber.mil/stigs/), [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), [NSA/CISA Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF), [SLSA](https://slsa.dev/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)/EPSS, and [NIST SP 800-207 Zero Trust](https://csrc.nist.gov/publications/detail/sp/800-207/final).* These tell engineers the exact OS flags, crypto modules, TLS ciphers, and admission policies to configure.
- **Threat Frameworks (The "Reality Check")**: *[MITRE ATT&CK Containers](https://attack.mitre.org/matrices/enterprise/containers/), [MITRE ATLAS (AI/ML)](https://atlas.mitre.org/), [OWASP K8s Top 10](https://owasp.org/www-project-kubernetes-top-ten/) & [OWASP LLM/Agentic Top 10](https://genai.owasp.org/).* These test whether your controls actually break real attacker chains.

**Key insight:** Build *one* strong technical foundation (FIPS + STIG/CIS + Zero Trust + Supply Chain + ConMon) and you satisfy **70–85% of the technical controls across every single certification above**.

---

## 2. The 10-Layer Mental Model (Where Each Standard Applies)

Hardening Pods while leaving `etcd` unencrypted or the host OS non-FIPS fails both attackers and auditors. Security must be applied across all 10 layers:

1. **Hardware & Boot (L0)**: UEFI Secure Boot, TPM 2.0, LUKS disk encryption — and for sensitive AI models, Confidential VMs/GPUs (AMD SEV-SNP, Intel TDX, NVIDIA Confidential Computing).
2. **Host Linux OS (L1)**: Kernel FIPS mode (`fips=1`), [OpenSSL 3 FIPS provider](https://docs.openssl.org/master/man7/fips_module/), DISA STIG / CIS via [OpenSCAP](https://www.open-scap.org/) ([RHEL 9 Hardening](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index)) or [Ubuntu Pro FIPS](https://documentation.ubuntu.com/security/compliance/fips/) + [Canonical USG](https://documentation.ubuntu.com/security/compliance/usg/), SELinux/AppArmor enforcing, `auditd`, immutable golden node images.
3. **Container Runtime (L2)**: FIPS-compiled `containerd`/`CRI-O`, `seccomp: RuntimeDefault`, User Namespaces, and `gVisor`/`Kata Containers` for untrusted multi-tenant or code-executing AI agents.
4. **Control Plane & `etcd` (L3)**: FIPS-built K8s binaries, `--anonymous-auth=false`, `--profiling=false`, FIPS TLS 1.2/1.3 ciphers, `etcd` encryption at rest (**KMS v2 + HSM**), and [Kubernetes Audit Policy](https://kubernetes.io/docs/concepts/security/).
5. **Worker Nodes & `kubelet` (L4)**: Webhook authz, `readOnlyPort: 0`, `protectKernelDefaults: true`, automated TLS rotation, strict `0600` file permissions.
6. **Networking & Service Mesh (L5)**: Default-deny `NetworkPolicy` per namespace, block cloud IMDS (`169.254.169.254`), transparent CNI encryption ([Cilium IPSec AES-GCM](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/) for FIPS — *not* WireGuard/ChaCha20!), and Zero Trust mTLS with [SPIFFE/SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/).
7. **Admission Control & Runtime Detection (L6)**: Pod Security Admission (`enforce: restricted`), native CEL `ValidatingAdmissionPolicy`, [Kyverno](https://kyverno.io/docs/)/Gatekeeper (including [Cosign](https://docs.sigstore.dev/) signature checks), and [Falco](https://falco.org/docs/)/[Tetragon](https://tetragon.io/docs/) mapped to MITRE ATT&CK.
8. **Supply Chain & AI Models (L7)**: Minimal Distroless/Chainguard/Iron Bank images pinned by `@sha256:`, SBOMs (`syft`), ML-BOMs, CVE gates ([Trivy](https://trivy.dev/)), Cosign/Sigstore signing, and **[SafeTensors](https://huggingface.co/docs/safetensors/index)** (banning untrusted Python Pickle `.pkl`/`.pt` weights).
9. **Applications & AI Workloads (L8)**: `runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` capabilities, `automountServiceAccountToken: false`, external secrets (Vault/ESO), app-level FIPS ([Go 1.24 native FIPS 140-3](https://go.dev/doc/security/fips140) `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS, Java BCFIPS), GDPR crypto-shredding, and LLM prompt/PII guardrails.
10. **Observability & ConMon (L9)**: Off-cluster tamper-evident SIEM, continuous scanning (`trivy-operator`, [Kubescape](https://kubescape.io/docs/)), and [MITRE SAF](https://saf.mitre.org/) / OSCAL automated evidence.

---

## 3. Short-Term Quick Wins vs Long-Term Goals

Don't try to boil the ocean on Day 1. Sequence your roadmap:

### Phase 1 — Short-Term Quick Wins (Days 1–14: ~80% Risk Reduction)
- Run baseline scans ([`kube-bench`](https://github.com/aquasecurity/kube-bench), [`kubescape`](https://kubescape.io/docs/), [`trivy`](https://trivy.dev/)) to get instant visibility.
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
- **Post-Quantum Cryptography (PQC) Readiness**: Upgrade data at rest to **AES-256 / SHA-384+**, build a **[CBOM (CycloneDX Cryptographic Bill of Materials)](https://cyclonedx.org/capabilities/cbom/)**, enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** ([Go `crypto/mlkem`](https://pkg.go.dev/crypto/mlkem)) to defeat "Harvest Now, Decrypt Later" attacks, and plan **ML-DSA / LMS** PKI & signing migration for **NSA CNSA 2.0 (2026–2033)** and **[NIST IR 8547 (2030/2035)](https://csrc.nist.gov/pubs/ir/8547/ipd)**.
- Full **NIST SP 800-207 Zero Trust** (SPIFFE/SPIRE, strict L7 mTLS, TPM 2.0/Secure Boot attestation).
- **SLSA Level 3+** hermetic builds, air-gapped private registries (Harbor + Zarf), Confidential GPUs / gVisor agent sandboxes, and automated **OSCAL / [FedRAMP 20x](https://www.fedramp.gov/20x/) / cATO** compliance.

---

## 4. The Essential "First 6" Tools to Learn Quickly

If you want maximum leverage fast, start with these open-source standards:
1. **[`trivy`](https://trivy.dev/)** — Container CVEs, K8s/IaC misconfigs, secrets, and RBAC auditing (pair with **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) + EPSS + VEX** for smart prioritization).
2. **[`kubescape`](https://kubescape.io/docs/)** — Live cluster & YAML scoring against NSA/CISA, MITRE ATT&CK, and CIS.
3. **[`kube-bench`](https://github.com/aquasecurity/kube-bench)** — CIS Kubernetes control-plane, etcd, and worker node verification.
4. **`syft` + [`cosign`](https://docs.sigstore.dev/)** — SPDX/CycloneDX SBOM generation and cryptographic image signing.
5. **PSA + [Kyverno](https://kyverno.io/docs/) / CEL** — Blocking insecure pods and unsigned images at admission.
6. **[Falco](https://falco.org/docs/) / [Tetragon](https://tetragon.io/docs/)** — Real-time eBPF runtime threat detection and blocking.

*(For OS/federal/AI/PQC depth, add **[OpenSCAP](https://www.open-scap.org/) / [Ubuntu USG](https://documentation.ubuntu.com/security/compliance/usg/)**, **[Cilium](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/)**, **[SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/)**, **Vault**, **`modelscan`**, **`garak`**, **Lula**, and our Go 1.24 **`fips-inspector`** CLI.)*

---

## 5. Primary Sources, Engineering Blogs & Video Evidence

Want to verify every control or go straight to the primary sources? Start here:

### Official Public Docs & Standards
- **Cryptography, FIPS & Post-Quantum**: [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) · [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)) · [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) · [Go 1.24 Native FIPS 140-3 Docs](https://go.dev/doc/security/fips140) · [OpenSSL 3 FIPS Guide](https://docs.openssl.org/master/man7/fips_module/)
- **OS & Kubernetes Hardening**: [DISA Cyber Exchange STIGs](https://public.cyber.mil/stigs/) · [NSA/CISA Kubernetes Hardening Guide (PDF)](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF) · [Kubernetes Official Security Docs](https://kubernetes.io/docs/concepts/security/) · [RHEL 9 Security Hardening](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index) · [Ubuntu Pro FIPS](https://documentation.ubuntu.com/security/compliance/fips/) & [Canonical USG](https://documentation.ubuntu.com/security/compliance/usg/) · [OpenSCAP](https://www.open-scap.org/)
- **Federal, Zero Trust & AI Governance**: [FedRAMP](https://www.fedramp.gov/) & [FedRAMP 20x](https://www.fedramp.gov/20x/) · [NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST CSF 2.0](https://www.nist.gov/cyberframework) · [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [CISA ZTMM](https://www.cisa.gov/zero-trust-maturity-model) · [MITRE ATT&CK Containers](https://attack.mitre.org/matrices/enterprise/containers/) · [MITRE ATLAS](https://atlas.mitre.org/) · [OWASP GenAI / LLM Top 10](https://genai.owasp.org/)

### High-Signal Engineering Blogs
- [Go Official Blog — Native FIPS 140-3 in Go 1.24](https://go.dev/blog/fips140) & [Filippo Valsorda on Go FIPS & ML-KEM](https://words.filippo.io/)
- [Cloudflare Post-Quantum Cryptography Blog](https://blog.cloudflare.com/tag/post-quantum/) (real-world `X25519MLKEM768` TLS 1.3 deployment data)
- [Chainguard Academy](https://edu.chainguard.dev/) · [Red Hat Security Blog](https://www.redhat.com/en/blog/channel/security) · [Canonical Security Blog](https://canonical.com/blog/tag/security) · [Isovalent (Cilium/Tetragon) Blog](https://isovalent.com/blog/) · [Sysdig / Falco Blog](https://sysdig.com/blog/) · [Defense Unicorns Blog](https://www.defenseunicorns.com/blog)

### Video Channels & Conference Talks (YouTube)
- **[CNCF Official Channel (KubeCon & CloudNativeSecurityCon)](https://www.youtube.com/@cncf)** — Search for Kubernetes FIPS, SPIFFE/SPIRE Zero Trust, Kyverno/CEL, Tetragon eBPF, and AI/LLM K8s security talks.
- **[Isovalent YouTube](https://www.youtube.com/@isovalent)** — Deep-dive demos of Cilium IPSec encryption, Hubble observability, and Tetragon runtime enforcement.
- **[Red Hat](https://www.youtube.com/@RedHat)** & **[Canonical Ubuntu](https://www.youtube.com/@Ubuntu)** — RHEL 9 OpenSCAP, OpenShift Compliance Operator, Ubuntu Pro FIPS, and Canonical USG walkthroughs.
- **[NIST Official Channel](https://www.youtube.com/@NIST)** — Briefings on FIPS 140-3, Post-Quantum Cryptography (FIPS 203/204/205), Zero Trust, and NIST AI RMF.

---

## 6. Try It Hands-On in 5 Minutes

All **15 deep-dive guides** (including a **Managed vs Self-Managed K8s FIPS/STIG matrix** across EKS GovCloud, AKS Gov, GKE, OpenShift, RKE2, and CAPI), the one-page **TL;DR Platform Checklist**, **8 runnable labs** (Go 1.24 `GODEBUG=fips140=only` + **FIPS 203 `ML-KEM` / Hybrid PQ TLS 1.3**, OpenSSL 3 FIPS, hardened Kind cluster, CEL/Kyverno, Falco/Tetragon runtime, SBOM/Cosign, and AI Pickle-vs-SafeTensors), plus production RHEL 9 / Ubuntu Pro / `kubeadm` / Cluster API blueprints are open-sourced here:

👉 **GitHub Repository:** [https://github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)

Clone it and run `make doctor && make test-fips-runtime && make test-pqc && make lab-ai-demo && make scan-manifests` to see FIPS, Post-Quantum ML-KEM, AI model safety, and static K8s compliance checks working locally in under two minutes.
