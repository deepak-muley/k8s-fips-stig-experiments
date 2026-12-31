# From Default Cluster to Federal-Grade: A Practical Field Guide to Kubernetes & AI Security Standards

*Decoding FIPS 140-3, Post-Quantum Crypto (ML-KEM/CNSA 2.0), DISA STIG, CIS, NSA/CISA, MITRE ATT&CK/ATLAS, FISMA/FedRAMP, GDPR, CRS, ISO 27001/42001, and the EU AI Act — plus the quick wins and tools that get you 80% of the way there in two weeks.*

---

If you have ever been asked to make a Kubernetes platform "ready for federal, financial, healthcare, or regulated enterprise customers," you have probably hit the same wall: **an overwhelming alphabet soup of standards**.

FIPS 140-3. Post-Quantum Cryptography (**FIPS 203 ML-KEM, FIPS 204 ML-DSA, NSA CNSA 2.0**). DISA STIG. CIS Benchmarks. NSA/CISA. MITRE ATT&CK. NIST 800-53, CSF 2.0, 800-190, 800-207. **FISMA & FedRAMP (Rev 5 & 20x)**. DoD IL4/IL5. Common Criteria. GDPR. OECD CRS. PCI-DSS. HIPAA. SOX & NERC CIP. SOC 2. ISO 27001. EU DORA & CRA. And now, for AI workloads: **ISO 42001, NIST AI RMF, MITRE ATLAS, OWASP LLM Top 10, and the EU AI Act**.

The secret nobody tells you up front? **You don't build 20 different security architectures.** Almost every global regulation maps back to one strong, layered engineering baseline.

I built an open-source reference repository — **[k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)** — with **21 deep-dive guides**, a one-page TL;DR platform checklist, a custom **Go 1.24 FIPS & Post-Quantum (`ML-KEM` / `X25519MLKEM768`) inspector CLI**, **8 runnable labs**, and production RHEL/Ubuntu/kubeadm/Cluster API blueprints. Here is the high-level essence you can take away in five minutes.

---

## 1. How the Compliance Alphabet Soup Actually Stacks

Stop treating every standard as an unrelated checklist. Organize them into four clean buckets:

- **Regulations & Certifications (The "Why")**: *FISMA, [FedRAMP (Rev 5 & 20x)](https://www.fedramp.gov/20x/), DoD IL2–IL6, CMMC, [Common Criteria](https://www.commoncriteriaportal.org/), [GDPR](https://gdpr-info.eu/), [OECD CRS](https://www.oecd.org/en/topics/sub-issues/automatic-exchange-of-information.html)/FATCA, [PCI-DSS](https://www.pcisecuritystandards.org/), HIPAA, SOX/NYDFS, NERC CIP, FDA 21 CFR Part 11, SOC 2, ISO 27001/42001, EU DORA, [CRA](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act), and the [EU AI Act](https://artificialintelligenceact.eu/).* These define legal outcomes, Authorization Boundaries, data residency, breach SLAs (72h GDPR, 24h CRA/NIS2, 1h federal major incidents), and audit evidence.
- **Control Catalogs (The "What")**: *[NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [NIST CSF 2.0](https://www.nist.gov/cyberframework), [NIST SP 800-190](https://csrc.nist.gov/publications/detail/sp/800-190/final), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [CISA ZTMM v2.0](https://www.cisa.gov/zero-trust-maturity-model), and [CSA AI Safety](https://cloudsecurityalliance.org/research/working-groups/ai-safety).* These translate legal mandates into structured control families (`AC`, `AU`, `CM`, `SC`, `SI`).
- **Technical Hardening & Crypto Standards (The "How")**: *[FIPS 140-3 CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program), Post-Quantum [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) & [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/), [DISA STIG](https://public.cyber.mil/stigs/), [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), [NSA/CISA Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF), [SLSA](https://slsa.dev/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)/EPSS, and [NIST SP 800-207 Zero Trust](https://csrc.nist.gov/publications/detail/sp/800-207/final).* These tell engineers the exact OS flags, crypto modules, TLS ciphers, and admission policies to configure.
- **Threat Frameworks (The "Reality Check")**: *[MITRE ATT&CK Containers](https://attack.mitre.org/matrices/enterprise/containers/), [MITRE ATLAS (AI/ML)](https://atlas.mitre.org/), [OWASP K8s Top 10](https://owasp.org/www-project-kubernetes-top-ten/) & [OWASP LLM/Agentic Top 10](https://genai.owasp.org/).* These test whether your controls actually break real attacker chains.

**Key insight:** Build *one* strong technical foundation (FIPS + STIG/CIS + Zero Trust + Supply Chain + ConMon) and you satisfy **70–85% of the technical controls across every single certification above**.

---

## 2. The 10-Layer Mental Model — How Teams Achieve & Verify Each

Hardening Pods while leaving `etcd` unencrypted or the host OS non-FIPS fails both attackers and auditors. Security must be applied across all 10 layers — here is **what changes**, **how teams normally achieve it in production**, and **how to verify it using existing OSS CLIs**:

1. **Hardware & Boot (L0)**: UEFI Secure Boot, TPM 2.0, LUKS/KMS disk encryption — and Confidential VMs/GPUs (AMD SEV-SNP, Intel TDX, NVIDIA Confidential Computing) for sensitive AI models.
   - *How it's achieved*: Cloud-managed KMS encrypted volumes + shielded/confidential VM instance types (or BIOS/UEFI + TPM + LUKS on bare metal via Terraform/CAPI machine templates).
   - *Verify (OSS CLI)*: `mokutil --sb-state`, `ls -l /dev/tpm*`, `lsblk -f | grep -i crypt`.
2. **Host Linux OS (L1)**: Kernel FIPS mode (`fips=1`), [OpenSSL 3 FIPS provider](https://docs.openssl.org/master/man7/fips_module/), DISA STIG / CIS via [OpenSCAP](https://www.open-scap.org/) ([RHEL 9 Hardening](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index)) or [Ubuntu Pro FIPS](https://documentation.ubuntu.com/security/compliance/fips/) + [Canonical USG](https://documentation.ubuntu.com/security/compliance/usg/), SELinux/AppArmor enforcing, `auditd`, immutable golden node images.
   - *How it's achieved*: Bake immutable golden AMIs/VM images in CI with **Packer / Kubernetes Image Builder** running `fips-mode-setup --enable` (RHEL 9) or `pro enable fips-updates && pro enable usg` (Ubuntu Pro) plus a **Kubernetes-tailored OpenSCAP/USG profile** — **never SSH-patch live nodes** *(autoscaling creates drift from unhardened base images, live FIPS reboots/STIG fixes can brick nodes, and SSH weakens `CM-3` auditability & rollbacks)*.
   - *Verify (OSS CLI)*: `cat /proc/sys/crypto/fips_enabled` (`1`), `openssl list -providers` (`fips`), `getenforce`/`aa-status`, `oscap xccdf eval --profile ...` or `sudo usg audit --tailoring-file k8s-stig.xml`.
3. **Container Runtime (L2)**: FIPS-compiled `containerd`/`CRI-O` *(Go binaries use their own TLS/crypto, not host OpenSSL)*, `SystemdCgroup = true` *(avoids dual cgroup managers conflicting with `systemd`)*, `seccomp: RuntimeDefault` *(blocks ~40+ dangerous kernel syscalls used in container escapes)*, CRI socket `0660 root:root` *(stops non-root users/pods from controlling the runtime to get host root)*, User Namespaces, and `gVisor`/`Kata Containers` for untrusted multi-tenant or code-executing AI agents.
   - *How it's achieved*: Ship vendor FIPS `containerd`/`CRI-O` packages inside the golden image with a hardened `/etc/containerd/config.toml` (`SystemdCgroup = true`, `[grpc] uid=0/gid=0`), enable `seccompDefault: true` on `kubelet`, and deploy `gVisor`/`Kata` `RuntimeClass` nodes for untrusted workloads.
   - *Verify (OSS CLI)*: `go version -m /usr/bin/containerd | grep -iE 'fips|boring'`, `stat -c "%a %U:%G" /run/containerd/containerd.sock`, `kubectl get runtimeclasses`.
4. **Control Plane & `etcd` (L3)**: FIPS-built K8s binaries, `--anonymous-auth=false`, `--profiling=false`, FIPS TLS 1.2/1.3 ciphers, [`etcd` encryption at rest (KMS v2 + HSM)](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/), and [Kubernetes Audit Policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/).
   - *How it's achieved*: Use a FIPS-capable cloud/distro (**EKS GovCloud, AKS Gov, OpenShift FIPS, RKE2**) or **Cluster API / `kubeadm`** templates with FIPS-built K8s/etcd images, `--encryption-provider-config` (KMS v2), and explicit `AuditPolicy` + TLS flags.
   - *Verify (OSS CLI)*: `kube-bench run --targets master,etcd`, `kubescape scan framework nsa`, `testssl.sh https://<apiserver>:6443`, `kubectl auth can-i --as=system:anonymous get pods` (must be `no`).
5. **Worker Nodes & `kubelet` (L4)**: Webhook authz, `readOnlyPort: 0` *(closes unauthenticated port `10255` that exposes node pod metadata)*, `protectKernelDefaults: true` *(refuses to start if node kernel `sysctl` hardening drifts)*, automated TLS rotation, strict `0600` file permissions.
   - *How it's achieved*: Baked via `KubeletConfiguration` in CAPI `KubeadmConfigTemplate` / EKS/AKS/RKE2 node config and enforced by golden-image file permissions.
   - *Verify (OSS CLI)*: `kube-bench run --targets node`, `curl -sk https://<node-ip>:10250/pods` (must return `401 Unauthorized`).
6. **Networking & Service Mesh (L5)**: Default-deny [`NetworkPolicy`](https://kubernetes.io/docs/concepts/services-networking/network-policies/) per namespace *(by default K8s is a flat network where any compromised pod can reach every DB/service across namespaces & exfiltrate to the internet; default-deny flips it to explicit allowlists)*, block cloud IMDS (`169.254.169.254` — *prevents SSRF theft of cloud node IAM credentials*), transparent CNI encryption ([Cilium IPSec AES-GCM](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/) for FIPS — *not* WireGuard/ChaCha20!), and Zero Trust mTLS with [SPIFFE/SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/).
   - *How it's achieved*: Install **Cilium** (with `--set encryption.type=ipsec`) or **Calico**, apply GitOps default-deny `NetworkPolicy` templates per namespace, automate TLS via **`cert-manager`**, and layer **Istio FIPS / Cilium + SPIRE** for L7 mTLS.
   - *Verify (OSS CLI)*: `kubectl get networkpolicies -A`, `cilium status --verbose` (check IPSec), `hubble observe --verdict DROPPED`, `testssl.sh https://<ingress>:443`.
7. **Admission Control & Runtime Detection (L6)**: [Pod Security Admission (`enforce: restricted`)](https://kubernetes.io/docs/concepts/security/pod-security-admission/), native CEL [`ValidatingAdmissionPolicy`](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/), [Kyverno](https://kyverno.io/docs/)/Gatekeeper (including [Cosign](https://docs.sigstore.dev/) signature checks), and [Falco](https://falco.org/docs/)/[Tetragon](https://tetragon.io/docs/) mapped to MITRE ATT&CK.
   - *How it's achieved*: Label namespaces for PSA (`warn` -> `enforce`), deploy CEL `ValidatingAdmissionPolicy` + Kyverno `ClusterPolicy` via GitOps, and run **Falco** or **Tetragon** DaemonSets with MITRE ATT&CK rules.
   - *Verify (OSS CLI)*: `kubectl get ns --show-labels | grep pod-security`, `kubectl get validatingadmissionpolicies,clusterpolicies`, `tetra getevents -o compact` (or `kubectl logs -n falco -l app.kubernetes.io/name=falco`).
8. **Supply Chain & AI Models (L7)**: Minimal Distroless/Chainguard/Iron Bank images pinned by `@sha256:`, SBOMs (`syft`), ML-BOMs, CVE gates ([Trivy](https://trivy.dev/)), Cosign/Sigstore signing, and **[SafeTensors](https://huggingface.co/docs/safetensors/index)** (banning untrusted Python Pickle `.pkl`/`.pt` weights).
   - *How it's achieved*: Standardized CI pipeline (GitHub Actions/GitLab/Tekton) using multi-stage Distroless/UBI builds, generating SBOMs (`syft`), gating CVEs (`trivy`), signing digests (`cosign`), and mirroring into a private **Harbor** registry.
   - *Verify (OSS CLI)*: `trivy image --severity HIGH,CRITICAL <img@sha256:...>`, `syft <img@sha256:...> -o spdx-json`, `cosign verify <img@sha256:...>`, `gitleaks detect`, `modelscan -p ./models/`.
9. **Applications & AI Workloads (L8)**: `runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` capabilities, `automountServiceAccountToken: false`, external secrets (Vault/ESO), app-level FIPS ([Go 1.24 native FIPS 140-3](https://go.dev/doc/security/fips140) `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS, Java BCFIPS), Post-Quantum Hybrid TLS (`X25519MLKEM768`), GDPR crypto-shredding, and LLM prompt/PII guardrails.
   - *How it's achieved*: Bake hardened `securityContext` into shared Helm/Kustomize templates, inject secrets via **Vault + External Secrets Operator**, compile/run apps against FIPS crypto modules, and route LLM calls through guardrail proxies.
   - *Verify (OSS CLI)*: `trivy config --severity HIGH,CRITICAL ./manifests/`, `kubescape scan framework nsa ./manifests/`, `go version -m ./app` + `GODEBUG=fips140=only ./app`, `openssl s_client -connect host:443 -groups X25519MLKEM768`, `garak` (LLM red-teaming).
10. **Observability & ConMon (L9)**: Off-cluster tamper-evident SIEM, continuous scanning (`trivy-operator`, [Kubescape](https://kubescape.io/docs/)), and [MITRE SAF](https://saf.mitre.org/) / OSCAL automated evidence.
    - *How it's achieved*: Run Fluent Bit / OpenTelemetry Collector shipping K8s audit, `auditd`, and Falco logs to an immutable SIEM inside the Authorization Boundary, plus **Trivy Operator** and **Lula / MITRE SAF** for continuous compliance reporting.
    - *Verify (OSS CLI)*: `kubectl get vulnerabilityreports,configauditreports -A`, `trivy k8s --report summary cluster`, `lula validate -f oscal-component.yaml`, `cinc-auditor exec ...`.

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

### Can a Vendor Do All of This for You?

Not entirely. No platform reviewed ships this whole checklist enabled by default. Vendors cover most of the OS, runtime, and control-plane layers. Higher up, controls are usually opt-in, paid add-ons, or previews, and application security and authorization remain yours.

- **[Google Distributed Cloud air-gapped](https://docs.cloud.google.com/distributed-cloud/hosted/docs/latest/gdcag/security)** has the most complete defaults, delivered as a turnkey private cloud.
- **[Red Hat OpenShift](https://www.redhat.com/en/blog/announcing-red-hat-openshift-5)** offers the broadest self-managed catalog, with some pieces in extra subscriptions.
- **[RKE2](https://docs.rke2.io/security/hardening_guide)** gives a hardened core that pairs well with **[UDS Core](https://docs.defenseunicorns.com/core/main/concepts/platform/security/)**.
- **EKS, AKS, and GKE** let you inherit cloud authorizations, and you assemble the rest from their services.

For most teams the best route is a supported platform plus an independently verified hardening layer. Define your target, pilot the full control set, codify the baseline, close the gaps, and keep validating. The repo has pros, cons, and a path for each vendor, plus links to where each one publishes security advisories and CVE fixes, how quickly they commit to fixing them, and how to automate daily monitoring.

---

## 4. The Essential "First 6" Tools to Learn Quickly

If you want maximum leverage fast, start with these open-source standards:
1. **[`trivy`](https://trivy.dev/)** — Container CVEs, K8s/IaC misconfigs, secrets, and RBAC auditing (pair with **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) + EPSS + VEX** for smart prioritization).
2. **[`kubescape`](https://kubescape.io/docs/)** — Live cluster & YAML scoring against NSA/CISA, MITRE ATT&CK, and CIS.
3. **[`kube-bench`](https://github.com/aquasecurity/kube-bench)** — CIS Kubernetes control-plane, etcd, and worker node verification.
4. **`syft` + [`cosign`](https://docs.sigstore.dev/)** — SPDX/CycloneDX SBOM generation and cryptographic image signing.
5. **PSA + [Kyverno](https://kyverno.io/docs/) / CEL** — Blocking insecure pods and unsigned images at admission.
6. **[Falco](https://falco.org/docs/) / [Tetragon](https://tetragon.io/docs/)** — Real-time eBPF runtime threat detection and blocking.

*(For OS/federal/AI/PQC/offensive depth, add **[OpenSCAP](https://www.open-scap.org/) / [Ubuntu USG](https://documentation.ubuntu.com/security/compliance/usg/)**, **[Cilium](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/)**, **[SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/)**, **Vault**, **`modelscan`**, **`garak`**, **Lula**, continuous offensive/AI pentesting tools like **[OpenHack](https://github.com/openhackai/OpenHack)** / **[ARTEX](https://github.com/BaaRai/ARTEX)** / **[Nuclei](https://github.com/projectdiscovery/nuclei)** / **[Stratus Red Team](https://stratus-red-team.cloud/)** in authorized staging clusters, and our Go 1.24 **`fips-inspector`** CLI.)*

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

All **21 deep-dive guides** (including an official **Kubernetes Security Concepts** companion, a **Continuous Offensive Validation & AI Pentesting** guide covering OpenHack/ARTEX/Nuclei/Stratus Red Team, a **Managed vs Self-Managed K8s FIPS/STIG matrix** across EKS, AKS, GKE, GDC air-gapped, OpenShift, RKE2, NKP, VKS, and CAPI, and a **vendor pros/cons guide**), the one-page **TL;DR Platform Checklist**, **8 runnable labs** (Go 1.24 `GODEBUG=fips140=only` + **FIPS 203 `ML-KEM` / Hybrid PQ TLS 1.3**, OpenSSL 3 FIPS, hardened Kind cluster, CEL/Kyverno, Falco/Tetragon runtime, SBOM/Cosign, and AI Pickle-vs-SafeTensors), plus production RHEL 9 / Ubuntu Pro / `kubeadm` / Cluster API blueprints are open-sourced here:

👉 **GitHub Repository:** [https://github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)

Clone it and run `make doctor && make test-fips-runtime && make test-pqc && make lab-ai-demo && make scan-manifests` to see FIPS, Post-Quantum ML-KEM, AI model safety, and static K8s compliance checks working locally in under two minutes.
