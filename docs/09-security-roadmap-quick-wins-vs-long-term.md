# Security Maturity Roadmap: Short-Term Quick Wins vs Long-Term Goals

Trying to jump straight from a default Kubernetes cluster to FedRAMP High / DoD IL5 / Zero Trust on Day 1 leads to broken workloads, developer revolt, and stalled projects. Instead, sequence your security program into **three clear phases**, separating what the **Platform Team** owns from what **Application Teams** own.

If you are still choosing a platform, start with [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](17-vendor-pros-cons-and-secure-platform-path.md).

```mermaid
flowchart LR
    P1["Phase 1: Quick Wins (Days 1-14) - 80% Risk Reduction, Low Friction"] --> P2["Phase 2: Platform Hardening (Weeks 3-12) - Enterprise / SOC 2 / ISO / PCI Ready"]
    P2 --> P3["Phase 3: High-Assurance Maturity (Months 3-12+) - FedRAMP High / DoD IL5 / Zero Trust / AI Governance"]
```

---

## Phase 1: Short-Term Quick Wins (Days 1–14)

**Goal**: Eliminate the top 80% of real-world Kubernetes breach vectors immediately — **without breaking production apps or rebuilding OS images**.

### Platform Team Quick Wins
1. **Run Baseline Scans First (Zero Risk, Instant Visibility)**
   - Run `kube-bench` (CIS), `kubescape scan framework nsa`, `kubescape scan framework mitre`, and `trivy k8s` to establish a measurable score.
2. **Lock Down Control Plane & RBAC Basics**
   - Disable `--anonymous-auth=false` and `--profiling=false` on API server & kubelet; make API server private (or IP-allowlisted).
   - Audit and remove unnecessary `cluster-admin` bindings and `*` wildcard RBAC roles.
3. **Turn On Pod Security Admission (Safe Staged Rollout)**
   - Day 1: Label all namespaces with `warn: restricted` and `audit: restricted` (zero breakage; surfaces every non-compliant pod).
   - Day 7–14: Enforce `enforce: baseline` globally and `enforce: restricted` on all new/compliant namespaces.
4. **Enable Kubernetes Audit Logging**
   - Turn on `--audit-policy-file` and forward audit logs off-cluster so forensic evidence exists before an incident happens.
5. **Apply Default-Deny `NetworkPolicy` Starting with Sensitive Namespaces**
   - Enforce default-deny ingress + explicit allow rules (DNS + required services) and block cloud metadata IP `169.254.169.254`.
6. **Make Recovery and Break-Glass Real on Day One**
   - Schedule encrypted etcd snapshots off-cluster, store cluster config in Git, connect `kubectl` through OIDC + MFA, and name an incident commander ([`docs/22`](22-operate-recover-and-respond.md)).

### Application Team Quick Wins
1. **Harden Pod & Container `securityContext`**
   - Set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, and `automountServiceAccountToken: false`.
2. **Switch to Minimal Base Images & Pin Digests**
   - Move from `ubuntu:latest` / `node:latest` to multi-stage **Distroless**, **Chainguard**, or **UBI Minimal** images pinned by `@sha256:` digest.
3. **Add CI Security Gates (Takes < 1 Hour)**
   - Add `trivy image`, `trivy config`, `gitleaks`, and `syft` SBOM generation to GitHub Actions / GitLab CI.
4. **Stop Hardcoding Secrets & Set Resource Limits**
   - Remove secrets from Git/ConfigMaps; add CPU/memory `requests` and `limits` to prevent DoS/cryptojacking.
5. **AI App Quick Wins**
   - Switch model weights from Python Pickle (`.pkl`/`.pt`) to **SafeTensors**, scan models with `modelscan`, and lock down egress from LLM/RAG pods.

---

## Phase 2: Medium-Term Platform Hardening (Weeks 3–12)

**Goal**: Achieve repeatable, automated defense-in-depth suitable for **SOC 2 Type II, ISO 27001, PCI-DSS v4.0, HIPAA, GDPR, and OECD CRS**.

### Platform Team Goals
1. **Encrypt `etcd` at Rest with KMS v2**
   - Configure `--encryption-provider-config` using Kubernetes **KMS v2** backed by AWS KMS / Azure Key Vault / GCP KMS / HashiCorp Vault HSM, and automate secret re-encryption.
2. **Policy-as-Code & Admission Signing Enforcement**
   - Deploy native K8s CEL `ValidatingAdmissionPolicy` + **Kyverno** (or OPA Gatekeeper) to enforce image registry allowlists, non-root, labels, and **Cosign cryptographic image signature verification**.
3. **Immutable, STIG/CIS-Hardened Golden Node Images**
   - Stop manually patching nodes. Build automated **RHEL 9 / Ubuntu Pro** golden AMIs/VM images via **Packer / Kubernetes Image Builder** with **OpenSCAP / USG DISA STIG** profiles, SELinux/AppArmor enforcing, `auditd`, and `sysctl` tuning baked in.
4. **Roll Out FIPS Control Plane, Runtime & TLS Ciphers**
   - Adopt FIPS-compiled Kubernetes (`kube-apiserver`, `etcd`, `kubelet`), `containerd`, and Ingress/Gateway components enforcing TLS 1.2/1.3 + NIST SP 800-52 Rev 2 FIPS cipher suites.
5. **Deploy Runtime Threat Detection & Centralized SIEM**
   - Install **Falco** or **Tetragon** with MITRE ATT&CK rules; install **Trivy Operator** for continuous in-cluster CVE & config drift scanning; route all telemetry to an off-cluster SIEM.
6. **External Secrets Management & Automated PKI**
   - Deploy **HashiCorp Vault / OpenBao** + **External Secrets Operator (ESO)** and **`cert-manager`** for short-lived automated TLS rotation.
7. **Transparent Node-to-Node CNI Encryption**
   - Enable Cilium or Calico transparent encryption (use **IPSec AES-GCM** if targeting FIPS).
8. **Backups, IR Runbooks & Privileged-Access Operations**
   - Back up PVs, restore etcd + a sample volume quarterly, publish an IR runbook, require JIT cluster-admin, and harden the management cluster ([`docs/22`](22-operate-recover-and-respond.md)). Keep an immutable backup copy and a ransomware rebuild path ([`docs/23`](23-ransomware-protection-and-recovery.md)).

### Application Team Goals
1. **Sign All Images & Attach SBOMs in CI/CD**
   - Integrate **Cosign** signing + `syft` SBOM attestations on every release build.
2. **Dynamic Short-Lived Credentials**
   - Migrate apps from static DB/API passwords to Vault/OIDC/IRSA/Workload Identity dynamic credentials.
3. **Privacy-by-Design (GDPR / CRS / HIPAA)**
   - Implement structured log scrubbing (zero PII/tokens in stdout logs), per-tenant encryption keys for crypto-shredding, and regional data pinning.
4. **AI Workload Hardening**
   - Generate **ML-BOMs**, sign model weights (`model-signing`), enforce prompt/output guardrails & PII redaction (Presidio/NeMo Guardrails), and configure token/GPU rate limits at the inference gateway.

---

## Phase 3: Long-Term High-Assurance Maturity (Months 3–12+)

**Goal**: Reach federal, defense, financial critical infrastructure, and sovereign cloud gold standard (**FedRAMP High, DoD IL4–IL6, Common Criteria alignment, EU DORA/CRA/AI Act, ISO 42001, CNSA 2.0 readiness**).

### Platform Team Goals
1. **End-to-End FIPS 140-3 Boundary & CNSA 2.0 Planning**
   - Kernel FIPS (`fips=1`) + OpenSSL 3 FIPS + FIPS Kubernetes + FIPS Service Mesh (Envoy BoringSSL-FIPS) + FIPS IPSec CNI + CMVP certificate inventory. Begin crypto-agility testing for **CNSA 2.0** post-quantum TLS/signing (ML-KEM / ML-DSA).
2. **Full Zero Trust Architecture (NIST SP 800-207)**
   - Deploy **SPIFFE/SPIRE** cryptographic workload identities, strict L7 mTLS everywhere, hardware-backed node attestation (**TPM 2.0 + UEFI Secure Boot**), and egress proxy allowlisting.
3. **SLSA Level 3+ Hermetic Builds & Air-Gapped Operations**
   - Hermetic, reproducible CI builds with signed provenance; private air-gapped registry mirroring (**Harbor + Zarf / Hauler**) and Iron Bank-grade image pipelines.
4. **Sandboxed Execution & Confidential Computing**
   - Isolate high-risk/untrusted or code-executing AI agent workloads in **gVisor / Kata Containers**; deploy **Confidential GPUs / Confidential VMs** (AMD SEV-SNP, Intel TDX, NVIDIA Confidential Computing) for sensitive AI models/data.
5. **Continuous Compliance & cATO Automation**
   - Generate **OSCAL** compliance artifacts automatically (**Lula**, **CINC Auditor / MITRE SAF**), maintain automated POA&M tracking, and run quarterly **MITRE ATT&CK / ATLAS** red-team and **DORA** chaos/resilience exercises.
6. **In-Boundary Recovery & Incident Evidence**
   - Keep immutable or air-gapped backups, restore-drill evidence, and IR records inside the authorization boundary ([`docs/22`](22-operate-recover-and-respond.md)).

### Application Team Goals
1. **Application-Level FIPS 140-3 Enforcement**
   - Compile Go apps with `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, Java apps with BCFIPS, Python/C++ apps linked against OpenSSL 3 FIPS, and run automated crypto regression tests in CI.
2. **AI Governance & EU AI Act / ISO 42001 Alignment**
   - Maintain model cards, dataset lineage, continuous automated red-teaming (`garak` / `pyrit`), human-in-the-loop approval gates for high-risk agent actions, and tamper-evident inference audit trails.

---

## Effort vs Impact Summary Matrix

| Initiative | Phase | Effort | Risk Reduction | Primary Owner |
| :--- | :--- | :--- | :--- | :--- |
| Baseline scans (`kube-bench`, `kubescape`, `trivy`) | Phase 1 (Days 1–3) | Very Low | High (Visibility) | Platform |
| Hardened `securityContext` + `automountSA: false` + Distroless | Phase 1 (Days 1–14) | Low | Very High | App Teams |
| PSA (`warn` -> `enforce: restricted`) & RBAC cleanup | Phase 1 (Days 1–14) | Low | Very High | Platform |
| Audit logging + Default-deny `NetworkPolicy` | Phase 1 (Days 7–14) | Low–Med | High | Platform |
| etcd snapshots + GitOps + OIDC/MFA + named IR owner | Phase 1 (Days 7–14) | Low | High | Platform |
| PV backups, restore drills, JIT admin, IR runbook | Phase 2 (Weeks 4–12) | Medium | Very High | Platform |
| `etcd` KMS v2 + Kyverno/CEL + Cosign + External Secrets | Phase 2 (Weeks 3–8) | Medium | Very High | Platform + App |
| Immutable STIG/CIS Golden OS + Falco/Tetragon + SIEM | Phase 2 (Weeks 4–12) | Med–High | Very High | Platform |
| End-to-End FIPS 140-3 (OS + K8s + Mesh + Apps) | Phase 3 (Months 3–6) | High | High (Federal Req) | Platform + App |
| Zero Trust (SPIFFE/SPIRE + mTLS) + SLSA L3 + Air-Gap | Phase 3 (Months 4–9) | High | Very High | Platform |
| Confidential GPUs + OSCAL/cATO + ISO 42001 / EU AI Act | Phase 3 (Months 6–12+) | High | Strategic / Audit | Platform + AI + GRC |
