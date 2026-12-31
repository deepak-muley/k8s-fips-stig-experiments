# TL;DR Kubernetes Platform & Application Security Checklist

A single-page operational checklist to assess any Kubernetes platform (control plane, OS, networking, supply chain, applications, and AI/GPU workloads) against federal and high-security standards (**FIPS 140-3, DISA STIG, CIS, NSA/CISA, NIST 800-53/190/207, MITRE ATT&CK/ATLAS, FedRAMP, GDPR, CRS, ISO 27001/42001, PCI-DSS, SOC 2, EU AI Act**).

**Priority Legend**
- **`[P0 Quick Win]`** — High risk reduction, low friction (Days 1–14). Do these first on every cluster.
- **`[P1 Hardening]`** — Systematic defense-in-depth (Weeks 3–12). Required for enterprise regulated workloads (SOC 2, ISO 27001, PCI-DSS, HIPAA, GDPR).
- **`[P2 Federal / High-Assurance]`** — End-to-end cryptographic, OS, Zero Trust, supply-chain, and AI governance rigor (Months 3–12+). Required for FedRAMP High, DoD IL4–IL6, Common Criteria, CNSA 2.0, EU AI Act High-Risk.

---

## Layer 0–1: Hardware, Boot & Linux Host OS

- [ ] `[P0]` Remove unused packages, compilers, and unnecessary root SSH access on worker/control-plane nodes.
- [ ] `[P1]` Run immutable, minimal, automated golden node images (RHEL 9, Ubuntu Pro, Bottlerocket, Flatcar, or Talos) built via Packer/Image Builder.
- [ ] `[P1]` Enforce MAC (`SELinux` enforcing on RHEL or `AppArmor` on Ubuntu), `auditd` immutable rules, and hardened `sysctl` kernel parameters.
- [ ] `[P1]` Encrypt node root volumes and persistent storage at rest (LUKS / KMS).
- [ ] `[P2]` Enable kernel FIPS mode (`fips=1` -> `/proc/sys/crypto/fips_enabled == 1`) and system crypto policy (`FIPS`).
- [ ] `[P2]` Apply and scan OS DISA STIG / CIS Level 1–2 via OpenSCAP (`oscap`) or Ubuntu Security Guide (`usg`).
- [ ] `[P2]` Enable UEFI Secure Boot, TPM 2.0 measured boot, and AIDE file integrity monitoring.

**Verify:**
```bash
bash tools/scripts/check-os-fips-stig.sh
# On RHEL 9: fips-mode-setup --check && oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig ...
```

---

## Layer 2: Container Runtime (`containerd` / `CRI-O`)

- [ ] `[P0]` Disable insecure/HTTP registries and enforce `systemd` cgroup driver.
- [ ] `[P1]` Enable default `seccomp` (`RuntimeDefault`) and restrict container capabilities.
- [ ] `[P1]` Restrict CRI socket permissions (`/run/containerd/containerd.sock` `0660 root:root`).
- [ ] `[P2]` Use FIPS-compiled `containerd`/`CRI-O`/`runc` binaries and enable Kubernetes User Namespaces for untrusted workloads.
- [ ] `[P2]` Isolate untrusted multi-tenant or code-executing AI agent workloads using `gVisor` or `Kata Containers` (`RuntimeClass`).

**Verify:**
```bash
./bin/fips-inspector binary /usr/bin/containerd
stat -c "%a %U:%G" /run/containerd/containerd.sock
```

---

## Layer 3: Kubernetes Control Plane & `etcd`

- [ ] `[P0]` Disable anonymous auth (`--anonymous-auth=false`), disable profiling (`--profiling=false`), and restrict API server exposure (private endpoint or strict firewall allowlist).
- [ ] `[P0]` Enable Kubernetes Audit Logging (`--audit-policy-file`, `--audit-log-maxage=30`) and ship logs off-cluster.
- [ ] `[P0]` Enforce RBAC least privilege; audit and remove unnecessary `cluster-admin`, wildcard (`*`) rules, and privilege-escalation verbs (`impersonate`, `bind`, `escalate`, `pods/exec`, `nodes/proxy`, `webhooks`, `CSR approval`). Connect humans through OIDC + MFA and keep the emergency kubeconfig as sealed break-glass only ([`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md)).
- [ ] `[P0]` Close API server bypass paths (firewall `etcd` `2379` strictly to API server, disable kubelet anonymous auth/`10255`, lock down `/etc/kubernetes/manifests` & CRI socket).
- [ ] `[P0]` Schedule encrypted `etcd` snapshots stored off-cluster, and record RTO/RPO ([`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md)).
- [ ] `[P1]` Enable `etcd` encryption at rest (`--encryption-provider-config`) using `aescbc`/`aesgcm` or **KMS v2** backed by an external KMS/HSM. Rotate KMS keys and document API-server behavior if KMS is unreachable.
- [ ] `[P1]` Enforce `NodeRestriction` and `AlwaysPullImages` (for multi-tenant clusters) admission plugins.
- [ ] `[P1]` Enforce TLS 1.2/1.3 minimum (`--tls-min-version=VersionTLS12`) and FIPS/NIST SP 800-52 Rev 2 approved cipher suites on API server, controller-manager, scheduler, and `etcd`.
- [ ] `[P1]` Restrict static pod manifest & PKI file permissions (`0600`/`0644 root:root` on `/etc/kubernetes/manifests/*` and `/etc/kubernetes/pki/*.key`).
- [ ] `[P2]` Run FIPS-validated builds of `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, and `etcd` (Go `GOFIPS140` / BoringCrypto) with short-lived auto-rotated PKI certificates.

**Verify:**
```bash
bash tools/scripts/check-k8s-compliance.sh
./bin/fips-inspector tls <apiserver-host>:6443
```

---

## Layer 4: Worker Nodes & `kubelet`

- [ ] `[P0]` Disable kubelet anonymous auth (`authentication.anonymous.enabled: false`), use `Webhook` authorization, and disable read-only port (`readOnlyPort: 0`).
- [ ] `[P1]` Enable `protectKernelDefaults: true`, `rotateCertificates: true`, and `serverTLSBootstrap: true`.
- [ ] `[P1]` Configure kubelet `tlsMinVersion: VersionTLS12` and FIPS-approved `tlsCipherSuites`.
- [ ] `[P2]` Verify kubelet binary FIPS compilation and host file permissions (`0600` on kubeconfig/keys).

**Verify:**
```bash
kube-bench run --targets node
```

---

## Layer 5: Networking, Ingress & Service Mesh

- [ ] `[P0]` Apply default-deny ingress & egress `NetworkPolicy` to every application namespace, then explicitly allow DNS and required service flows. If the cluster is dual-stack, write the same policies for IPv6.
- [ ] `[P0]` Enforce TLS 1.2/1.3 with automated certificate rotation (`cert-manager`) on all Ingress/Gateway endpoints.
- [ ] `[P1]` Enable transparent node-to-node encryption in your CNI (Cilium WireGuard/IPSec or Calico WireGuard/IPSec).
- [ ] `[P1]` Restrict egress traffic to external internet / cloud metadata service (`169.254.169.254`). Send required internet traffic through an egress gateway or FQDN allowlist.
- [ ] `[P2]` Implement NIST SP 800-207 Zero Trust mTLS & cryptographic workload identity (SPIFFE/SPIRE + FIPS-compiled Istio or Cilium mTLS) and IPSec FIPS mode for node-to-node traffic.

**Verify:**
```bash
kubectl get networkpolicies --all-namespaces
./bin/fips-inspector tls <ingress-host>:443
```

---

## Layer 6: Admission Control, Policy & Runtime Security

- [ ] `[P0]` Label all workload namespaces with Pod Security Admission (`pod-security.kubernetes.io/enforce: restricted`, `warn: restricted`, `audit: restricted`).
- [ ] `[P1]` Enforce Policy-as-Code using native K8s CEL `ValidatingAdmissionPolicy`, **Kyverno**, or **OPA Gatekeeper** (block `:latest`, block `hostPath`/`hostNetwork`/`privileged`, require resource limits, enforce approved registries). Set webhook `failurePolicy: Fail` and run at least two webhook replicas.
- [ ] `[P1]` Deploy runtime threat detection (**Falco** or **Tetragon**) mapped to MITRE ATT&CK and forward alerts to SIEM.
- [ ] `[P2]` Enforce admission-time cryptographic image signature verification (Kyverno + Cosign/Notary v2) and eBPF runtime blocking policies (Tetragon).

**Verify:**
```bash
kubectl get ns --show-labels | grep pod-security
kubescape scan framework nsa
kubescape scan framework mitre
```

---

## Layer 7: Software Supply Chain & Container Images

- [ ] `[P0]` Use minimal, non-root base images (Distroless, Chainguard, UBI Minimal, or DoD Iron Bank); pin images by `@sha256:` digest.
- [ ] `[P0]` Scan images and Kubernetes manifests in CI/CD with `trivy` and block `CRITICAL`/`HIGH` fixable CVEs and leaked secrets (`gitleaks`).
- [ ] `[P1]` Generate and archive SBOMs (SPDX or CycloneDX) for every image build (`syft`).
- [ ] `[P1]` Sign all container images and SBOM attestations (`cosign`) and verify before deployment.
- [ ] `[P2]` Achieve SLSA Level 3+ hermetic builds, maintain VEX/POA&M vulnerability tracking, and mirror all artifacts into an air-gapped private registry (Harbor/Zarf).

**Verify:**
```bash
bash tools/scripts/check-supply-chain.sh <image-ref>
```

---

## Layer 8: Applications, Workloads & Secrets

- [ ] `[P0]` Set hardened `securityContext` on every container: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`.
- [ ] `[P0]` Set `automountServiceAccountToken: false` on pods that do not call the Kubernetes API, remove legacy static SA token Secrets, and use bound short-lived projected tokens (`TokenRequest`).
- [ ] `[P0]` Never bake secrets into images, Git, or plain ConfigMaps; mount Secrets as read-only `tmpfs` volumes (not env vars), and set CPU/memory `requests`, `limits`, and per-namespace `ResourceQuota`/`LimitRange`.
- [ ] `[P1]` Manage secrets via external secret manager (Vault / OpenBao / Cloud KMS + External Secrets Operator) with short-lived dynamic credentials. Federate pods to cloud IAM (IRSA, EKS Pod Identity, Azure/GKE Workload Identity) instead of static cloud keys.
- [ ] `[P1]` Encrypt PersistentVolumes, restrict CSI snapshot RBAC, and back up volume data with Velero or the CSI snapshot path ([`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md)).
- [ ] `[P1]` Restrict `pods/ephemeralcontainers` and `kubectl debug` in production.
- [ ] `[P2]` Compile/run applications with FIPS 140-3 crypto modules (Go `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS provider, Java BCFIPS) and design data stores for GDPR/CRS retention, pseudonymization, and Right to Erasure.

**Verify:**
```bash
trivy config --severity HIGH,CRITICAL <manifests-dir>
GODEBUG=fips140=only ./bin/fips-inspector-fips runtime
```

---

## Layer 9: Observability, Audit, Recovery & Continuous Compliance (ConMon)

- [ ] `[P0]` Centralize K8s audit logs, control-plane logs, and workload logs in an off-cluster tamper-evident store.
- [ ] `[P0]` Store cluster config, RBAC, and policies in Git; production changes go through review. Name an incident commander and a break-glass path ([`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md)).
- [ ] `[P1]` Run continuous in-cluster compliance & CVE scanning (`trivy-operator`, `kubescape` operator, scheduled `kube-bench`). See [`docs/20-daily-vulnerability-monitoring-and-automation.md`](docs/20-daily-vulnerability-monitoring-and-automation.md) for daily sources and automation.
- [ ] `[P1]` Define incident response SLAs (72h GDPR breach notification, 24h EU CRA/NIS2/DORA reporting, FedRAMP ConMon monthly scans) and keep a written IR runbook: contain, preserve evidence, rotate credentials, rebuild from golden images, notify.
- [ ] `[P1]` Back up PersistentVolumes, keep an immutable copy, and restore etcd + a sample volume at least quarterly. Keep backup delete rights on a separate MFA identity ([`docs/23-ransomware-protection-and-recovery.md`](docs/23-ransomware-protection-and-recovery.md)).
- [ ] `[P1]` Alert on mass namespace/PVC/snapshot deletes, backup-bucket policy changes, and KMS key disable/deletion. After ransomware, rebuild on clean nodes and restore only from verified pre-compromise backups.
- [ ] `[P1]` Require just-in-time cluster-admin, session recording for `exec`, and quarterly RBAC recertification. Harden the management cluster to the same bar as workload clusters.
- [ ] `[P2]` Automate evidence collection as OSCAL / MITRE SAF checklists (Lula, CINC Auditor) and run periodic MITRE ATT&CK purple-team / offensive validation exercises (Stratus Red Team, Nuclei, OWASP ZAP, or scoped AI pentesting like OpenHack/ARTEX using an in-boundary LLM endpoint for regulated systems).
- [ ] `[P2]` Keep backups, restore-drill evidence, IR records, and the SIEM inside the authorization boundary, with immutable or air-gapped copies.

---

## AI / ML, LLM & Agentic Workloads on Kubernetes (2025–2026 Standards)

- [ ] `[P0]` Never load untrusted Python Pickle (`.pkl`/`.pt`) model weights; enforce **SafeTensors** or scan model artifacts with `modelscan`.
- [ ] `[P0]` Apply strict egress `NetworkPolicy` and least-privilege credentials to LLM/agent pods and RAG vector databases (OWASP LLM06 Excessive Agency, LLM02 Sensitive Info Disclosure).
- [ ] `[P1]` Generate an **AI-BOM / ML-BOM** (CycloneDX 1.6 / SPDX 3.0 AI), sign model artifacts (Sigstore `model-signing`), and enforce prompt/output guardrails + PII redaction (Presidio / NeMo Guardrails).
- [ ] `[P1]` Enforce rate limits, token quotas, and GPU quotas at the inference gateway (OWASP LLM10 Unbounded Consumption) and isolate multi-tenant GPUs via NVIDIA MIG.
- [ ] `[P2]` Sandbox code-executing AI agents with `gVisor` or `Kata Containers`, evaluate **Confidential GPUs** (NVIDIA Confidential Computing + AMD SEV-SNP / Intel TDX) for sensitive weights/inference, and align governance with **NIST AI RMF (AI 100-1 / 600-1)**, **ISO/IEC 42001**, **MITRE ATLAS**, and the **EU AI Act**.

---

## Post-Quantum Cryptography (PQC & Crypto-Agility — Future-Proofing 2026–2035)

- [ ] `[P1]` Upgrade all symmetric encryption at rest (`etcd` KMS v2, LUKS, PVs, backups, IPSec CNI) from AES-128 to **AES-256** and hashes to **SHA-384/512** (already quantum-resistant against Grover's algorithm).
- [ ] `[P1]` Generate a **Cryptographic Bill of Materials (CBOM)** (CycloneDX 1.6 CBOM) inventorying every cert, cipher, KMS key, and crypto library across your clusters (OMB M-23-02).
- [ ] `[P1]` Automate 100% of certificate rotation (`cert-manager` + Vault + SPIRE) so algorithm changes require zero manual toil (crypto-agility).
- [ ] `[P1]` Enable **Hybrid Post-Quantum TLS 1.3** (`X25519MLKEM768` / `SecP256r1MLKEM768`) on Ingress/Gateway and Go 1.24+ services to block "Harvest Now, Decrypt Later" attacks, and test firewall/middlebox MTU handling for larger `ClientHello` packets.
- [ ] `[P2]` Track **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, and **SP 800-208 (LMS/XMSS)** adoption across OS (OpenSSL 3.5+), service mesh, PKI, and container/firmware signing to meet **NSA CNSA 2.0 (2026–2033)** and **NIST IR 8547 (2030/2035)** timelines.

**Verify:**
```bash
make test-pqc
./bin/fips-inspector pqc <ingress-or-apiserver-host>:443
```

---

## Next Steps

- New to the standards? Start with [`docs/00-standards-landscape.md`](docs/00-standards-landscape.md) and [`docs/08-certifications-and-regulations.md`](docs/08-certifications-and-regulations.md).
- Choosing a platform? See what vendors cover in [`docs/13-k8s-distros-and-cloud-fips-matrix.md`](docs/13-k8s-distros-and-cloud-fips-matrix.md) and compare pros, cons, and paths in [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](docs/17-vendor-pros-cons-and-secure-platform-path.md).
- Tracking a CVE? Find each vendor's advisories and fixed releases in [`docs/18-vendor-security-advisories-and-cve-tracking.md`](docs/18-vendor-security-advisories-and-cve-tracking.md) and compare fix policies and SLAs in [`docs/19-vendor-security-fix-policies-and-slas.md`](docs/19-vendor-security-fix-policies-and-slas.md).
- Want to execute step-by-step? Follow [`docs/09-security-roadmap-quick-wins-vs-long-term.md`](docs/09-security-roadmap-quick-wins-vs-long-term.md), [`docs/21-tier-by-tier-platform-playbook.md`](docs/21-tier-by-tier-platform-playbook.md), and [`docs/10-essential-tools-toolkit.md`](docs/10-essential-tools-toolkit.md).
- Need day-two operations? See [`docs/22-operate-recover-and-respond.md`](docs/22-operate-recover-and-respond.md) for backups, incident response, privileged access, GitOps, and management-cluster security.
- Preparing for ransomware? See [`docs/23-ransomware-protection-and-recovery.md`](docs/23-ransomware-protection-and-recovery.md) for before/after protection and recovery.
- Want hands-on proof right now? Run `make doctor && make test-fips-runtime && make scan-manifests`.
