# Tier-by-Tier Platform Implementation Playbook (Minimum -> Maximum)

[`docs/glossary.md`](glossary.md) groups 140+ security acronyms into **4 practical tiers** so you don't try to implement everything at once. This playbook gives the **general step-by-step actions a platform team takes to achieve each tier** — plus the **exit criteria (OSS CLI checks)** proving you are done before moving up to the next tier.

> **Related guides:** For timeline-based sequencing across Platform vs App teams, see [`docs/09-security-roadmap-quick-wins-vs-long-term.md`](09-security-roadmap-quick-wins-vs-long-term.md). For choosing a managed vs self-managed vendor first, see [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](17-vendor-pros-cons-and-secure-platform-path.md).

```mermaid
flowchart LR
    T1["Tier 1: Minimum Baseline (Every Prod Cluster)"] --> T2["Tier 2: Enterprise Regulated (SOC 2 / ISO / PCI / HIPAA / GDPR)"]
    T2 --> T3["Tier 3: Maximum High-Assurance (FedRAMP High / DoD IL5 / FIPS / PQC)"]
    T1 -.-> T4["Tier 4: Situational Add-Ons (AI/GPU, Windows, Sector/Region)"]
    T2 -.-> T4
    T3 -.-> T4
```

---

## Tier 1: Minimum Must-Haves (Every Production Kubernetes Platform)

**Target:** Startups, internal engineering platforms, and commercial SaaS. Eliminates **~80% of real-world Kubernetes breaches** without specialized federal licensing or heavy friction.

### General Steps the Platform Team Takes
1. **Establish a measurable baseline first.**
   - Run `kube-bench` (CIS), `kubescape scan framework nsa`, `kubescape scan framework mitre`, and `trivy k8s` before changing anything so you can prove progress.
2. **Lock down the control plane & close API server bypass paths.**
   - Make `kube-apiserver` private (or IP-allowlisted), disable `--anonymous-auth=false` and `--profiling=false`, enforce TLS 1.2/1.3, enable Kubernetes Audit Logging (`--audit-policy-file`), and encrypt `etcd` Secrets at rest (`KMS v2` or cloud-managed KMS) plus encrypted node disks (`LUKS`/cloud KMS).
   - Firewall `etcd` (`2379`) strictly to `kube-apiserver`, set kubelet `readOnlyPort: 0` + `Webhook` authz, and lock `/run/containerd/containerd.sock` to `0660 root:root` ([`docs/15`](15-k8s-official-security-concepts.md)).
3. **Replace static admin credentials with OIDC + least-privilege RBAC.**
   - Connect `kubectl` access to SSO/OIDC (never share `cluster-admin` kubeconfigs).
   - Audit and remove unnecessary `cluster-admin`, `*` wildcards, and escalation verbs (`impersonate`, `bind`, `escalate`, `pods/exec`, `nodes/proxy`).
4. **Enforce Pod Security Admission (PSA) & native CEL guardrails safely.**
   - Roll out namespace PSA labels in `warn`/`audit: restricted` mode first, fix breaking pods, then switch to `enforce: restricted` (`runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` caps, `seccompProfile: RuntimeDefault`).
   - Add native CEL `ValidatingAdmissionPolicy` blocking `:latest` tags, `hostPath`, and missing CPU/memory `limits` ([`labs/03`](../labs/03-policy-and-admission/README.md)).
   - Default workloads to `automountServiceAccountToken: false` and mount Secrets as `tmpfs` volumes instead of env vars.
5. **Turn off the "flat network" with default-deny `NetworkPolicy`.**
   - Use a policy-enforcing CNI (**Cilium** or **Calico**).
   - Apply default-deny ingress & egress `NetworkPolicy` to application namespaces, explicitly allowing DNS (`kube-dns:53`) and required app ports, and explicitly blocking cloud IMDS (`169.254.169.254/32`) ([`labs/04`](../labs/04-network-zero-trust/README.md)).
   - Automate Ingress TLS via `cert-manager`.
6. **Add basic supply-chain gates & daily CVE triage.**
   - Standardize CI on minimal Distroless/UBI images pinned by `@sha256:`, scanning with `trivy` + `gitleaks` and generating `syft` SBOMs (`SPDX`/`CycloneDX`).
   - Ship Kubernetes audit logs off-cluster to a central SIEM/log store and track **CISA KEV + EPSS** daily with clear EOL/upgrade SLAs ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)).

### Tier 1 Exit Criteria (How You Verify You're Done)
```bash
kube-bench run --targets master,node,etcd,policies
kubescape scan framework nsa && kubescape scan framework mitre
kubectl auth can-i --as=system:anonymous get pods          # Must be: no
kubectl get ns --show-labels | grep pod-security           # App namespaces enforce: restricted
kubectl get networkpolicies -A                             # Default-deny in every app namespace
trivy config --severity HIGH,CRITICAL ./manifests/         # 0 HIGH/CRITICAL findings
```

---

## Tier 2: Enterprise Regulated (SOC 2 Type II, ISO 27001, PCI-DSS v4.0, HIPAA, GDPR)

**Target:** Platforms selling to regulated enterprises, healthcare, payments, or EU customers. Builds **immutable automation, cryptographic provenance, Zero Trust identity, and runtime detection** on top of Tier 1.

### General Steps the Platform Team Takes
1. **Move to immutable, pre-hardened golden node images (zero SSH patching).**
   - Build RHEL 9 or Ubuntu Pro LTS node images in CI via **Packer / Kubernetes Image Builder** (and **Cluster API** / managed NodeGroups) with **SELinux / AppArmor** enforcing, `auditd`, **AIDE** file integrity monitoring, and **Kubernetes-tailored OpenSCAP (`oscap`) / Canonical USG (`usg`) CIS Level 1–2** baselines baked in ([`docs/04`](04-stig-cis-nsa-deep-dive.md), [`blueprints/`](../blueprints/)).
   - Enable Ubuntu Pro **ESM** (or RHEL EUS) so OS CVE SLAs never stall.
2. **Adopt Zero Trust networking & cryptographic workload identity.**
   - Enable transparent CNI node-to-node encryption (**Cilium** / **Calico**).
   - Deploy **SPIFFE/SPIRE** with **Istio** or **Cilium mTLS** so east-west service traffic uses short-lived cryptographic X.509 **SVIDs** instead of static secrets or IP trust ([`docs/06`](06-supply-chain-and-zero-trust.md)).
   - Enforce hard or segmented multi-tenancy (separate clusters or dedicated node pools for PCI-DSS **CDE** or GDPR regional residency).
3. **Eliminate static secrets with external secret managers.**
   - Deploy **HashiCorp Vault / OpenBao** or cloud Secrets Manager + **External Secrets Operator (ESO)** / Secrets Store CSI Driver with short-lived dynamic DB/cloud credentials.
4. **Enforce signed supply chain & VEX-backed vulnerability automation.**
   - Sign every container image, Helm chart, and SBOM in CI with **Cosign / Notation** (aiming for **SLSA Level 2+** / **NIST SSDF**) and mirror approved artifacts into an internal **Harbor** registry.
   - Enforce admission-time signature verification via **Kyverno** or **OPA Gatekeeper** ([`labs/03`](../labs/03-policy-and-admission/README.md), [`labs/05`](../labs/05-supply-chain-sbom-cosign/README.md)).
   - Automate daily advisory/SBOM rescanning across **NVD / OSV / GHSA / CSAF** feeds (`trivy-operator`, Dependency-Track) and publish **VEX** statements for non-exploitable CVEs ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)).
5. **Deploy eBPF runtime threat detection & continuous offensive testing.**
   - Install **Falco** or **Tetragon** DaemonSets mapped to MITRE ATT&CK and wire alerts into your off-cluster SIEM with defined incident SLAs (e.g., 72h GDPR notice) ([`labs/07`](../labs/07-runtime-falco-tetragon/README.md)).
   - Run scheduled **SAST/DAST** (`Nuclei`, `OWASP ZAP`, or scoped staging AI pentesting like **OpenHack/ARTEX**) and verify SIEM alerts fire ([`docs/16`](16-offensive-testing-and-ai-pentesting.md)).
6. **Add privacy-by-design & audit evidence pipelines.**
   - Scrub PII from stdout logs, use per-tenant encryption keys for GDPR Right to Erasure (crypto-shredding), and archive monthly scan/config/RBAC reports for SOC 2 / ISO 27001 / QSA auditors.

### Tier 2 Exit Criteria
```bash
# OS MAC + CIS/SCAP baseline verified on golden images
getenforce || sudo aa-status
oscap xccdf eval --tailoring-file k8s.xml ...   # Or: sudo usg audit --tailoring-file k8s.xml
# Signed supply chain + continuous cluster monitoring + runtime eBPF active
cosign verify <private-registry/app@sha256:...>
kubectl get clusterpolicies,vulnerabilityreports,configauditreports -A
kubectl -n falco get ds falco || kubectl -n kube-system get ds tetragon
```

---

## Tier 3: Maximum High-Assurance / Federal / Defense / Quantum-Ready (FedRAMP High, FISMA, DoD IL4–IL6, Air-Gapped)

**Target:** US Federal agencies, DoD contractors (CMMC / IL4–IL6), National Security Systems, sovereign clouds, and critical infrastructure. Adds **end-to-end CMVP-validated FIPS 140-3, DISA STIGs, hardware roots of trust, air-gap capability, continuous ATO automation, and Post-Quantum Cryptography (PQC)** on top of Tier 2.

### General Steps the Platform Team Takes
1. **Define your Authorization Boundary & choose a FIPS-validated foundation.**
   - Document every component inside the boundary (including CI/CD, registry, Vault/HSM, and off-cluster **SIEM** — nothing processing federal data/logs may leak outside the boundary!) ([`docs/07`](07-audit-and-ato-readiness.md)).
   - Select a FIPS-validated control plane & distro (**EKS GovCloud, AKS Gov, OpenShift FIPS, RKE2, UDS Core**, or **CAPI** with FIPS-compiled binaries — [`docs/13`](13-k8s-distros-and-cloud-fips-matrix.md), [`docs/17`](17-vendor-pros-cons-and-secure-platform-path.md)).
2. **Enforce hardware root of trust & OS FIPS 140-3 + DISA STIG.**
   - Enable **UEFI Secure Boot**, **TPM 2.0** measured boot, and FIPS-cipher **LUKS** disk encryption; back KMS/PKI root keys with a **FIPS 140-3 Level 2/3 HSM**.
   - Bake **RHEL 9 FIPS** or **Ubuntu Pro `fips-updates`** golden images (`fips=1` -> `/proc/sys/crypto/fips_enabled == 1`) hardened against **DISA STIG** (zero unresolved **CAT I** findings) with explicit Kubernetes tailoring XML exceptions cross-referenced in your **SSP** ([`docs/03`](03-fips-deep-dive.md), [`docs/04`](04-stig-cis-nsa-deep-dive.md)).
3. **Close the entire FIPS 140-3 cryptographic boundary (every layer!).**
   - Verify **every** binary handling TLS/crypto is built with a CMVP-validated module (`kube-apiserver`, `etcd`, `kubelet`, `containerd`, Ingress/Envoy/Istio mesh, backup agents, and polyglot apps: Go 1.24 `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS, Java **BCFIPS**).
   - Switch CNI encryption to **IPSec (AES-GCM)** — **never** WireGuard/ChaCha20 in strict FIPS mode.
   - Maintain a **FIPS 140-3 CMVP Certificate Matrix** mapping every component to its active NIST CMVP Certificate #.
4. **Build SLSA Level 3+ hermetic pipelines & air-gapped operations (IL5/IL6).**
   - Mirror all OCI images (e.g., **DoD Iron Bank** / Chainguard FIPS / UBI), Helm charts, OS repos, and Trivy vulnerability DBs into an internal **Harbor** registry using **Zarf / Hauler / `skopeo`**, with offline Cosign/Notation verification and internal PKI + NTP.
   - Enforce **gVisor / Kata Containers** sandboxing for untrusted or multi-tenant workloads and hard multi-tenancy (dedicated clusters per Impact Level).
5. **Execute your Post-Quantum Cryptography (PQC) & crypto-agility plan.**
   - Upgrade all at-rest symmetric encryption (`etcd` KMS v2, LUKS, backups, IPSec) to **AES-256** and hashes to **SHA-384/512**.
   - Generate a **CBOM** (CycloneDX 1.6), automate 100% of certificate rotation (`cert-manager` + Vault + SPIRE), enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** to defeat **HNDL**, and track **ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and LMS/XMSS** for **NSA CNSA 2.0 (2026–2033)** and **NIST IR 8547 (2030/2035)** ([`docs/14`](14-post-quantum-cryptography-pqc.md)).
6. **Automate Continuous ATO (cATO), ConMon & formal assessment readiness.**
   - Map all controls to **NIST SP 800-53 Rev 5** (and **FedRAMP 20x** KSIs) via machine-readable **OSCAL** (**Lula**) and **MITRE SAF** (`cinc-auditor` -> `.ckl` checklists / Heimdall).
   - Enforce **CISA BOD 26-04** (3–14 day KEV) and 30/90/180-day **POA&M** remediation SLAs via automated immutable node/image rebuilds.
   - Run pre-audit purple-teaming (**Stratus Red Team**) and scoped staging pentesting (using an **in-boundary LLM** if using AI tools!) ahead of your independent **3PAO / SCA** penetration test (**SAP -> SAR -> AO ATO**).

### Tier 3 Exit Criteria
```bash
# 1. Kernel + OpenSSL + Binary + TLS + PQC cryptographic verification
cat /proc/sys/crypto/fips_enabled                                # Must be: 1
openssl list -providers                                          # Must show: fips
./bin/fips-inspector binary /usr/bin/kube-apiserver              # Must show: GOFIPS140 / BoringCrypto
./bin/fips-inspector tls <apiserver-or-ingress>:6443             # FIPS 140-3 / NIST 800-52 PASS
./bin/fips-inspector pqc <ingress>:443                           # Hybrid ML-KEM check
# 2. DISA STIG + CNI FIPS + OSCAL evidence
oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig --tailoring-file k8s-stig.xml ...
cilium status --verbose | grep -i ipsec                          # IPSec AES-GCM active
lula validate -f oscal-component.yaml                            # Automated OSCAL PASS
```

---

## Tier 4: Situational Add-Ons (Apply Only What Matches Your Platform)

Only execute the sub-playbooks below if they apply to your workloads, OS mix, or legal jurisdiction:

### A. If You Run AI / ML, LLMs, GPUs, or Autonomous Agents
1. **Ban untrusted Python Pickle weights** (`.pkl`/`.pt`); enforce **SafeTensors** + CI `modelscan` + Sigstore `model-signing` + **ML-BOMs** ([`labs/08`](../labs/08-ai-ml-security/README.md)).
2. **Isolate GPUs & AI agents**: Partition multi-tenant GPUs with **NVIDIA MIG**, enforce GPU `ResourceQuota`, sandbox code-executing agents on **gVisor / Kata** `RuntimeClass`, and apply strict egress `NetworkPolicy` blocking public internet & IMDS.
3. **Protect inference & RAG**: Isolate vector DBs per tenant, add prompt/output guardrails + PII redaction (Presidio / NeMo Guardrails), and run continuous LLM red-teaming (`garak` / `PyRIT`).
4. **High-sensitivity AI governance**: Evaluate **Confidential GPUs** (**AMD SEV-SNP / Intel TDX** + NVIDIA Confidential Computing) and align documentation/logging to **NIST AI RMF**, **ISO/IEC 42001**, **MITRE ATLAS**, and the **EU AI Act** ([`docs/11`](11-ai-ml-security-standards-and-k8s.md)).

### B. If You Run Windows Worker Nodes
1. Block `hostProcess: true` for untrusted pods, enforce non-Administrator `runAsUserName`, authenticate to Active Directory via **gMSA** (never hardcoded passwords), and enable Windows FIPS mode via Group Policy ([`docs/15`](15-k8s-official-security-concepts.md)).

### C. If Specific Sector or Regional Regulations Apply
- Use [`docs/02-compliance-crosswalk.md`](02-compliance-crosswalk.md) and [`docs/08-certifications-and-regulations.md`](08-certifications-and-regulations.md) to layer only the delta controls on top of Tier 2/3 (e.g., **ITAR/EAR** US-Persons-only ops; **EU DORA** exit strategy + **TLPT**; **EU CRA/NIS2** 24h exploit reporting + mandatory SBOMs; **OECD CRS/FATCA/SOX** immutable financial audit trails; **NERC CIP** electronic security perimeters; **BSI C5 / SecNumCloud / IRAP** sovereign cloud hosting).
