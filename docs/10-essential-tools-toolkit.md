# Essential Kubernetes & AI Security Toolkit

You do not need to build security controls from scratch. This guide curates the **industry-standard open-source (and key enterprise) tools** across every layer so you can go from zero to audit-ready quickly — mapped to **Phase 1 (Quick Wins)**, **Phase 2 (Hardening)**, and **Phase 3 (High-Assurance)**.

---

## 1. OS Hardening, STIG & FIPS Tools (Layer 0–1)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **OpenSCAP (`oscap`)** | Scans & auto-remediates RHEL/Rocky/AlmaLinux against **DISA STIG** and **CIS** benchmarks (outputs HTML & ARF/XCCDF XML) | Phase 2 | `oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml` |
| **Ubuntu Security Guide (`usg`)** | Canonical's official tool for Ubuntu Pro **DISA STIG** & **CIS** auditing/remediation | Phase 2 | `sudo usg audit disa_stig` / `sudo usg fix disa_stig` |
| **Ansible Lockdown / ComplianceAsCode** | Production Ansible roles for automated RHEL/Ubuntu STIG & CIS hardening in CI pipelines | Phase 2 | Run inside Packer / Image Builder golden image pipelines |
| **Packer + Kubernetes Image Builder** | Builds immutable, pre-hardened FIPS/STIG node images (AMI, OVA, QCOW2) for Cluster API / kubeadm | Phase 2 | `make build-ami-rhel-9` (with Ansible STIG/FIPS extra vars) |
| **`fips-mode-setup` / `update-crypto-policies`** | Enables/verifies kernel & userspace FIPS mode on RHEL 8/9 | Phase 2 | `fips-mode-setup --check && update-crypto-policies --show` |
| **`auditd` + AIDE** | Linux kernel syscall auditing & File Integrity Monitoring (FIM) required by STIG & PCI-DSS | Phase 2 | `auditctl -l` / `aide --check` |
| **Lynis** | Lightweight open-source Linux security auditing tool for quick local hardening checks | Phase 1 | `lynis audit system` |

---

## 2. Cluster, Manifest & TLS Compliance Scanners (Layer 3–4, 8)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **`kube-bench`** (Aqua) | De-facto standard scanner for **CIS Kubernetes Benchmarks** (master, node, etcd, policies, EKS/AKS/GKE/RKE2) | Phase 1 | `kube-bench run --targets master,node,etcd,policies` |
| **`kubescape`** (CNCF) | Scans live clusters & static YAML/Helm against **NSA/CISA**, **MITRE ATT&CK**, **CIS**, and **SOC 2** frameworks | Phase 1 | `kubescape scan framework nsa` / `kubescape scan framework mitre` |
| **`trivy` & `trivy-operator`** (Aqua) | All-in-one scanner for container **CVEs**, **IaC/K8s misconfigs**, **secrets**, **SBOMs**, **RBAC**, and **compliance** | Phase 1 | `trivy image <img:tag>` / `trivy config ./manifests/` / `trivy k8s cluster` |
| **`fips-inspector`** (This Repo!) | Go 1.24 CLI inspecting live Go FIPS enforcement, compiled Go binaries (`GOFIPS140`/`BoringCrypto`), and TLS endpoint FIPS compliance | Phase 1 | `./bin/fips-inspector binary /usr/bin/kube-apiserver` / `./bin/fips-inspector tls host:6443` |
| **`testssl.sh` / `sslscan`** | Deep TLS protocol, cipher suite, and certificate vulnerability scanner (verifies NIST SP 800-52 Rev 2) | Phase 1 | `testssl.sh https://<apiserver-or-ingress>:443` |
| **`sonobuoy` / `hydrophone`** | Runs **CNCF Kubernetes Conformance** tests to verify your FIPS/STIG hardening didn't break K8s APIs | Phase 2 | `sonobuoy run --mode=certified-conformance` |
| **Checkov / Polaris** | CI/CD IaC policy scanning for Terraform, Helm, Kustomize, and Kubernetes YAML | Phase 1 | `checkov -d ./manifests/` |

---

## 3. Admission Control & Policy-as-Code (Layer 6)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **Pod Security Admission (PSA)** | Built-in K8s controller enforcing `privileged` / `baseline` / `restricted` pod standards per namespace — zero extra install | Phase 1 | `kubectl label ns app pod-security.kubernetes.io/enforce=restricted` |
| **`ValidatingAdmissionPolicy` (CEL)** | Built-in Kubernetes GA native policy engine using CEL expressions — fast, no webhook failure domain | Phase 1–2 | See [`labs/03-policy-and-admission/validating-admission-policy.yaml`](../labs/03-policy-and-admission/validating-admission-policy.yaml) |
| **Kyverno** (CNCF) | Kubernetes-native YAML policy engine for validation, mutation, generation, and **Cosign image signature verification** | Phase 2 | `helm install kyverno kyverno/kyverno -n kyverno --create-namespace` |
| **OPA Gatekeeper** (CNCF) | Rego-based Kubernetes admission controller widely used in enterprise/federal platforms with rich policy libraries | Phase 2 | `helm install gatekeeper gatekeeper/gatekeeper` |
| **Conftest** | Runs OPA Rego policies against YAML/Terraform/Dockerfiles in CI before code ever reaches a cluster | Phase 1 | `conftest test ./manifests/` |

---

## 4. Software Supply Chain, SBOM, Signing & Air-Gap (Layer 7)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **`syft`** (Anchore) | Generates **SPDX** and **CycloneDX** SBOMs for container images, directories, and binaries | Phase 1 | `syft <image> -o spdx-json=sbom.spdx.json` |
| **`grype`** (Anchore) | Fast CVE scanner that can scan images directly or scan a previously generated `syft` SBOM | Phase 1 | `grype sbom:./sbom.spdx.json` |
| **`cosign` (Sigstore)** | Signs and verifies container images, Helm charts, and SBOM/SLSA attestations (keyless OIDC or offline keys for air-gap) | Phase 2 | `cosign sign --key cosign.key <img@digest>` |
| **`notation` (Notary v2)** | CNCF/OCI standard for X.509 certificate-based artifact signing (popular in enterprise PKI/air-gapped environments) | Phase 2 | `notation sign <img@digest>` |
| **`gitleaks` / `trufflehog`** | Detects accidentally committed secrets, API keys, and private certificates in Git repos & CI | Phase 1 | `gitleaks detect --source .` |
| **`skopeo` / `crane` / `oras`** | Inspect, copy, and mirror OCI images & artifacts between registries without a Docker daemon | Phase 2 | `skopeo copy docker://src docker://private-registry/dst` |
| **Harbor** (CNCF) | Enterprise private OCI registry with built-in Trivy scanning, Cosign/Notation verification, RBAC, and air-gap replication | Phase 2–3 | Deploy as internal registry mirror |
| **Zarf / Hauler** (Defense Unicorns / Rancher) | Packages Kubernetes apps, OCI images, Helm charts, and Git repos into deterministic **air-gapped bundles** for DoD IL5/IL6 | Phase 3 | `zarf package create` -> `zarf package deploy` |

---

## 5. Networking, Zero Trust & PKI (Layer 5)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **Cilium** (CNCF Graduated) | eBPF CNI with L3/L4/L7 NetworkPolicies, **IPSec FIPS transparent encryption**, **Hubble** flow observability, and SPIRE mTLS | Phase 2 | `cilium install --set encryption.enabled=true --set encryption.type=ipsec` |
| **Calico** | Mature CNI with strict Kubernetes & GlobalNetworkPolicies, eBPF dataplane, and IPSec/WireGuard encryption | Phase 2 | Widely supported across kubeadm, CAPI, EKS/AKS/GKE |
| **Istio (FIPS build)** / **Linkerd** | Zero Trust service mesh providing strict L7 mTLS, traffic encryption, and fine-grained `AuthorizationPolicy` | Phase 3 | Use FIPS-compiled Envoy/Istio builds for federal |
| **SPIFFE / SPIRE** (CNCF Graduated) | Universal cryptographic workload identity issuing short-lived X.509 SVIDs (backbone of NIST SP 800-207 Zero Trust) | Phase 3 | Integrates with Cilium, Istio, Envoy, and apps |
| **`cert-manager`** (CNCF) | Automated X.509 TLS certificate issuance and rotation (Vault PKI, ACME, Venafi, private CA) | Phase 1–2 | `helm install cert-manager jetstack/cert-manager` |

---

## 6. Runtime Security & Workload Sandboxing (Layer 2 & 6)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **Falco** (CNCF Graduated) | Real-time Linux kernel/eBPF runtime threat detection with rich MITRE ATT&CK ruleset (shell in pod, credential reads, container escape) | Phase 2 | `helm install falco falcosecurity/falco -n falco --create-namespace` |
| **Tetragon** (Cilium) | eBPF runtime security observability **and in-kernel enforcement** (can synchronously `SIGKILL` malicious processes before syscall completes) | Phase 2–3 | `helm install tetragon cilium/tetragon -n kube-system` |
| **gVisor (`runsc`) / Kata Containers** | Kernel-level / microVM container sandboxes (`RuntimeClass`) for untrusted multi-tenant workloads and code-executing AI agents | Phase 3 | Assign via `spec.runtimeClassName: gvisor` or `kata` |

---

## 7. Secrets, Identity & RBAC Auditing (Layer 3 & 8)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **HashiCorp Vault / OpenBao** | Dynamic short-lived credentials, KMS transit encryption, internal PKI, and Kubernetes auth | Phase 2 | Pair with Vault Enterprise FIPS or HSM for federal |
| **External Secrets Operator (ESO)** | Syncs secrets from Vault, AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager into Kubernetes securely | Phase 2 | `helm install external-secrets external-secrets/external-secrets` |
| **`kubectl-who-can` / `rbac-tool` / `rakkess`** | Instantly answers "who can read secrets or exec into pods in this cluster?" during RBAC audits | Phase 1 | `kubectl who-can get secrets -A` / `rbac-tool viz` |
| **Dex / Keycloak** | Enterprise OIDC/SAML identity federation for `kubectl` and platform UIs (eliminates shared static kubeconfigs) | Phase 2 | Connect to `kube-apiserver --oidc-issuer-url` |

---

## 8. AI / ML, LLM & Agentic Security Tools (Layer 7–8 AI)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **`modelscan`** (Protect AI) | Scans ML model files (Pickle, PyTorch, Keras, TensorFlow, ONNX) for embedded arbitrary code execution payloads | Phase 1 | `modelscan -p ./models/` |
| **Sigstore `model-signing`** | Cryptographically signs and verifies AI/ML model weight directories and OCI model artifacts | Phase 2 | `model_signing sign ./my-model/` |
| **`garak`** (NVIDIA) & **`pyrit`** (Microsoft) | Automated LLM red-teaming and vulnerability scanners (prompt injection, jailbreaks, data leakage, toxicity — OWASP LLM / MITRE ATLAS) | Phase 2–3 | `garak --model_type openai --probes promptinject` |
| **Microsoft Presidio / NVIDIA NeMo Guardrails** | Runtime PII detection/redaction and programmable input/output guardrails for LLM & RAG pipelines | Phase 2 | Deploy as sidecar or inference gateway middleware |

---

## 9. Continuous Compliance, OSCAL & ATO Automation (Layer 9)

| Tool | What It Solves | Phase | Quick-Start Command / Usage |
| :--- | :--- | :--- | :--- |
| **Lula** (Defense Unicorns) | Compliance-as-Code validating live Kubernetes resources directly against **NIST OSCAL** component definitions | Phase 3 | `lula validate -f oscal-component.yaml` |
| **CINC Auditor (InSpec) + MITRE SAF / Heimdall** | Runs official **MITRE SAF** DISA STIG & CIS profiles and visualizes pass/fail compliance checklists (`.ckl` / HDF JSON) | Phase 2–3 | `cinc-auditor exec https://github.com/mitre/redhat-enterprise-linux-9-stig-baseline` |
| **Fluent Bit / OpenTelemetry Collector + SIEM** | Ships K8s audit logs, `auditd`, and Falco alerts to Splunk, Elastic, Wazuh, or cloud SIEM with tamper-evident retention | Phase 1–2 | DaemonSet shipping `/var/log/kubernetes/audit/` |
| **OpenHack / ARTEX / Nuclei / OWASP ZAP / Stratus Red Team** | Continuous offensive validation, AI pentesting (apps, APIs, K8s RBAC/cloud IAM graphs), DAST, and MITRE ATT&CK purple-teaming (`CA-8` / PCI 11.4 / DORA) | Phase 2–3 | Run strictly against authorized staging targets (use an in-boundary LLM for regulated AI pentests — see [`docs/16`](16-offensive-testing-and-ai-pentesting.md)) |
| **`etcdctl snapshot` / Velero** | Encrypted etcd snapshots and PV/CSI backups; restore drills prove RTO/RPO | Phase 1–2 | `etcdctl snapshot save` / `velero backup get` — see [`docs/22`](22-operate-recover-and-respond.md) |
| **Argo CD / Flux** | GitOps controllers that sync reviewed cluster config; treat them as cluster-admin and least-privilege them | Phase 1–2 | `kubectl get applications -A` or `kubectl get kustomizations -A` |

---

## 10. Quick Reference: How Teams Achieve Each Control & Verify With OSS CLIs

| Security Domain | How Teams Normally Achieve It | Verify With Existing OSS CLI(s) |
| :--- | :--- | :--- |
| **OS FIPS 140-3 & DISA STIG** | Bake immutable **RHEL 9** or **Ubuntu Pro** golden AMIs/VMs via Packer/Image Builder + K8s-tailored OpenSCAP/USG profile | `cat /proc/sys/crypto/fips_enabled`, `openssl list -providers`, `oscap xccdf eval --tailoring-file ...` or `sudo usg audit --tailoring-file ...` |
| **FIPS Binaries & App Crypto** | Use FIPS-built K8s/containerd/Envoy binaries; compile Go 1.24+ with `GOFIPS140=v1.0.0` (`GODEBUG=fips140=only`), Python/Node on OpenSSL 3 FIPS, Java BCFIPS | `go version -m <bin> \| grep -iE 'fips\|boring'`, `GODEBUG=fips140=only ./app`, `./bin/fips-inspector binary <bin>` |
| **Control Plane, `etcd` & Kubelet** | Managed GovCloud (EKS/AKS Gov), FIPS distros (OpenShift/RKE2/NKP), or CAPI `kubeadm` with etcd encryption (KMS v2 where supported; see [`docs/13`](13-k8s-distros-and-cloud-fips-matrix.md)), Audit Policy, `anonymous-auth=false`, `readOnlyPort: 0` | `kube-bench run --targets master,etcd,node`, `kubescape scan framework nsa`, `kubectl auth can-i --as=system:anonymous get pods`, `curl -sk https://<node>:10250/pods` |
| **TLS 1.2/1.3 & Post-Quantum (PQC)** | Configure FIPS TLS ciphers on API/Ingress/Mesh, upgrade at-rest to AES-256, enable Hybrid PQ TLS 1.3 (`X25519MLKEM768`) & generate a CBOM | `testssl.sh https://<host>:443`, `openssl s_client -connect <host>:443 -groups X25519MLKEM768`, `./bin/fips-inspector pqc <host>:443` |
| **Zero Trust Network & FIPS CNI** | Deploy **Cilium IPSec (AES-GCM)** or Calico IPSec, GitOps default-deny `NetworkPolicy` per namespace, block IMDS (`169.254.169.254`), add `cert-manager` + SPIRE | `kubectl get networkpolicies -A`, `cilium status --verbose`, `hubble observe --verdict DROPPED`, `spire-server entry show` |
| **Admission & Pod Security** | Namespace PSA (`warn` -> `enforce: restricted`), native CEL `ValidatingAdmissionPolicy`, Kyverno/Gatekeeper Cosign enforcement | `kubectl get ns --show-labels \| grep pod-security`, `kubectl get validatingadmissionpolicies,clusterpolicies`, `trivy config ./manifests/` |
| **Supply Chain, SBOM & Signing** | Multi-stage Distroless/Chainguard/UBI CI builds pinning `@sha256:`, generating `syft` SBOMs, gating CVEs with `trivy` + KEV, signing with `cosign` -> Harbor | `trivy image --severity HIGH,CRITICAL <img@digest>`, `syft <img@digest> -o spdx-json`, `cosign verify <img@digest>`, `gitleaks detect` |
| **Runtime Detection & Sandboxing** | Deploy **Falco** or **Tetragon** DaemonSets with MITRE ATT&CK rules; isolate untrusted/AI-agent pods on **gVisor**/**Kata** `RuntimeClass` | `kubectl logs -n falco -l app.kubernetes.io/name=falco`, `tetra getevents -o compact`, `kubectl get runtimeclasses` |
| **AI / ML & LLM Security** | Enforce **SafeTensors** (ban Pickle), scan models in CI, isolate GPU/RAG namespaces with strict egress `NetworkPolicy`, add LLM guardrails | `modelscan -p ./models/`, `model_signing verify ./models/`, `garak --model_type ... --probes promptinject` |
| **Continuous Compliance & ATO** | Ship K8s audit + `auditd` + Falco to an off-cluster SIEM inside the boundary; run Trivy Operator + OSCAL/STIG automation in CI | `kubectl get vulnerabilityreports,configauditreports -A`, `trivy k8s --report summary cluster`, `lula validate -f oscal-component.yaml`, `cinc-auditor exec ...` |
| **Backup, Restore & Incident Response** | Encrypted etcd snapshots + Velero/CSI PV backups, quarterly restore drills, IR runbook, JIT admin | `velero backup get`, `kubectl get clusterrolebindings \| grep cluster-admin` — see [`docs/22`](22-operate-recover-and-respond.md) |

---

For daily CVE monitoring, SBOM tracking, and automated updates (Dependency-Track, DefectDojo, OSV-Scanner, Renovate), see [`docs/20-daily-vulnerability-monitoring-and-automation.md`](20-daily-vulnerability-monitoring-and-automation.md). For backups, incident response, privileged access, and GitOps operations, see [`docs/22-operate-recover-and-respond.md`](22-operate-recover-and-respond.md). For ransomware protection and recovery, see [`docs/23-ransomware-protection-and-recovery.md`](23-ransomware-protection-and-recovery.md).

---

## Your "First 6 Tools" Cheat Sheet

If you only learn **six tools this week** to get 80% of the way there fast:
1. **`trivy`** (CVEs, IaC manifests, secrets, RBAC)
2. **`kubescape`** (NSA/CISA + MITRE ATT&CK + CIS cluster & manifest scoring)
3. **`kube-bench`** (CIS control-plane & node verification)
4. **`syft` + `cosign`** (SBOM generation + cryptographic image signing)
5. **PSA + Kyverno / CEL** (Preventing bad pods & unsigned images at admission)
6. **Falco** (Detecting runtime attacks you couldn't prevent statically)
