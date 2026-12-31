# Layer-by-Layer Kubernetes Platform Security Guide

A Kubernetes platform is only as strong as its weakest layer. Hardening pods while leaving etcd unencrypted or the host OS non-FIPS fails both real attackers and compliance auditors. This guide breaks down **all 10 layers** with:
- **Which standards apply**
- **What to configure / enable**
- **How to verify it is working**

---

## Layer 0: Infrastructure, Hardware, Firmware & Boot

- **Standards**: NIST SP 800-53 (`PE`, `SC`, `SI`), DoD IL4–IL6, FedRAMP High, Common Criteria, PCI-DSS, Confidential Computing (AI/sovereign).
- **What to do**:
  - Enable **UEFI Secure Boot** and **TPM 2.0** measured boot on bare-metal/VM hosts so kernel/bootloader tampering is detected.
  - Enable full-disk encryption (**LUKS** with FIPS ciphers or cloud KMS-backed encrypted EBS/PD volumes) for OS disks, `/var/lib/etcd`, and persistent volumes.
  - Enforce network boundary segmentation (private VPC subnets for control plane & nodes, bastion/VPN/Zero Trust access, no public SSH or public `6443` API exposure).
  - For sensitive AI/ML workloads: consider **Confidential Computing / Confidential GPUs** (AMD SEV-SNP, Intel TDX, NVIDIA Confidential Computing) to encrypt memory and model weights in use.
- **How to verify**:
  ```bash
  mokutil --sb-state                    # Secure Boot enabled (Linux)
  ls -l /dev/tpm*                       # TPM 2.0 device present
  lsblk -f | grep -i crypt              # LUKS disk encryption
  ```

---

## Layer 1: Host Operating System (Linux)

- **Standards**: **FIPS 140-3**, **DISA OS STIG (RHEL 9 / Ubuntu 22.04+)**, **CIS Linux Benchmark**, NIST SP 800-190, PCI-DSS, HIPAA.
- **What to do**:
  - Enable kernel FIPS mode (`fips=1` on kernel command line) and set system crypto policy to `FIPS` (`fips-mode-setup --enable` on RHEL 9; `pro enable fips-updates` on Ubuntu Pro).
  - Apply DISA STIG / CIS hardening profiles via **OpenSCAP (`oscap`)** or **Ubuntu Security Guide (`usg`)** baked into immutable golden node images (Packer / Kubernetes Image Builder).
  - Enforce Mandatory Access Control: **SELinux** in `Enforcing` mode (RHEL/Rocky) or **AppArmor** (Ubuntu).
  - Configure `auditd` with immutable rules (`-e 2`) logging privilege escalation, `/etc/kubernetes`, container runtime, and identity changes.
  - Tune kernel `sysctl` parameters (disable IP source routing, enable ASLR `kernel.randomize_va_space=2`, `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, `kernel.kptr_restrict=2`, `net.ipv4.conf.all.rp_filter=1`).
  - Lock down SSH (FIPS ciphers/MACs, disable root login & password auth, or remove SSH completely on immutable OSes like Talos/Bottlerocket).
  - Enable File Integrity Monitoring (**AIDE** or **Wazuh/OSSEC**).
- **Why immutable golden images (and NEVER SSH-patching live nodes)?**
  1. **Autoscaling breaks manual patches (drift)**: When Cluster Autoscaler, Karpenter, or Cluster API launches a new node during a traffic spike, it boots from the *base AMI/VM image* — silently losing any manual SSH tweaks and creating non-compliant "snowflake" nodes.
  2. **Live FIPS/STIG changes can brick production nodes**: Enabling FIPS requires a kernel reboot, and running `oscap --remediate` / `usg fix` live can tighten firewall rules, `/var` mount options, or `sysctl` values and disconnect `kubelet` or evict running pods. Building in CI lets you **boot, reboot, scan, and smoke-test in staging first**.
  3. **Attack surface & audit trail (`CM-3` / `CM-6`)**: Keeping SSH open invites lateral movement (many hardened K8s OSes like Talos/Bottlerocket remove SSH entirely), and ad-hoc SSH commands lack peer-reviewed Git history. With Packer/Image Builder CI, every OS change is a reviewed PR tied to an immutable image digest and an attached OpenSCAP/USG scan report.
  4. **Fast rollbacks & patching (`RA-5` / `SI-2`)**: Rolling out a kernel CVE fix (or rolling back a bad patch) is simply replacing nodes (`cordon -> drain -> replace`) with a freshly built image. *(For true emergency host forensics, use temporary MFA-gated, session-recorded break-glass access strictly for read-only triage — then terminate the touched node and bake the permanent fix into CI.)*
- **How to verify**:
  ```bash
  bash tools/scripts/check-os-fips-stig.sh
  cat /proc/sys/crypto/fips_enabled          # Must be 1
  update-crypto-policies --show              # Must be FIPS (RHEL)
  getenforce                                 # Enforcing (RHEL)
  ```
- **Blueprints**: [`blueprints/os-hardening/rhel9-fips-stig.sh`](../blueprints/os-hardening/rhel9-fips-stig.sh), [`blueprints/os-hardening/ubuntu-pro-fips-stig.sh`](../blueprints/os-hardening/ubuntu-pro-fips-stig.sh).

---

## Layer 2: Container Runtime (`containerd` / `CRI-O`)

- **Standards**: **CIS Docker/Containerd Benchmark**, **DISA Container Platform SRG**, **FIPS 140-3**, **NIST SP 800-190**, MITRE ATT&CK (`T1611` Escape to Host).
- **What to do (Why each setting matters & how to configure it)**:
  - **Run FIPS-compiled `containerd` / `CRI-O` / `runc` binaries**:
    - *Why*: `containerd` and `CRI-O` are written in Go, which uses its own static TLS/crypto stack instead of the host's OpenSSL by default. Because the runtime pulls container images over HTTPS and verifies SHA-256 layer digests, running a stock upstream Go binary breaks your FIPS 140-3 cryptographic boundary even on a FIPS-enabled Linux node.
    - *How*: Install vendor FIPS-compiled runtime packages (RHEL, Ubuntu Pro, RKE2, OpenShift) built with Go FIPS (`GOFIPS140` / BoringCrypto / Red Hat OpenSSL).
  - **Set `SystemdCgroup = true`**:
    - *Why*: Linux uses **cgroups** to enforce CPU, memory, and PID limits. On modern `systemd`-based Linux distros (RHEL 9, Ubuntu 22.04/24.04), `systemd` is the OS cgroup manager. If `kubelet` uses `systemd` while `containerd` defaults to `cgroupfs`, two cgroup managers fight over the same containers — causing unstable OOM kills, resource-limit bypasses, and CIS/STIG failures.
    - *How*: Set `SystemdCgroup = true` under `[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]` in `/etc/containerd/config.toml` and `cgroupDriver: systemd` in `KubeletConfiguration`.
  - **Enable default `seccomp` (`RuntimeDefault`) & MAC labeling (`SELinux` / `AppArmor`)**:
    - *Why*: Containers share the host Linux kernel (~300+ syscalls). Most apps never need dangerous syscalls like `reboot`, `mount`, `kexec_load`, `bpf`, or `ptrace`, which attackers rely on for container escapes (`T1611`). `RuntimeDefault` blocks ~40+ risky syscalls automatically at the kernel boundary with near-zero app impact.
    - *How*: Enable `seccompDefault: true` in `KubeletConfiguration`, `enable_selinux = true` in `containerd` (RHEL), and enforce Pod Security Admission (`restricted`).
  - **Restrict CRI socket permissions (`/run/containerd/containerd.sock` -> `0660 root:root`)**:
    - *Why*: The CRI Unix socket is the **"master remote control"** for the node's containers. Any non-root user or pod that can write to `/run/containerd/containerd.sock` can spawn a privileged container mounting `/` and instantly gain **`root` on the host**, completely bypassing Kubernetes RBAC and admission policies.
    - *How*: Set `[grpc] uid = 0` and `gid = 0` in `/etc/containerd/config.toml`, enforce `0660`, and block `hostPath` mounts of `/run/containerd` via PSA `restricted`.
  - **Disable insecure HTTP registries & pin TLS CAs**:
    - *Why*: Prevents MITM tampering during image pulls and enforces private/air-gapped registry trust.
    - *How*: Configure TLS registry mirrors with custom CAs under `/etc/containerd/certs.d`.
  - **Enable Kubernetes User Namespaces (`hostUsers: false`)**:
    - *Why*: Maps UID `0` inside the container to an unprivileged high UID on the host, blunting container-escape bugs even if a process runs as root inside the container.
  - **Sandbox untrusted pods with `gVisor` (`runsc`) or `Kata Containers` (`RuntimeClass`)**:
    - *Why*: For untrusted multi-tenant workloads or code-executing AI agents, even `seccomp` still shares the host kernel. `gVisor` intercepts syscalls in a user-space kernel and `Kata` wraps each pod in a lightweight microVM.
- **How to verify**:
  ```bash
  ./bin/fips-inspector binary /usr/bin/containerd
  go version -m /usr/bin/containerd | grep -iE 'fips|boring'
  stat -c "%a %U:%G" /run/containerd/containerd.sock
  kubectl get runtimeclasses
  ```
- **Blueprint**: [`blueprints/os-hardening/containerd-hardened-config.toml`](../blueprints/os-hardening/containerd-hardened-config.toml).

---

## Layer 3: Kubernetes Control Plane & `etcd`

- **Standards**: **DISA Kubernetes STIG**, **CIS Kubernetes Benchmark (Sections 1–3)**, **NSA/CISA Guide**, **FIPS 140-3**, **NIST SP 800-52 Rev 2**, **FedRAMP / DoD IL4–5**.
- **What to do**:
  - **FIPS Binaries**: Run FIPS-built `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, and `etcd`.
  - **`kube-apiserver` flags**:
    - `--anonymous-auth=false`
    - `--profiling=false`
    - `--authorization-mode=Node,RBAC`
    - `--enable-admission-plugins=NodeRestriction,AlwaysPullImages,EventRateLimit`
    - `--tls-min-version=VersionTLS12`
    - `--tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
    - `--encryption-provider-config=/etc/kubernetes/enc/encryption-config.yaml` (prefer **KMS v2** backed by HSM/Cloud KMS; `aescbc` or `aesgcm` for local/lab)
    - `--audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml`, `--audit-log-maxage=30`, `--audit-log-maxbackup=10`, `--audit-log-maxsize=100`
    - `--service-account-lookup=true`, `--request-timeout=60s`
  - **`etcd` hardening**:
    - Enforce mutual TLS (`--client-cert-auth=true`, `--peer-client-cert-auth=true`, `--auto-tls=false`, `--peer-auto-tls=false`) with separate CA from API server.
    - Restrict `--cipher-suites` to FIPS-approved suites and permissions on `/var/lib/etcd` (`0700 etcd:etcd`).
  - **`kube-controller-manager` & `kube-scheduler`**:
    - Bind only to localhost (`--bind-address=127.0.0.1`), disable profiling (`--profiling=false`), enable `--use-service-account-credentials=true`, `--terminated-pod-gc-threshold=10`, and `RotateKubeletServerCertificate=true`.
  - **PKI & Manifest Permissions**:
    - `/etc/kubernetes/manifests/*.yaml` -> `0600 root:root`
    - `/etc/kubernetes/pki/*.key` -> `0600 root:root`, `*.crt` -> `0644 root:root`.
- **How to verify**:
  ```bash
  bash tools/scripts/check-k8s-compliance.sh
  ./bin/fips-inspector tls <apiserver-ip>:6443
  kube-bench run --targets master,etcd
  ```
- **Lab & Blueprint**: [`labs/02-kind-hardened-cluster/`](../labs/02-kind-hardened-cluster/), [`blueprints/kubeadm/kubeadm-stig-fips-config.yaml`](../blueprints/kubeadm/kubeadm-stig-fips-config.yaml).

---

## Layer 4: Worker Nodes & `kubelet`

- **Standards**: **DISA K8s STIG**, **CIS K8s Benchmark (Section 4)**, **NSA/CISA**, **FIPS 140-3**.
- **What to do** (in `KubeletConfiguration`):
  - `authentication.anonymous.enabled: false`
  - `authentication.webhook.enabled: true`
  - `authorization.mode: Webhook`
  - `readOnlyPort: 0` *(disable unauthenticated port `10255`, which otherwise leaks every pod spec, IP, and environment variable on the node)*
  - `protectKernelDefaults: true` *(forces `kubelet` to refuse starting if the host OS kernel `sysctl` hardening drifts from expected defaults)*
  - `streamingConnectionIdleTimeout: 5m`
  - `makeIPTablesUtilChains: true`
  - `rotateCertificates: true` & `serverTLSBootstrap: true`
  - `tlsMinVersion: VersionTLS12` & FIPS-approved `tlsCipherSuites`
  - `eventRecordQPS: 5` (or `>= 5` so audit events are not dropped under burst)
  - File permissions: `/var/lib/kubelet/config.yaml` and `/etc/kubernetes/kubelet.conf` -> `0600 root:root`.
- **How to verify**:
  ```bash
  kube-bench run --targets node
  curl -sk https://<node-ip>:10250/pods   # Must return 401 Unauthorized
  ```

---

## Layer 5: Networking, Ingress & Service Mesh

- **Standards**: **NIST SP 800-207 (Zero Trust)**, **NIST SP 800-204A**, **NSA/CISA**, **PCI-DSS** (CDE segmentation), **GDPR / CRS** (encryption in transit), **FIPS 140-3**.
- **What to do**:
  - Choose a NetworkPolicy-enforcing CNI (**Cilium** or **Calico**) — default Kindnet/Flannel does **not** enforce NetworkPolicies (your policies will apply silently without dropping a single packet!).
  - Deploy **default-deny ingress & egress `NetworkPolicy`** in every namespace, then explicitly allow DNS (`kube-dns` UDP/TCP 53) and required east-west service flows.
    - *Why default-deny matters*: Out of the box, Kubernetes has a **flat, wide-open network** — every pod in every namespace can talk to every other pod in every other namespace *and* reach the public internet. If a single low-privilege web pod is compromised (e.g., via an RCE bug or vulnerable npm/PyPI library), an attacker can immediately scan internal databases, Redis, Vault, RAG vector DBs, or admin panels across the cluster (**Lateral Movement**) and exfiltrate data to an external server (**Exfiltration**). A default-deny `NetworkPolicy` flips Kubernetes from *"allow everything"* to *"deny everything unless explicitly allowed"* — the core requirement of **NIST SP 800-207 Zero Trust**, **PCI-DSS CDE segmentation**, **DISA STIG V-242382**, and **NSA/CISA**.
    - *Platform controllers & cross-namespace services*: Operators watching CRs across all namespaces talk **only to `kube-apiserver`** (not to app pods), so default-deny in app namespaces won't break them — just allow egress to `kube-dns:53` and `kube-apiserver:6443` (post-DNAT endpoint CIDR or Cilium `toEntities: ["kube-apiserver"]`) inside the operator's own namespace (plus inbound `9443` from `kube-apiserver` for webhooks). For direct pod-to-pod platform traffic (Prometheus scraping, Ingress), pair `default-deny` with Kyverno-generated allow policies or `CiliumClusterwideNetworkPolicy`/`GlobalNetworkPolicy` (see full YAML in [`labs/04-network-zero-trust/README.md`](../labs/04-network-zero-trust/README.md)).
  - Block access from workload pods to cloud instance metadata endpoints (`169.254.169.254/32` — prevents SSRF attacks from stealing node cloud IAM credentials).
  - Enable **transparent node-to-node encryption** (Cilium **IPSec FIPS mode** or WireGuard — note: for strict FIPS 140-3, use **IPSec with AES-GCM** rather than non-FIPS ChaCha20/WireGuard!).
  - Enforce **TLS 1.2/1.3 + FIPS cipher suites** on Ingress/Gateway API controllers with automated certificate issuance/rotation (`cert-manager`).
  - For Zero Trust L7 mTLS & workload identity: deploy **SPIFFE/SPIRE** with **Istio (FIPS build)** or **Cilium mTLS**.
- **How to verify**:
  ```bash
  kubectl get networkpolicies -A
  ./bin/fips-inspector tls <ingress-domain>:443
  ```
- **Lab**: [`labs/04-network-zero-trust/`](../labs/04-network-zero-trust/).

---

## Layer 6: Admission Control, Policy-as-Code & Runtime Security

- **Standards**: **CIS K8s (Section 5)**, **DISA K8s STIG**, **NSA/CISA**, **MITRE ATT&CK**, **NIST SP 800-53 (`AC`, `CM`, `SI`)**.
- **What to do**:
  - **Built-in Pod Security Admission (PSA)**: Apply `pod-security.kubernetes.io/enforce: restricted` to all application namespaces (`baseline` only where explicitly justified).
  - **Built-in CEL `ValidatingAdmissionPolicy`** (Kubernetes 1.30+ GA): Enforce org guardrails natively inside `kube-apiserver` without webhook latency (block `:latest`, require labels/resource limits, restrict registries).
  - **Policy Engine (Kyverno or OPA Gatekeeper)**: Enforce mutation, complex multi-resource validation, and **Cosign cryptographic image signature verification** before a pod is admitted.
  - **Runtime Detection & Enforcement**: Deploy **Falco** (syscall alerting) or **Tetragon** (eBPF in-kernel detection & SIGKILL enforcement) with rules mapped to MITRE ATT&CK (shell spawned in container, reading `/etc/shadow` or SA token, unexpected outbound connection, binary execution from `/tmp`).
- **How to verify**:
  ```bash
  kubectl get ns --show-labels | grep pod-security
  kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings
  ```
- **Lab**: [`labs/03-policy-and-admission/`](../labs/03-policy-and-admission/).

---

## Layer 7: Software Supply Chain, Container Images & AI Model Artifacts

- **Standards**: **SLSA**, **NIST SSDF (SP 800-218 / 800-218A)**, **EO 14028**, **DoD Iron Bank**, **EU CRA**, **MITRE ATLAS**.
- **What to do**:
  - Build multi-stage images on minimal/hardened bases (**Distroless**, **Chainguard**, **Red Hat UBI Minimal**, **DoD Iron Bank**); never include `curl`, `bash`, package managers, or compilers in production runtime layers.
  - Pin base images and workload images by immutable `@sha256:` digest.
  - Generate **SBOMs** (SPDX / CycloneDX via `syft`) and **ML-BOMs** (for AI models/datasets) on every build.
  - Scan images, dependencies, and IaC/Helm manifests (`trivy`, `gitleaks`) in CI and fail builds on fixable Critical/High CVEs or leaked secrets.
  - Sign container images, Helm charts, SBOMs, and AI model weights using **Sigstore `cosign` / `model-signing`** or **Notary v2**.
  - For federal/air-gapped clusters: mirror signed images and models into a private registry (**Harbor**, **Zarf**, **Hauler**) and block all external registries at admission.
- **How to verify**:
  ```bash
  bash tools/scripts/check-supply-chain.sh <image-ref>
  ```
- **Lab**: [`labs/05-supply-chain-sbom-cosign/`](../labs/05-supply-chain-sbom-cosign/).

---

## Layer 8: Applications, Workloads, Secrets & AI Services

- **Standards**: **FIPS 140-3**, **OWASP K8s Top 10**, **OWASP LLM & Agentic Top 10**, **GDPR / OECD CRS / HIPAA / PCI-DSS**.
- **What to do**:
  - Every Pod/Container sets:
    ```yaml
    securityContext:
      runAsNonRoot: true
      runAsUser: 65532
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
    ```
  - Set `automountServiceAccountToken: false` unless the pod legitimately calls the Kubernetes API (and if it does, use projected short-lived bound tokens + minimal Role).
  - Manage secrets outside Git via **Vault / OpenBao / Cloud KMS + External Secrets Operator** (never plain secrets committed to Git or unencrypted ConfigMaps).
  - **Application-level FIPS**:
    - **Go 1.24+**: build with `GOFIPS140=v1.0.0` and run with `GODEBUG=fips140=only` (or `GOEXPERIMENT=boringcrypto` on Linux cgo).
    - **C/C++/Python/Node/Nginx**: dynamically link against host/container **OpenSSL 3 FIPS provider** (`OPENSSL_CONF`).
    - **Java**: configure **Bouncy Castle FIPS (BCFIPS)** or Red Hat FIPS JDK (`-Dcom.redhat.fips=true`).
  - **Privacy (GDPR / CRS / HIPAA)**: encrypt PII/financial fields with per-tenant keys (enabling crypto-shredding for GDPR Right to Erasure across immutable backups/logs), sanitize PII from logs, and enforce data residency pinning via cluster region/topology.
  - **AI/LLM Workloads**: use **SafeTensors** (never untrusted Pickle), isolate RAG vector DBs per tenant, add prompt/output guardrails & PII redaction, and sandbox agent tool calls.
- **How to verify**:
  ```bash
  ./bin/fips-inspector binary <app-binary>
  GODEBUG=fips140=only ./bin/fips-inspector-fips runtime
  trivy config --severity HIGH,CRITICAL <app-manifests/>
  ```

---

## Layer 9: Observability, Audit, Recovery & Continuous Compliance (ConMon)

- **Standards**: **FedRAMP ConMon**, **NIST SP 800-53 (`AU`, `CA`, `CP`, `IR`, `SI`)**, **NIST SP 800-61**, **SOC 2**, **ISO 27001**, **PCI-DSS Req 10**, **GDPR Art. 33 (72h)**, **EU DORA/CRA/NIS2 (24h)**.
- **What to do**:
  - Ship Kubernetes audit logs, `auditd` OS logs, runtime alerts (Falco/Tetragon), and ingress/app logs off-cluster in real time (Fluent Bit / OpenTelemetry Collector) to a write-once/tamper-evident SIEM (Splunk, Elastic, Wazuh, Cloud SIEM).
  - Enforce retention policies aligned to regulation (e.g., 90 days hot / 1–7 years cold archive for FedRAMP/PCI/HIPAA/CRS) while avoiding logging raw PII/secrets.
  - Deploy continuous in-cluster compliance operators (**Trivy Operator**, **Kubescape Operator**, scheduled **kube-bench** CronJobs) feeding dashboards and alerting on configuration drift.
  - Automate compliance evidence as **OSCAL** (via **Lula**) or **MITRE SAF / CINC Auditor** checklists to streamline ATO / SOC 2 / ISO 27001 audits.
  - Schedule encrypted **etcd snapshots** and PV backups, keep an immutable copy, and restore on a schedule. Write an IR runbook and a break-glass path. Full operating procedure: [`docs/22-operate-recover-and-respond.md`](22-operate-recover-and-respond.md).
- **How to verify**:
  ```bash
  kubectl get vulnerabilityreports,configauditreports -A   # When Trivy Operator is installed
  bash tools/scripts/check-k8s-compliance.sh
  velero backup get                                        # When Velero is installed
  ```
