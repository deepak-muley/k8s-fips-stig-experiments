# Part 2: Securing Kubernetes Across All 10 Layers — Where FIPS, STIG, CIS & Zero Trust Apply

*Why setting `--tls-cipher-suites` alone is NOT FIPS compliance, why raw OS STIG breaks Kubernetes, and how to harden every layer from hardware to AI workloads.*

---

In Part 1, we decoded the compliance alphabet soup. Now let's answer the practical engineering question: **what actually changes at each layer of your Kubernetes platform?**

### Layers 0–1: Hardware, Boot & Linux OS
- Enable **UEFI Secure Boot**, **TPM 2.0**, and **LUKS/KMS disk encryption** (plus **Confidential GPUs** like NVIDIA Confidential Computing + AMD SEV-SNP/Intel TDX for sensitive AI models).
- Boot **[RHEL 9 FIPS](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index)** or **[Ubuntu Pro FIPS](https://documentation.ubuntu.com/security/compliance/fips/)** (`fips=1` -> `/proc/sys/crypto/fips_enabled == 1`), enforce **SELinux/AppArmor**, configure `auditd` + AIDE, and bake **[OpenSCAP](https://www.open-scap.org/) / [Canonical USG](https://documentation.ubuntu.com/security/compliance/usg/) DISA STIG** profiles into immutable golden images.
- **Watch out for the OS STIG Trap**: Raw OS STIG disables `net.ipv4.ip_forward` and restricts execution under `/var`. Document your Kubernetes-required exceptions (`ip_forward=1`, `br_netfilter`, `/var/lib/containerd`) in your SSP and OpenSCAP/USG tailoring file!
- **How teams normally achieve it**: Automate golden AMI/VM builds in CI using **Packer / Kubernetes Image Builder** running `fips-mode-setup --enable` (RHEL 9) or `pro enable fips-updates && pro enable usg` (Ubuntu Pro) with a version-controlled K8s tailoring XML — **never SSH-patch live nodes** *(why: autoscaling launches new nodes from the old unhardened image creating drift, live FIPS reboots/STIG remediations can brick running nodes, open SSH widens the attack surface and breaks `CM-3` audit trails, and rolling node replacement gives instant rollbacks; use audited break-glass strictly for read-only forensics)*.
- **Verify (OSS CLI)**: `cat /proc/sys/crypto/fips_enabled` (`1`), `openssl list -providers`, `getenforce`/`aa-status`, `mokutil --sb-state`, `oscap xccdf eval --profile ...` or `sudo usg audit --tailoring-file k8s-stig.xml`.

### Layer 2: Container Runtime (`containerd` / `CRI-O`)
Every container on a node is started by the runtime, so a single weak runtime setting can let an attacker escape to the host:
- **FIPS-compiled runtime binaries** *(Why)*: `containerd`/`CRI-O` are Go binaries that pull images over TLS and verify SHA-256 layer digests using Go's own crypto stack — not the host's OpenSSL. A non-FIPS Go binary breaks your FIPS 140-3 boundary even on a FIPS Linux OS. *(How)*: Install vendor FIPS `containerd`/`CRI-O` packages into your golden image.
- **`SystemdCgroup = true`** *(Why)*: Linux uses cgroups to enforce CPU/memory/PID isolation. On modern `systemd`-based Linux nodes (RHEL 9, Ubuntu 22.04/24.04), having `kubelet` use `systemd` while `containerd` defaults to `cgroupfs` creates two competing cgroup managers — causing unstable OOM kills, resource-limit bypasses, and CIS/STIG failures. *(How)*: Set `SystemdCgroup = true` in `/etc/containerd/config.toml` and `cgroupDriver: systemd` in `KubeletConfiguration`.
- **Default `seccomp` (`RuntimeDefault`)** *(Why)*: Containers share the host Linux kernel (~300+ syscalls). Enabling `seccomp` blocks ~40+ dangerous syscalls (`reboot`, `mount`, `kexec_load`, `ptrace`) that normal apps never need but attackers rely on for container escapes. *(How)*: Set `seccompDefault: true` in `KubeletConfiguration` and enforce PSA `restricted`.
- **Restrict CRI socket permissions (`0660 root:root`)** *(Why)*: `/run/containerd/containerd.sock` is the node's "master remote control." Any non-root user or pod able to write to it can launch a privileged container mounting `/` and instantly become `root` on the host, bypassing all Kubernetes RBAC. *(How)*: Set `uid = 0` / `gid = 0` in `[grpc]` of `config.toml`, enforce `0660`, and block `hostPath` mounts via PSA `restricted`.
- **Sandboxing (`gVisor` / `Kata Containers`)** *(Why)*: For untrusted multi-tenant code or code-executing AI agents, even `seccomp` shares the host kernel. A sandboxed `RuntimeClass` adds an isolated user-space kernel (gVisor) or lightweight microVM (Kata) around each pod.
- **Verify (OSS CLI)**: `go version -m /usr/bin/containerd | grep -iE 'fips|boring'`, `stat -c "%a %U:%G" /run/containerd/containerd.sock`, `kubectl get runtimeclasses`.

### Layers 3–4: Control Plane, `etcd` & Kubelet
- Disable `--anonymous-auth=false` *(blocks unauthenticated API calls)*, `--profiling=false` *(removes debug endpoints that leak internal memory/stack data)*, and kubelet `readOnlyPort: 0` *(closes unauthenticated port `10255` that exposes every pod spec & env var on the node)*.
- Enforce TLS 1.2/1.3 + FIPS cipher suites, **[Kubernetes Audit Policy](https://kubernetes.io/docs/concepts/security/)**, and **`etcd` encryption at rest via KMS v2**.
- **Watch out for the FIPS Trap**: Setting FIPS TLS ciphers on upstream Go binaries is **not** FIPS compliant unless the binaries themselves are built with a CMVP-validated module ([Go 1.24+ native `GOFIPS140`](https://go.dev/doc/security/fips140), `GOEXPERIMENT=boringcrypto`, or Red Hat's OpenSSL-backed Go)!
- **Future-Proofing for Post-Quantum Crypto (PQC)**: Upgrade `etcd`/LUKS/KMS encryption to **AES-256** immediately (already quantum-safe), enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** ([Go `crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) / [Cloudflare PQC Blog](https://blog.cloudflare.com/tag/post-quantum/)) on Ingress & Go 1.24+ control planes to block "Harvest Now, Decrypt Later" attacks, and generate a **[CBOM](https://cyclonedx.org/capabilities/cbom/)** before migrating PKI/signing to **ML-DSA / LMS**.
- **How teams normally achieve it**: Deploy a FIPS-capable platform (**EKS GovCloud, AKS Gov, OpenShift FIPS, RKE2**) or **Cluster API / `kubeadm`** templates with FIPS-compiled K8s/etcd images, KMS v2 encryption provider, and `KubeletConfiguration` hardening.
- **Verify (OSS CLI)**: `kube-bench run --targets master,etcd,node`, `kubescape scan framework nsa`, `testssl.sh https://<apiserver>:6443`, `openssl s_client -connect host:443 -groups X25519MLKEM768`, `kubectl auth can-i --as=system:anonymous get pods` (`no`), `curl -sk https://<node-ip>:10250/pods` (`401`).

### Layer 5: Networking & Zero Trust ([NIST SP 800-207](https://csrc.nist.gov/publications/detail/sp/800-207/final))
- Enforce **default-deny `NetworkPolicy`** per namespace *(why: by default, Kubernetes is a flat, wide-open network where any compromised frontend pod can scan and attack every database, Redis, or admin pod in any namespace and exfiltrate data to the internet; default-deny flips it to "block everything unless explicitly allowlisted" — and requires a policy-enforcing CNI like Cilium or Calico)*, block cloud IMDS (`169.254.169.254` — *the cloud metadata endpoint attackers hit via SSRF to steal node IAM credentials!*), and adopt **[SPIFFE/SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/) + FIPS mTLS**.
- **Watch out for the CNI FIPS Trap**: WireGuard uses ChaCha20-Poly1305 (non-FIPS). For strict FIPS clusters, use **[Cilium IPSec (AES-GCM)](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/)** or Calico IPSec instead!
- **How teams normally achieve it**: Deploy **Cilium** (`encryption.type=ipsec`) or **Calico**, apply default-deny `NetworkPolicy` templates via GitOps per namespace, automate TLS with **`cert-manager`**, and add **Istio FIPS / Cilium + SPIRE** for workload identity and L7 mTLS.
- **Verify (OSS CLI)**: `kubectl get networkpolicies -A`, `cilium status --verbose`, `hubble observe --verdict DROPPED`, `testssl.sh https://<ingress>:443`.

### Layers 6–8: Admission, Supply Chain, Apps & AI Workloads
- Enforce **Pod Security Admission (`restricted`)**, native CEL `ValidatingAdmissionPolicy`, **[Kyverno](https://kyverno.io/docs/) + [Cosign](https://docs.sigstore.dev/)** signature verification, and **[Falco](https://falco.org/docs/)/[Tetragon](https://tetragon.io/docs/)** runtime detection.
- Ship Distroless/Iron Bank images with `syft` SBOMs, [`trivy`](https://trivy.dev/) CVE gates, `runAsNonRoot`, `readOnlyRootFilesystem` *(stops attackers from dropping malware/scripts onto disk)*, and `automountServiceAccountToken: false` *(stops pods from getting an unnecessary K8s API token attackers can steal)*.
- For **polyglot apps**, test Go 1.24's native `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only` ([Go FIPS Blog](https://go.dev/blog/fips140)), Java **BCFIPS**, Python **[OpenSSL 3 FIPS](https://docs.openssl.org/master/man7/fips_module/)**, and Node `--force-fips`.
- For **AI/LLM workloads**, ban unsafe Python Pickle weights in favor of **[SafeTensors](https://huggingface.co/docs/safetensors/index)**, generate **ML-BOMs**, isolate RAG vector DBs per tenant, and add prompt/PII guardrails.
- **How teams normally achieve it**: Standardize CI build templates (multi-stage Distroless + `syft` + `trivy` + `cosign` -> Harbor), roll out PSA `warn` -> `enforce` + Kyverno/CEL policies in GitOps, inject secrets via **Vault + ESO**, and run Falco/Tetragon DaemonSets.
- **Verify (OSS CLI)**: `trivy image <img@digest>`, `trivy config ./manifests/`, `syft <img@digest> -o spdx-json`, `cosign verify <img@digest>`, `gitleaks detect`, `kubectl get ns --show-labels | grep pod-security`, `tetra getevents -o compact`, `modelscan -p ./models/`, `GODEBUG=fips140=only ./app`.

### Layer 9: Observability & ConMon
- Ship K8s audit logs, `auditd`, and Falco alerts to an off-cluster tamper-evident SIEM **inside your Authorization Boundary** (critical for FISMA/FedRAMP!) and automate compliance evidence via **Trivy Operator**, **[Kubescape](https://kubescape.io/docs/)**, and **OSCAL ([MITRE SAF](https://saf.mitre.org/) / Lula)**.
- **How teams normally achieve it**: Deploy Fluent Bit / OpenTelemetry Collector DaemonSets forwarding logs to a write-once SIEM, pair with **Trivy Operator** / **Kubescape Operator** for continuous drift reports, and run **Lula / MITRE SAF** in CI to generate assessor-ready OSCAL / `.ckl` packages.
- **Verify (OSS CLI)**: `kubectl get vulnerabilityreports,configauditreports -A`, `trivy k8s --report summary cluster`, `lula validate -f oscal-component.yaml`, `cinc-auditor exec ...`.

---

### Primary Docs, Engineering Blogs & Video Evidence
- **Official Docs**: [Kubernetes Security Concepts](https://kubernetes.io/docs/concepts/security/) · [RHEL 9 Security Hardening](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index) · [Ubuntu Pro FIPS](https://documentation.ubuntu.com/security/compliance/fips/) & [Canonical USG](https://documentation.ubuntu.com/security/compliance/usg/) · [Go Native FIPS 140-3](https://go.dev/doc/security/fips140) · [OpenSSL 3 FIPS](https://docs.openssl.org/master/man7/fips_module/) · [Cilium IPSec](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/) · [SafeTensors](https://huggingface.co/docs/safetensors/index)
- **Engineering Blogs**: [Filippo Valsorda (Go FIPS & ML-KEM)](https://words.filippo.io/) · [Cloudflare Post-Quantum](https://blog.cloudflare.com/tag/post-quantum/) · [Red Hat Security](https://www.redhat.com/en/blog/channel/security) · [Canonical Security](https://canonical.com/blog/tag/security) · [Isovalent Blog](https://isovalent.com/blog/)
- **Video Walkthroughs**: [CNCF YouTube](https://www.youtube.com/@cncf) · [Isovalent YouTube](https://www.youtube.com/@isovalent) · [Red Hat YouTube](https://www.youtube.com/@RedHat) · [Canonical Ubuntu YouTube](https://www.youtube.com/@Ubuntu)

**8 hands-on labs, Go 1.24 `fips-inspector` (FIPS + PQC) CLI, Managed vs Self-Managed K8s FIPS Matrix & RHEL/Ubuntu/CAPI blueprints:**
👉 [github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)

*Up next in Part 3: Your phased execution roadmap (Quick Wins vs Long-Term Goals) and the exact open-source toolchain to get there fast.*
