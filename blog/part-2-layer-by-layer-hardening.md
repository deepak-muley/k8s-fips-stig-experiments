# Part 2: Securing Kubernetes Across All 10 Layers — Where FIPS, STIG, CIS & Zero Trust Apply

*Why setting `--tls-cipher-suites` alone is NOT FIPS compliance, why raw OS STIG breaks Kubernetes, and how to harden every layer from hardware to AI workloads.*

---

In Part 1, we decoded the compliance alphabet soup. Now let's answer the practical engineering question: **what actually changes at each layer of your Kubernetes platform?**

### Layers 0–1: Hardware, Boot & Linux OS
- Enable **UEFI Secure Boot**, **TPM 2.0**, and **LUKS/KMS disk encryption** (plus **Confidential GPUs** like NVIDIA Confidential Computing + AMD SEV-SNP/Intel TDX for sensitive AI models).
- Boot **RHEL 9 FIPS** or **Ubuntu Pro FIPS** (`fips=1` -> `/proc/sys/crypto/fips_enabled == 1`), enforce **SELinux/AppArmor**, configure `auditd` + AIDE, and bake **OpenSCAP / USG DISA STIG** profiles into immutable golden images.
- **Watch out for the OS STIG Trap**: Raw OS STIG disables `net.ipv4.ip_forward` and restricts execution under `/var`. Document your Kubernetes-required exceptions (`ip_forward=1`, `br_netfilter`, `/var/lib/containerd`) in your SSP and OpenSCAP tailoring file!

### Layer 2: Container Runtime (`containerd` / `CRI-O`)
- Run FIPS-compiled runtime binaries, `SystemdCgroup = true`, default `seccomp`, and restrict CRI socket permissions (`0660`).
- Use **gVisor** or **Kata Containers** (`RuntimeClass`) to sandbox untrusted multi-tenant pods or code-executing AI agents.

### Layers 3–4: Control Plane, `etcd` & Kubelet
- Disable `--anonymous-auth=false`, `--profiling=false`, and kubelet `readOnlyPort: 0`.
- Enforce TLS 1.2/1.3 + FIPS cipher suites, **Kubernetes Audit Policy**, and **`etcd` encryption at rest via KMS v2**.
- **Watch out for the FIPS Trap**: Setting FIPS TLS ciphers on upstream Go binaries is **not** FIPS compliant unless the binaries themselves are built with a CMVP-validated module (Go 1.24+ native `GOFIPS140`, `GOEXPERIMENT=boringcrypto`, or Red Hat's OpenSSL-backed Go)!
- **Future-Proofing for Post-Quantum Crypto (PQC)**: Upgrade `etcd`/LUKS/KMS encryption to **AES-256** immediately (already quantum-safe), enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** on Ingress & Go 1.24+ control planes to block "Harvest Now, Decrypt Later" attacks, and generate a **CBOM** before migrating PKI/signing to **ML-DSA / LMS**.

### Layer 5: Networking & Zero Trust (NIST SP 800-207)
- Enforce default-deny `NetworkPolicy` per namespace, block cloud IMDS (`169.254.169.254`), and adopt **SPIFFE/SPIRE + FIPS mTLS**.
- **Watch out for the CNI FIPS Trap**: WireGuard uses ChaCha20-Poly1305 (non-FIPS). For strict FIPS clusters, use **Cilium or Calico IPSec (AES-GCM)** instead!

### Layers 6–8: Admission, Supply Chain, Apps & AI Workloads
- Enforce **Pod Security Admission (`restricted`)**, native CEL `ValidatingAdmissionPolicy`, **Kyverno + Cosign** signature verification, and **Falco/Tetragon** runtime detection.
- Ship Distroless/Iron Bank images with `syft` SBOMs, `trivy` CVE gates, `runAsNonRoot`, `readOnlyRootFilesystem`, and `automountServiceAccountToken: false`.
- For **polyglot apps**, test Go 1.24's native `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only` (hard-blocks non-FIPS MD5/RC4 while supporting FIPS 203 `ML-KEM`!), Java **BCFIPS**, Python **OpenSSL 3 FIPS**, and Node `--force-fips`.
- For **AI/LLM workloads**, ban unsafe Python Pickle weights in favor of **SafeTensors**, generate **ML-BOMs**, isolate RAG vector DBs per tenant, and add prompt/PII guardrails.

### Layer 9: Observability & ConMon
- Ship K8s audit logs, `auditd`, and Falco alerts to an off-cluster tamper-evident SIEM **inside your Authorization Boundary** (critical for FISMA/FedRAMP!) and automate compliance evidence via **Trivy Operator**, **Kubescape**, and **OSCAL (Lula)**.

---

**8 hands-on labs, Go 1.24 `fips-inspector` (FIPS + PQC) CLI, Managed vs Self-Managed K8s FIPS Matrix & RHEL/Ubuntu/CAPI blueprints:**
👉 [github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments)

*Up next in Part 3: Your phased execution roadmap (Quick Wins vs Long-Term Goals) and the exact open-source toolchain to get there fast.*
