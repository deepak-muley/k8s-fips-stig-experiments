# Official Kubernetes Security Concepts Companion Guide

A practical, beginner-friendly guide to the core security concepts published in the official **[Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)** — filling in the critical Kubernetes-native traps (API server bypasses, RBAC escalation footguns, Secrets `tmpfs` vs env vars, ServiceAccount tokens, Multi-Tenancy, and the removed `PodSecurityPolicy`) that trip up even experienced engineers.

---

## 1. The 4C's of Cloud Native Security -> Mapped to Our 10-Layer Model

Upstream Kubernetes organizes security into the **[4C's of Cloud Native Security](https://kubernetes.io/docs/concepts/security/cloud-native-security/)** — each outer layer protects the ones inside it:

| Kubernetes 4C Layer | Core Responsibility | Mapped to Our 10-Layer Model (`docs/01`) |
| :--- | :--- | :--- |
| **1. Cloud** *(or Bare-Metal / Datacenter)* | VPC isolation, KMS/HSM roots, UEFI Secure Boot, TPM 2.0, encrypted disks, IAM boundaries | **L0** (Hardware/Boot) & **L1** (Host Linux OS) |
| **2. Cluster** | Hardened `kube-apiserver`, `etcd` encryption, `kubelet`, RBAC, Admission (PSA/CEL/Kyverno), NetworkPolicies, Audit Logging | **L3** (Control Plane/`etcd`), **L4** (`kubelet`), **L5** (Networking), **L6** (Admission/Runtime), **L9** (ConMon) |
| **3. Container** | Minimal Distroless images, SBOM/CVE scanning, Cosign signing, `seccomp`, non-root, read-only rootfs, runtime sandboxing | **L2** (Container Runtime) & **L7** (Supply Chain) |
| **4. Code** | Secure app code, TLS/FIPS/PQC crypto, input validation, least-privilege secrets, dependency hygiene, LLM guardrails | **L8** (Applications, Secrets & AI Workloads) |

---

## 2. API Server Bypass Risks (The Silent Security Blind Spot)

Official docs: **[API Server Bypass Risks](https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/)**

Every Kubernetes RBAC rule, Pod Security Admission (`restricted`) policy, Kyverno/CEL check, and Kubernetes Audit Log **only runs when requests pass through `kube-apiserver`**. If an attacker reaches an underlying component directly, **all of those controls are completely bypassed!**

| Bypass Path | What Happens If Exposed | How Teams Prevent It | OSS CLI Verification |
| :--- | :--- | :--- | :--- |
| **Direct `etcd` Access** (`2379`) | Attacker reads/modifies every Secret, ServiceAccount token, and RBAC binding directly — zero K8s audit log! | Mutual TLS (`--client-cert-auth=true`) with a **dedicated etcd CA**, firewall `2379` strictly to `kube-apiserver`, encrypt secrets via KMS v2 | `kube-bench run --targets etcd` |
| **Direct `kubelet` API** (`10250` / `10255`) | Attacker runs `exec` in any pod on the node or reads pod specs/env vars without touching `kube-apiserver` | `authentication.anonymous.enabled: false`, `authorization.mode: Webhook`, `readOnlyPort: 0`, firewall `10250` to control plane only | `curl -sk https://<node-ip>:10250/pods` (must return `401`) |
| **Static Pod Manifests** (`/etc/kubernetes/manifests/`) | Anyone who can write a YAML file into this host directory forces `kubelet` to run a privileged pod — bypassing PSA/Kyverno! | `0600 root:root` permissions, immutable OS images, AIDE file integrity monitoring, `auditd` watch rules | `stat -c "%a %U:%G" /etc/kubernetes/manifests` |
| **CRI Socket** (`/run/containerd/containerd.sock`) | Anyone who can write to the socket can spawn a privileged host-root container outside Kubernetes entirely | `0660 root:root`, block `hostPath` mounts via PSA `restricted` | `stat -c "%a %U:%G" /run/containerd/containerd.sock` |

---

## 3. RBAC Good Practices & Privilege-Escalation Footguns

Official docs: **[RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)** · **[Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)**

Many teams think *"We didn't grant `cluster-admin`, so we're safe."* In reality, several narrower RBAC permissions are **equivalent to `cluster-admin`** because they allow instant privilege escalation:

- **`impersonate`** on users/groups/serviceaccounts -> Act as `system:masters` directly.
- **`bind` / `escalate`** on `Roles` / `ClusterRoles` -> Create or bind a higher-privileged role than you hold.
- **`create` on `serviceaccounts/token` (`TokenRequest`)** -> Mint valid tokens for powerful ServiceAccounts in that namespace (or cluster-wide).
- **`create` on `pods` (without strict PSA)** -> Launch a pod mounting a privileged ServiceAccount or host path.
- **`pods/exec` & `pods/attach`** -> Shell into an existing pod and steal its ServiceAccount token, mounted secrets, or database credentials.
- **`nodes/proxy`** -> Talk directly to the node's `kubelet` API, bypassing pod-level RBAC and audit visibility!
- **`create`/`update` on `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration`** -> Intercept or mutate every API request (and steal secrets in flight).
- **`approve` on `certificatesigningrequests` (`CSR`)** -> Issue yourself a client certificate belonging to `system:masters`.
- **`get`/`list`/`watch` on `secrets` cluster-wide** -> Harvest every credential and legacy token in the cluster.

**Verify with OSS CLIs:**
```bash
# Check who has dangerous escalation verbs across the cluster:
kubectl who-can impersonate users -A
kubectl who-can create pods/exec -A
kubectl who-can get secrets -A
kubectl who-can create mutatingwebhookconfigurations
# Or visualize entire RBAC blast radius:
rbac-tool who-can get secrets
```

---

## 4. Secrets Good Practices (`tmpfs` Volumes vs Environment Variables)

Official docs: **[Good Practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)**

1. **Base64 is NOT encryption**: Kubernetes `Secrets` are stored in `etcd` as unencrypted base64 unless you configure `--encryption-provider-config` (**KMS v2** recommended).
2. **Mount Secrets as `tmpfs` volumes — NOT environment variables**:
   - *Why*: Environment variables (`envFrom` / `secretKeyRef`) are inherited by child processes, dumped into `/proc/<pid>/environ`, and frequently leaked verbatim in crash reports, debug endpoints, and APM/error-tracking tools!
   - *How*: Mount secrets via a read-only `volumeMount` (Kubernetes backs `Secret` volumes with in-memory `tmpfs` so they never hit disk) or use the **Secrets Store CSI Driver** / **Vault Agent Injector** / **External Secrets Operator**.
3. **Avoid granting `list` or `watch` on `Secrets`**: Grant `get` on specific named Secrets (`resourceNames`) only where needed — `list`/`watch` lets a compromised controller dump *every* secret in the namespace.
4. **Never commit raw `Secret` YAML to Git**: Use **External Secrets Operator (ESO)**, **Vault/OpenBao**, **SOPS**, or **Sealed Secrets**.

---

## 5. Service Accounts & Bound Short-Lived Projected Tokens

Official docs: **[Managing Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/)**

- **Do NOT use legacy long-lived Secret-based SA tokens** (`kubernetes.io/service-account-token` Secrets that never expire). Since Kubernetes v1.24+, Kubernetes stopped auto-creating them — never recreate them manually unless a legacy system has no alternative.
- **Use Bound, Time-Limited Projected Tokens (`TokenRequest` API)**: Modern Kubernetes mounts short-lived (default 1h), audience-bound, auto-rotated tokens tied to the specific Pod lifecycle (invalidated immediately when the Pod terminates).
- **Disable automounting by default**: Set `automountServiceAccountToken: false` on every `ServiceAccount` and `Pod` that does not call the Kubernetes API (90%+ of application workloads!).
- **Use dedicated ServiceAccounts per workload** (never reuse the `default` ServiceAccount) and federate to cloud IAM via **AWS EKS Pod Identity / IRSA**, **Azure Workload Identity**, or **GKE Workload Identity** instead of static cloud access keys.

**Verify:**
```bash
# Flag any legacy non-expiring ServiceAccount token Secrets still sitting in the cluster:
kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token
```

---

## 6. Multi-Tenancy Security (Soft vs Hard Isolation)

Official docs: **[Multi-Tenancy](https://kubernetes.io/docs/concepts/security/multi-tenancy/)**

How strongly you isolate tenants depends on trust boundaries and compliance mandates (**FedRAMP, DoD IL4–IL6, PCI-DSS CDE, GDPR, Multi-Tenant SaaS**):

| Isolation Tier | Architecture | What It Protects Against | Best Fit |
| :--- | :--- | :--- | :--- |
| **Soft Multi-Tenancy** *(Namespace Isolation)* | Shared cluster + per-tenant Namespaces, strict **RBAC**, default-deny **NetworkPolicies**, **PSA `restricted`**, **`ResourceQuota` + `LimitRange`**, **`PriorityClass`**, and separate StorageClasses | Accidental cross-team interference, noisy-neighbor CPU/memory/GPU exhaustion, basic lateral movement | Internal teams within the same trust/compliance boundary |
| **Medium / Virtual Control Plane** | **Virtual Clusters (`vCluster`)** + dedicated **Node Pools** (taints/tolerations) + **gVisor/Kata** `RuntimeClass` | Tenant API/CRD conflicts, kernel escape via sandboxed runtime, noisy neighbors | Multi-team SaaS / Dev platforms needing tenant cluster-admin UX |
| **Hard Multi-Tenancy** *(Dedicated Clusters)* | Separate Kubernetes cluster (often separate cloud account/VPC) per tenant or compliance boundary (e.g., via **Cluster API**) | Control-plane/API-server zero-days, shared `etcd` blast radius, strict audit boundary separation | **FedRAMP / DoD IL4–IL6**, **PCI-DSS CDE**, untrusted external SaaS tenants, sovereign EU data residency |

---

## 7. PodSecurityPolicy (PSP) Was Removed in Kubernetes v1.25

Official docs: **[Pod Security Policies (Removed)](https://kubernetes.io/docs/concepts/security/pod-security-policy/)**

If you read older CIS/STIG guides or blog posts recommending `PodSecurityPolicy` (PSP): **PSP was deprecated in v1.21 and completely removed in Kubernetes v1.25.**
- **Modern Replacement**:
  1. Built-in **[Pod Security Admission (PSA)](https://kubernetes.io/docs/concepts/security/pod-security-admission/)** enforcing the **[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)** (`restricted` / `baseline`).
  2. Native **[`ValidatingAdmissionPolicy` (CEL)](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)** for fast, zero-webhook org rules.
  3. **[Kyverno](https://kyverno.io/docs/)** or **OPA Gatekeeper** for mutations, complex validation, and Cosign signature verification.
- See [`labs/03-policy-and-admission/README.md`](../labs/03-policy-and-admission/README.md) for runnable examples of all three.

---

## 8. Official Kubernetes Security Checklists, Linux Kernel Constraints & Windows Nodes

- **[Cluster Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)** & **[Kubernetes Hardening Guide](https://kubernetes.io/docs/concepts/security/hardening-guide/)** — Official SIG Security checklist for AuthN/AuthZ, control plane, scheduler, and multi-tenancy.
- **[Application Security Checklist](https://kubernetes.io/docs/concepts/security/application-security-checklist/)** — Official developer checklist covering container images, non-root execution, read-only filesystems, secrets hygiene, and network segmentation.
- **[Linux Security](https://kubernetes.io/docs/concepts/security/linux-security/)** & **[Linux Kernel Security Constraints](https://kubernetes.io/docs/concepts/security/linux-kernel-security-constraints/)** — Explains how Linux namespaces, cgroups, capabilities, SELinux/AppArmor, seccomp, and User Namespaces work — and important kernel limits (such as **namespaced vs non-namespaced `sysctl` parameters**, where unsafe `sysctl`s affect the entire node and must remain blocked by PSA `restricted`).
- **[Security For Windows Nodes](https://kubernetes.io/docs/concepts/security/windows-security/)** — If your cluster runs Windows worker nodes: never allow `hostProcess: true` containers for untrusted workloads, use **gMSA** (Group Managed Service Accounts) instead of plaintext Active Directory credentials, set `runAsUserName` to a non-Administrator user, and enable Windows OS FIPS mode via Group Policy (`System cryptography: Use FIPS compliant algorithms`).
