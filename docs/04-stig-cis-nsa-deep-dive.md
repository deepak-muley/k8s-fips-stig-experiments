# DISA STIG, CIS Benchmarks & NSA/CISA Deep Dive

Three technical hardening guides dominate Kubernetes security engineering: **DISA STIG**, **CIS Benchmarks**, and the **NSA/CISA Kubernetes Hardening Guide**. Knowing how they differ — and how to automate checking all three — saves weeks of manual work.

---

## 1. Side-by-Side Comparison

| Dimension | DISA STIG | CIS Benchmarks | NSA / CISA Hardening Guide |
| :--- | :--- | :--- | :--- |
| **Publisher** | Defense Information Systems Agency (US DoD) | Center for Internet Security | NSA & CISA |
| **Primary Audience** | US DoD (IL2–IL6), Defense Contractors, Federal Agencies | Commercial Enterprises, Regulated Industries, Cloud Providers | Federal + Critical Infrastructure + Cloud-Native Teams |
| **Structure** | Vulnerability IDs (`V-242xxx`), Severity **CAT I (High)**, **CAT II (Medium)**, **CAT III (Low)** | Numbered sections (`1.2.1` etc.), **Level 1** (baseline) & **Level 2** (defense-in-depth), Scored vs Not Scored | Architectural domains: Pod Security, Network Hardening, AuthN/AuthZ, Logging, Threat Modeling, Upgrades |
| **Scope** | OS STIG (RHEL 9, Ubuntu 22.04) + Container Platform SRG + Kubernetes STIG (V2Rx) | OS Benchmark + Docker/containerd Benchmark + K8s Benchmark (plus EKS/AKS/GKE/RKE2/OCP) | Cluster & Workload Architecture |
| **Primary Automation Tools** | OpenSCAP (`oscap`), Ubuntu `usg`, CINC Auditor / MITRE SAF, Ansible Lockdown | `kube-bench`, `kubescape`, `trivy` | `kubescape`, `trivy`, Kyverno / OPA Gatekeeper |

---

## 2. DISA STIG Breakdown

### Severity Categories
- **CAT I (High)**: Directly enables unauthorized root/admin access or complete compromise (e.g., anonymous auth enabled on API server, insecure HTTP port open, missing TLS on etcd, plaintext password auth). **Blocks ATO immediately.**
- **CAT II (Medium)**: Enables lateral movement, privilege escalation, or weak auditability (e.g., missing audit policy, profiling enabled, overly broad file permissions, weak TLS ciphers, missing etcd encryption at rest).
- **CAT III (Low)**: Hygiene and defense-in-depth findings (e.g., banner text, minor log rotation parameters).

### Key Kubernetes STIG Controls (V2Rx Examples)
- `V-242376` / `V-242378`: Control plane components must use TLS 1.2+ with FIPS-validated cipher suites.
- `V-242382`: Remove/restrict default service accounts and isolate workloads with NetworkPolicies.
- `V-242386` / `V-242391`: Disable `--anonymous-auth=false` on API server and kubelet.
- `V-242393` / `V-242394`: Disable `--profiling=false` on API server, controller-manager, and scheduler.
- `V-242402` / `V-242403`: Configure API server `--audit-policy-file`, `--audit-log-maxage=30`, `--audit-log-maxbackup=10`, `--audit-log-maxsize=100`.
- `V-242415`: Encrypt Kubernetes secrets at rest in `etcd` (`--encryption-provider-config`).
- `V-242436` / `V-242438`: Restrict privileged containers and enforce RBAC least privilege.
- `V-242445`–`V-242466`: Strict `0600`/`0644` `root:root` ownership on `/etc/kubernetes/manifests/*`, `/etc/kubernetes/pki/*`, `admin.conf`, `kubelet.conf`, and `/var/lib/etcd` (`0700`).

### OS STIG + Kubernetes Compatibility Gotchas
Applying a raw RHEL 9 or Ubuntu STIG blindly **breaks Kubernetes** unless you apply known Kubernetes-safe exceptions (documented in your SSP/POA&M):
1. **`net.ipv4.ip_forward = 1` and `net.bridge.bridge-nf-call-iptables = 1`**: OS STIG wants IP forwarding disabled (`0`), but Kubernetes CNI pod networking requires `1`.
2. **`fapolicyd` / `noexec` on `/var`**: Container runtimes execute container binaries/overlays from `/var/lib/containerd` and `/var/lib/kubelet`; `/var/lib/containerd` cannot be mounted `noexec`.
3. **Firewall rules (`firewalld`/`ufw`)**: Must allow Kubernetes API (`6443`), etcd (`2379–2380`), kubelet (`10250`), CNI VXLAN/BGP/IPSec ports, and NodePort ranges.
4. **USB/kernel module blacklists**: Do not blacklist `overlay`, `br_netfilter`, or `ip_tables`/`nf_tables` kernel modules needed by containerd and kube-proxy/Cilium.

---

## 3. CIS Kubernetes Benchmark Breakdown

Organized into 5 sections (verified automatically by `kube-bench`):
1. **Section 1 — Control Plane Components**: API server flags (`1.2.x`), controller-manager (`1.3.x`), scheduler (`1.4.x`), manifest & PKI file permissions (`1.1.x`).
2. **Section 2 — etcd**: Client/peer cert auth (`2.1`–`2.6`), separate CA (`2.7`), no auto-TLS.
3. **Section 3 — Control Plane Configuration**: Client auth methods (`3.1`), Audit Policy coverage (`3.2`).
4. **Section 4 — Worker Nodes**: Kubelet file permissions (`4.1.x`), kubelet runtime config (`4.2.x`: anonymous auth off, webhook authz, `readOnlyPort: 0`, `protectKernelDefaults: true`, certificate rotation, FIPS TLS ciphers).
5. **Section 5 — Policies**: RBAC & Service Accounts (`5.1.x`), Pod Security Standards (`5.2.x`), NetworkPolicies & CNI (`5.3.x`), Secrets Management (`5.4.x`), Extensible Admission Control (`5.5.x`), General Policies (`5.7.x` — avoid `default` namespace, apply `seccomp` & `SecurityContext`).

---

## 4. NSA / CISA Kubernetes Hardening Guide

Focuses on **architecture & operational resilience** (verified automatically by `kubescape scan framework nsa`):
1. **Kubernetes Pod Security**: Non-root containers, immutable root filesystems (`readOnlyRootFilesystem: true`), drop `ALL` capabilities, disallow privilege escalation, block `hostPID`/`hostIPC`/`hostNetwork`/`hostPath`.
2. **Network Separation & Hardening**: Default-deny NetworkPolicies, encrypted CNI/control-plane traffic, isolated control plane, private registries.
3. **Authentication & Authorization**: Strong OIDC/client-cert AuthN (no static token files), least-privilege RBAC, `automountServiceAccountToken: false` by default.
4. **Audit Logging & Threat Detection**: Comprehensive API audit policy + off-cluster immutable log storage + runtime anomaly detection.
5. **Upgrading & Application Security Practices**: Stay within supported Kubernetes N-2 versions, scan images/manifests in CI, run regular pen tests & vulnerability management.

---

## 5. How to Run Automated Checks Locally

### Run `kube-bench` (CIS Kubernetes)
```bash
# On a real node or inside a Kind control-plane container:
docker exec k8s-sec-hardened-control-plane kube-bench run --targets master,node,etcd,policies
# Or run as a Kubernetes Job on any cluster:
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
```

### Run `kubescape` (NSA/CISA, MITRE ATT&CK, CIS)
```bash
# Scan live cluster against NSA/CISA framework
kubescape scan framework nsa

# Scan live cluster against MITRE ATT&CK framework
kubescape scan framework mitre

# Scan local YAML manifests before deployment (no cluster needed!)
kubescape scan framework nsa labs/03-policy-and-admission/workloads/
```

### Run OpenSCAP (`oscap`) on RHEL 9 / `usg` on Ubuntu Pro
```bash
# RHEL 9 DISA STIG Evaluation
oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_stig \
  --results /tmp/stig-results.xml \
  --report /tmp/stig-report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Ubuntu 22.04/24.04 Pro DISA STIG Evaluation
sudo usg audit disa_stig
```

### Try the Before/After Comparison Lab
Compare baseline vs hardened scores in [`labs/02-kind-hardened-cluster/README.md`](../labs/02-kind-hardened-cluster/README.md).
