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

## 5. Deep Dive: OpenSCAP (`oscap`), Ubuntu Pro & Canonical USG (`usg`)

Both **RHEL 9** and **Ubuntu Pro LTS** rely on the **SCAP (Security Content Automation Protocol)** ecosystem to automate OS-level DISA STIG and CIS compliance inside Packer / Kubernetes Image Builder pipelines and ongoing Continuous Monitoring (ConMon).

### How OpenSCAP (`oscap`) Works Under the Hood
**OpenSCAP** is a NIST-certified, open-source SCAP 1.3 engine. Understanding its 4 core artifacts demystifies every OS compliance scan:

| SCAP Component | Role | Practical Example |
| :--- | :--- | :--- |
| **XCCDF** *(Checklist & Profile)* | Defines compliance profiles (`disa_stig`, `cis_level1_server`, `cis_level2_server`), rule metadata, CAT I/II/III severities, and scoring | `xccdf_org.ssgproject.content_profile_stig` |
| **OVAL** *(Automated Checks)* | Machine-readable inspection logic that checks kernel `sysctl` values, file permissions, mount flags, PAM/SSH configs, and installed packages | Checks `/proc/sys/crypto/fips_enabled == 1` |
| **Source DataStream (`*-ds.xml`)** | Single bundled XML containing XCCDF + OVAL + bash/Ansible remediation snippets (maintained upstream by **ComplianceAsCode / `scap-security-guide`**) | `/usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml` |
| **Tailoring File (`tailoring.xml`)** | An overlay XML that selectively **disables or customizes rules** *without* editing the signed vendor benchmark — every Kubernetes exception is diffable and auditable for your SSP | Unselects `sysctl_net_ipv4_ip_forward` (required for K8s CNI) |
| **ARF / XCCDF Results & HTML** | Human-readable HTML report + machine-readable XML results (convertible to DISA STIG Viewer `.ckl` or **OSCAL** via **MITRE SAF** `saf convert`) | `/var/log/oscap/rhel9-stig-report.html` |

### What Is Ubuntu Pro?
Standard free **Ubuntu LTS** (22.04 / 24.04) does **not** include NIST CMVP-validated FIPS cryptographic modules or DISA STIG automation. **Ubuntu Pro** is Canonical's enterprise security/compliance subscription on top of Ubuntu LTS (free for up to 5 personal machines; commercial or cloud-marketplace Pro AMIs/VMs for AWS/Azure/GCP/GovCloud) that unlocks:

1. **CMVP-Validated FIPS 140-2 / FIPS 140-3 Streams**: Replaces the stock kernel, OpenSSL, OpenSSH, Libgcrypt, and StrongSwan with FIPS-validated builds:
   - `pro enable fips` — Strict **frozen** CMVP-certified package snapshot. Required only when an authorizing official strictly mandates zero post-certification package drift (trade-off: non-FIPS CVEs may lag).
   - `pro enable fips-updates` — **Recommended by Canonical for most FedRAMP / enterprise Kubernetes nodes**: builds on the CMVP-validated modules while continuing to ship critical CVE security patches so you meet 30/90/180-day `RA-5` / `SI-2` remediation SLAs.
   - `pro enable fips-preview` — Pre-certification testing stream for newer Ubuntu LTS releases (e.g., Ubuntu 24.04 LTS transitioning through NIST CMVP FIPS 140-3 validation).
2. **Canonical USG (`pro enable usg`)**: Canonical's supported CIS & DISA STIG compliance automation tool.
3. **ESM (`esm-infra` + `esm-apps`)**: 10–12 years of CVE security patching across both `main` and `universe` packages.
4. **Kernel Livepatch**: Applies critical Linux kernel CVE patches in memory without rebooting (though immutable node image rebuilds via Packer/Image Builder remain best practice for Kubernetes).

### What Is Canonical USG (`usg` — Ubuntu Security Guide)?
**USG is Canonical's official wrapper around OpenSCAP (`oscap`)** specifically curated and tested for Ubuntu Pro LTS. Instead of locating raw SCAP DataStream XML paths and assembling long `oscap` flags manually, `usg` provides a clean, supported CLI workflow:

```bash
# 1. Attach Ubuntu Pro and enable FIPS + USG (in Packer / Image Builder VM)
sudo pro attach "${UBUNTU_PRO_TOKEN}"
sudo pro enable fips-updates --assume-yes
sudo pro enable usg --assume-yes
sudo apt-get update && sudo apt-get install -y usg

# 2. Generate an editable Kubernetes-safe tailoring XML file from the DISA STIG profile
sudo usg generate-tailoring disa_stig /etc/usg/k8s-stig-tailoring.xml

# 3. Review/edit /etc/usg/k8s-stig-tailoring.xml to carve out documented K8s exceptions
#    (e.g., net.ipv4.ip_forward=1, /var/lib/containerd exec, K8s/CNI firewall ports, SSH keys)

# 4. Generate a reviewable bash remediation script (preferred for golden image pipelines)
sudo usg generate-fix --tailoring-file /etc/usg/k8s-stig-tailoring.xml --output /tmp/fix-k8s-stig.sh
# Or apply directly during immutable image build (NEVER blindly on a live K8s node!):
sudo usg fix --tailoring-file /etc/usg/k8s-stig-tailoring.xml

# 5. Audit against your K8s-tailored DISA STIG profile (writes HTML + XML to /var/lib/usg/)
sudo usg audit --tailoring-file /etc/usg/k8s-stig-tailoring.xml
```

> **Supported USG Profiles**: `disa_stig`, `cis_level1_server`, `cis_level2_server`, `cis_level1_workstation`, and `cis_level2_workstation`.

### Example: Kubernetes Tailoring Exceptions (XML Snippet)
Never edit the vendor SCAP DataStream directly. Instead, unselect Kubernetes-conflicting rules in your version-controlled tailoring file and cross-reference each exception in your **System Security Plan (SSP)**:

```xml
<!-- Example excerpts inside a generated OpenSCAP / USG tailoring XML -->
<!-- Required for Kubernetes pod/Service routing and CNI networking (SSP Exception K8S-OS-01) -->
<xccdf:select idref="xccdf_org.ssgproject.content_rule_sysctl_net_ipv4_ip_forward" selected="false"/>

<!-- Required for containerd/kubelet overlay execution under /var/lib/containerd (SSP Exception K8S-OS-02) -->
<xccdf:select idref="xccdf_org.ssgproject.content_rule_mount_option_var_noexec" selected="false"/>

<!-- Allow CNI/kube-proxy firewall management if using Cilium/Calico/kube-proxy rules (SSP Exception K8S-OS-03) -->
<xccdf:select idref="xccdf_org.ssgproject.content_rule_service_ufw_enabled" selected="false"/>
```

### RHEL 9 OpenSCAP vs Ubuntu Pro USG (Side-by-Side)

| Dimension | RHEL 9 + OpenSCAP (`oscap`) | Ubuntu Pro LTS + USG (`usg`) |
| :--- | :--- | :--- |
| **Underlying Engine** | OpenSCAP (`openscap-scanner` + `scap-security-guide`) | OpenSCAP wrapped by Canonical's `usg` CLI |
| **Enable FIPS** | `fips-mode-setup --enable` + `update-crypto-policies --set FIPS` + reboot | `pro enable fips-updates` (or `fips`) + reboot |
| **MAC System** | **SELinux** (`enforcing`) | **AppArmor** (`enforcing`) |
| **Audit Command** | `oscap xccdf eval --profile ... --tailoring-file ... --report ... ssg-rhel9-ds.xml` | `sudo usg audit --tailoring-file k8s-stig-tailoring.xml` |
| **Golden Image Remediation** | `oscap xccdf generate fix --fix-type bash/ansible ...` (or `--remediate`) | `sudo usg generate-fix --tailoring-file ...` (or `sudo usg fix --tailoring-file ...`) |
| **Report Location** | Explicit `--results` (XML) & `--report` (HTML) paths | Default `/var/lib/usg/usg-report-*.html` & `usg-results-*.xml` |
| **K8s Operator Integration** | Native on **OpenShift Compliance Operator**; Packer/Image Builder for CAPI/EKS/RKE2 | Packer/Image Builder for **CAPI / EKS / AKS / GKE / RKE2** Ubuntu Pro FIPS node images |

**Primary Official Evidence & Documentation:**
- [OpenSCAP Official Portal](https://www.open-scap.org/) · [Red Hat RHEL 9 Security Hardening Guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index) · [DISA Cyber Exchange STIG Library](https://public.cyber.mil/stigs/)
- [Ubuntu Pro](https://ubuntu.com/pro) · [Canonical Ubuntu Pro FIPS Docs](https://documentation.ubuntu.com/security/compliance/fips/) · [Canonical USG (`usg`) Docs](https://documentation.ubuntu.com/security/compliance/usg/) · [MITRE SAF](https://saf.mitre.org/)

---

## 6. How to Run Automated Checks Locally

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
# RHEL 9 DISA STIG Evaluation (add --tailoring-file /etc/oscap/k8s-tailoring.xml in production)
oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_stig \
  --results /tmp/stig-results.xml \
  --report /tmp/stig-report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Ubuntu 22.04/24.04 Pro DISA STIG Evaluation (use --tailoring-file on K8s nodes)
sudo usg audit disa_stig
```

### Try the Before/After Comparison Lab
Compare baseline vs hardened scores in [`labs/02-kind-hardened-cluster/README.md`](../labs/02-kind-hardened-cluster/README.md).
