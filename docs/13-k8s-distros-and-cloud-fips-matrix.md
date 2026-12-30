# Managed vs Self-Managed Kubernetes: FIPS, STIG & Compliance Responsibility Matrix

One of the first architectural decisions for federal or regulated teams is **which Kubernetes distribution or cloud service to run**. Even on a FedRAMP High managed cloud service (like AWS EKS GovCloud or Azure AKS Government), **compliance is a shared responsibility** — the cloud provider secures the control plane, while *you* still own worker OS STIGs, NetworkPolicies, Pod Security, secrets, supply chain, and application FIPS.

---

## 1. Distribution & Managed Cloud Comparison

| Platform / Distribution | Control Plane FIPS 140-3 | Worker OS FIPS & DISA STIG | `etcd` Encryption (KMS v2) | Air-Gap / Disconnected Support | FedRAMP / DoD IL Readiness | What You Still Own |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS EKS (GovCloud US)** | **Inherited** (AWS-managed FIPS API endpoints in GovCloud) | **Customer-managed** (use AWS Bottlerocket FIPS AMI or custom RHEL 9 / AL2023 FIPS + STIG AMI) | Built-in Envelope Encryption with **AWS KMS FIPS** | Limited (AWS Outposts / Snow / GovCloud private endpoints) | FedRAMP High, DoD **IL4 / IL5** (GovCloud) | Worker AMI hardening, CNI IPSec FIPS, PSA/Kyverno, RBAC, SIEM, app FIPS, Supply Chain |
| **Azure AKS (Azure Government)** | **Inherited** (Azure Gov FIPS endpoints) | **Customer-managed** (enable `--enable-fips-image` node pools + custom STIG/CIS hardening) | Built-in KMS integration with **Azure Key Vault Managed HSM** | Limited (Azure Stack Hub / Disconnected Ops) | FedRAMP High, DoD **IL4 / IL5** (IL6 via Azure Gov Secret) | Node STIG tailoring, NetworkPolicies, PSA/Gatekeeper, ACR signing, app FIPS |
| **GCP GKE (Assured Workloads)** | **Inherited** (GKE control plane in Assured Workloads / FIPS regions) | **Customer-managed** (COS / Ubuntu Pro FIPS node pools) | Application-layer secrets encryption with **Cloud KMS / Cloud HSM** | GDC Air-Gapped (separate sovereign offering) | FedRAMP High, DoD **IL4 / IL5** | Node STIG, Dataplane V2/NetworkPolicies, Binary Authorization, app FIPS |
| **Red Hat OpenShift (OCP FIPS Mode)** | **Built-in** (`fips: true` at install; Go binaries compiled with Red Hat OpenSSL FIPS backend) | **Built-in RHCOS FIPS** + **Compliance Operator** (automated OpenSCAP DISA STIG/CIS) | Built-in `etcd` AES-GCM / AES-CBC + KMS v2 | **First-class** (`oc-mirror`, disconnected operators) | Widely used across FedRAMP High, DoD **IL4 / IL5 / IL6** | Cluster policies, SCC/PSA tuning, app FIPS, external SIEM, image supply chain |
| **Rancher RKE2 (RKE Government)** | **Built-in** (BoringCrypto / FIPS Go binaries + CIS/STIG profile `--profile cis` / `stig`) | **Customer-managed** (RHEL 9 FIPS / SLE Micro FIPS / Ubuntu Pro FIPS) | Supported (`encryption-provider-config` + KMS v2) | **First-class** (air-gap tarball + Hauler/Harbor) | Purpose-built for US Federal & DoD **IL4 / IL5 / IL6** | Host OS FIPS/STIG, CNI IPSec, admission policies, app FIPS, ConMon |
| **Cluster API (CAPI) / NKP / Self-Managed `kubeadm`** | **Customer-managed** (must deploy FIPS-compiled K8s/etcd images & hardened CAPI templates — see [`blueprints/cluster-api/`](../blueprints/cluster-api/)) | **Customer-managed** (Packer / Image Builder RHEL 9 or Ubuntu Pro FIPS + OpenSCAP STIG) | **Customer-managed** (KMS v2 plugin + Vault/Cloud HSM) | **First-class** (full control over private Harbor/Zarf mirrors & internal PKI) | Full portability across bare-metal, sovereign cloud, DoD **IL5 / IL6**, and multi-cloud | **Everything** above hypervisor/bare-metal — maximum portability & sovereignty |

---

## 2. Shared Responsibility Cheat Sheet (Managed vs Self-Managed)

| Layer | Managed Gov Cloud (EKS / AKS / GKE) | Self-Managed / On-Prem (OpenShift / RKE2 / CAPI / kubeadm) |
| :--- | :--- | :--- |
| **L0: Physical, Hardware, Hypervisor** | **Inherited** from Cloud CSP | **Customer / Data Center** (TPM 2.0, UEFI Secure Boot, physical security) |
| **L1: Worker Node OS (FIPS & STIG)** | **Shared / Customer** (select FIPS AMI + apply STIG/CIS) | **Customer** (Packer golden images + OpenSCAP/USG) |
| **L2: Container Runtime** | **Shared** (configured via node AMI) | **Customer** (FIPS `containerd`/`CRI-O`, `seccomp`, gVisor/Kata) |
| **L3: Control Plane & `etcd`** | **Inherited** from CSP (you enable audit logs & KMS envelope encryption) | **Customer** (FIPS binaries, TLS ciphers, audit policy, KMS v2, PKI rotation) |
| **L4–L9: Kubelet, Network, Admission, Supply Chain, Apps, AI & ConMon** | **100% Customer** | **100% Customer** |

---

## 3. How to Choose Quickly

- **Want fastest path to FedRAMP Moderate/High or SOC 2/HIPAA/PCI in public cloud?** Use **EKS GovCloud**, **AKS Government**, or **GKE Assured Workloads** to inherit ~40–50% of physical & control-plane controls, and focus engineering effort on Layers 1, 5, 6, 7, 8, and 9.
- **Need on-premises, air-gapped DoD IL5/IL6, sovereign EU (SecNumCloud/BSI C5), or multi-cloud portability (EU DORA exit-strategy)?** Use **OpenShift (FIPS)**, **RKE2**, or **Cluster API (CAPI)** with immutable RHEL 9 / Ubuntu Pro FIPS golden images (see [`blueprints/`](../blueprints/)).
