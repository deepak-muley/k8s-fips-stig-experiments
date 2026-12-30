# Enterprise Production Hardening Blueprints (OS, containerd, kubeadm & Cluster API)

While the local `labs/` let you learn and test security controls on macOS/Docker/Kind in minutes, **production federal and regulated clusters** require real Linux kernel FIPS mode, immutable STIG-hardened OS images, KMS v2 HSM encryption, and repeatable declarative provisioning.

This directory provides production-grade reference blueprints for:

| Blueprint | Path | What It Covers |
| :--- | :--- | :--- |
| **RHEL 9 FIPS + DISA STIG** | [`os-hardening/rhel9-fips-stig.sh`](os-hardening/rhel9-fips-stig.sh) | `fips-mode-setup`, `update-crypto-policies --set FIPS`, OpenSCAP DISA STIG profile, SELinux enforcing, K8s-safe `sysctl`, `auditd` |
| **Ubuntu 22.04/24.04 Pro FIPS + STIG** | [`os-hardening/ubuntu-pro-fips-stig.sh`](os-hardening/ubuntu-pro-fips-stig.sh) | `pro enable fips-updates`, `usg audit/fix disa_stig`, AppArmor, K8s-safe `sysctl`, `auditd` |
| **Hardened `containerd` Config** | [`os-hardening/containerd-hardened-config.toml`](os-hardening/containerd-hardened-config.toml) | `SystemdCgroup = true`, SELinux labeling, TLS registry mirrors, disabled insecure HTTP registries |
| **Production `kubeadm` STIG/CIS/FIPS** | [`kubeadm/kubeadm-stig-fips-config.yaml`](kubeadm/kubeadm-stig-fips-config.yaml) | Line-by-line annotated `InitConfiguration`, `ClusterConfiguration`, and `KubeletConfiguration` mapped to DISA STIG, CIS & NSA IDs |
| **Cluster API (CAPI) Hardened Fleet** | [`cluster-api/kubeadm-control-plane-hardened.yaml`](cluster-api/kubeadm-control-plane-hardened.yaml) | GitOps-ready `KubeadmControlPlane` & `KubeadmConfigTemplate` with preKubeadm FIPS verification, audit policy, KMS v2 encryption, and file permission lockdown |

---

## Key Gaps Between Local Kind Labs and Real Federal Production

1. **Kernel FIPS Boundary**: Local Docker Desktop/Kind cannot boot a CMVP-validated Linux kernel (`fips=1`). Production nodes MUST boot RHEL 9 FIPS or Ubuntu Pro FIPS (or FIPS-validated Bottlerocket/SLE Micro) baked via **Packer / Kubernetes Image Builder**.
2. **FIPS-Compiled K8s & CNI Binaries**: Replace upstream `registry.k8s.io` images with FIPS-compiled binaries (`GOFIPS140` / `BoringCrypto` / Red Hat OpenSSL-Go) mirrored inside an internal Harbor/air-gapped registry.
3. **KMS v2 + HSM**: Never store static base64 `aescbc` keys on disk in production. Use Kubernetes **KMS v2** socket plugins backed by AWS KMS FIPS endpoints, Azure Key Vault Managed HSM, GCP Cloud HSM, or HashiCorp Vault Enterprise FIPS.
4. **Zero SSH / Immutable Upgrades**: Rotate clusters via Cluster API `MachineDeployment` / `KubeadmControlPlane` rolling upgrades with newly scanned golden images rather than SSH-patching live hosts.
