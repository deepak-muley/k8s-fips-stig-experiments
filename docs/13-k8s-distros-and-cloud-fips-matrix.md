# Managed vs Self-Managed Kubernetes: FIPS, STIG & Compliance Responsibility Matrix

> **Last reviewed: December 30, 2026.** Vendor features, licensing, and authorization scopes change often. Confirm each item against the linked documentation for your exact version, edition, and region.

One of the first architectural decisions for federal or regulated teams is **which Kubernetes distribution or cloud service to run**. Compliance is always a shared responsibility. Even on a FedRAMP High managed service, you still own network policies, RBAC, secrets, your software supply chain, and application security.

For pros and cons of each option and the path to a maximally secure platform, see [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](17-vendor-pros-cons-and-secure-platform-path.md). For security advisories and CVE fixes, see [`docs/18-vendor-security-advisories-and-cve-tracking.md`](18-vendor-security-advisories-and-cve-tracking.md). For fix policies and SLAs, see [`docs/19-vendor-security-fix-policies-and-slas.md`](19-vendor-security-fix-policies-and-slas.md).

---

## 1. Does Any Vendor Cover the Whole Checklist Out of the Box?

**No.** None of the platforms reviewed here delivers everything in [`CHECKLIST.md`](../CHECKLIST.md) enabled by default.

- **L0–L4 (hardware, OS, runtime, control plane, kubelet)** is where vendors are strongest. Most leading platforms cover the bulk of it by default or with one install-time option.
- **L5–L7 and L9 (networking, policy, runtime detection, supply chain, monitoring)** usually require opt-in configuration, separately licensed products, or third-party tools.
- **L8 (applications and data)** and organizational controls stay with you.
- **AI security and post-quantum cryptography** are partial everywhere, and several features are still in preview.

### How to read vendor claims

| Status | Meaning |
| :--- | :--- |
| **Default** | Enabled on a standard install |
| **Opt-in** | Included and supported, but you must enable or install it |
| **Paid** | Requires a higher edition, a separate subscription, or a separately billed service |
| **Preview** | Pre-GA, usually without a production SLA |
| **Customer** | You supply and operate it |
| **Verify** | Public documentation reviewed here did not settle it; ask the vendor |

### Why gaps remain

1. **Strict defaults break ordinary workloads.** Default-deny networking, restricted pod security, and signature enforcement stop many existing applications. General-purpose vendors leave them off. Defense-focused products accept that friction.
2. **The vendor cannot know your intent.** Allowed traffic flows, RBAC assignments, and trusted registries are specific to you.
3. **Some controls live in your code.** Application FIPS builds, your SBOMs and signatures, and data retention and erasure belong to application teams.
4. **Authorization applies to your system.** Incident response, penetration testing, and an Authority to Operate depend on how you operate. Vendors contribute inherited controls and evidence.
5. **Some technology is unfinished.** Hybrid post-quantum key exchange is shipping. Post-quantum signatures across cluster PKI are still ahead.
6. **Controls can conflict.** For example, `X25519MLKEM768` is ignored by FIPS-mode components in OpenShift 5.0, WireGuard is not a FIPS-approved option, and Google documents that Container Threat Detection is incompatible with GKE Sandbox.

---

## 2. Distribution & Managed Cloud Comparison

**Inherited vs. supported:** A cloud service holds its own FedRAMP or DoD authorization, and you inherit the provider's controls. Self-managed software such as OpenShift, RKE2, NKP, or VKS does not carry an authorization. It helps *your* system obtain one.

| Platform | Control Plane Cryptography | Worker OS FIPS & STIG | `etcd` Encryption | Air-Gap / Disconnected | FedRAMP / DoD IL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS EKS (GovCloud US)** | Inherited. AWS lists [FIPS endpoints](https://aws.amazon.com/compliance/fips/) for the EKS service API | Opt-in [Bottlerocket FIPS AMIs](https://docs.aws.amazon.com/eks/latest/userguide/bottlerocket-fips-amis.html) or [Auto Mode `fips: true`](https://docs.aws.amazon.com/eks/latest/userguide/auto-advanced-security.html). Custom STIG AMIs are your work | **Default** [KMS v2 envelope encryption](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html); customer-managed key optional | Limited. EKS Anywhere and EKS Hybrid Nodes are separate options to evaluate | Inherited: FedRAMP High, DoD IL4/IL5 in GovCloud |
| **Azure AKS (Azure Government)** | Inherited from the authorized service | Opt-in [FIPS node pools](https://learn.microsoft.com/en-us/azure/aks/enable-fips-nodes) on Linux. Confirm STIG evidence for your OS | Opt-in Key Vault KMS. The [newer KMS experience](https://learn.microsoft.com/en-us/azure/aks/kms-data-encryption), default on new 1.37+ clusters, is not yet in Azure Government | Separate offering: [AKS on Azure Local disconnected operations](https://learn.microsoft.com/en-us/azure/aks-hybrid-edge/local/disconnected-operations/overview) | Inherited: FedRAMP High, DoD IL4/IL5; IL6 through Azure Government Secret |
| **Google GKE (Assured Workloads)** | Inherited. Google relies on [default FIPS-validated encryption](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance) of storage and VPC traffic | Container-Optimized OS is hardened by default. Google states OS-level FIPS mode is not required for FedRAMP | Default storage encryption; opt-in application-layer encryption with Cloud KMS | Separate offering: GDC air-gapped | Inherited: FedRAMP High, DoD IL4/IL5 ([check each service](https://docs.cloud.google.com/docs/security/compliance/fedramp-dod-compliance-scope)) |
| **Google Distributed Cloud (GDC) air-gapped** | Default. HSM-backed KMS and PKI | **Default** [STIG- and CIS-hardened OS](https://docs.cloud.google.com/distributed-cloud/hosted/docs/latest/gdcag/security-infrastructure-network) | Default encryption at rest with per-organization KMS | **Designed to be permanently disconnected** | Inherited: [DoD IL6 PA](https://cloud.google.com/security/compliance/disa). Described as aligned with FedRAMP High controls |
| **Red Hat OpenShift** | Opt-in `fips: true` at install. Core components use RHEL crypto libraries on x86_64, ppc64le, s390x | RHCOS with FIPS at install; opt-in Compliance Operator for STIG/CIS | Opt-in AES-CBC or AES-GCM. [KMS v2 is Preview](https://docs.redhat.com/en/documentation/openshift_container_platform/5.0/html/etcd/external-encryption-key-management) in 5.0 | First-class (`oc-mirror`) | Supports your authorization |
| **RKE2 (SUSE / Rancher Government Solutions)** | **Default** [FIPS-built core components](https://documentation.suse.com/cloudnative/rke2/latest/en/security/fips3_support.html) | Customer hardens the host OS | **Default** [`aescbc`](https://documentation.suse.com/cloudnative/rke2/latest/en/security/secrets_encryption.html) with a local key. No KMS provider is documented | First-class (air-gap artifacts) | Supports your authorization |
| **Nutanix NKP** | Paid (Pro/Ultimate) [FIPS build](https://portal.nutanix.com/page/documents/details?targetId=Nutanix-Kubernetes-Platform-v2_19%3Atop-nkp-license-feature-support-matrix-r.html) | CIS-aligned by default. [Hardened STIG Ubuntu images](https://www.nutanix.com/tech-center/blog/putting-security-first-with-nkp-2-17) are an option | Verify for your release. Nutanix's open-source [Cluster API extensions](https://nutanix-cloud-native.github.io/cluster-api-runtime-extensions-nutanix/customization/kubeadm/encryption-at-rest/) offer opt-in `aescbc` | First-class (air-gap bundle, all tiers) | Supports your authorization |
| **VMware vSphere Kubernetes Service (VKS)** | Opt-in [`osConfiguration.fips`](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/fleet-management/fips-compliance-for-vcf-components.html), described as OS FIPS mode. Verify control-plane coverage | Immutable node images with [published STIG artifacts](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/stig/9-1/vcf-stig-documentation/docs-tutorials-cloud-foundation-9x-appliances-vsphere-kubernetes-release-vsphere-kubernetes-release.html) | **Default** [per-cluster local key](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-consumption/latest/managing-vsphere-kuberenetes-service-clusters-and-workloads/managing-security-for-tkg-service-clusters/security-for-tkg-service-clusters.html) | Supported with a [private registry](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-consumption/latest/managing-vsphere-kuberenetes-service-clusters-and-workloads/managing-add-ons-in-vks-clusters/creating-and-updating-addonrepositoryinstalls/create-a-new-addonrepository-install-version-for-vks-37-and-later.html) | Supports your authorization |
| **DIY Cluster API / `kubeadm`** | Customer builds or buys FIPS binaries | Customer builds golden images ([`blueprints/`](../blueprints/)) | Customer configures KMS v2 | Customer-built (Harbor, Zarf, Hauler) | Your authorization, entirely |

---

## 3. Coverage of Higher Layers

### 3.1 Managed cloud and turnkey

| Area | EKS | AKS | GKE | GDC air-gapped |
| :--- | :--- | :--- | :--- | :--- |
| **Pod security** | Customer (PSA) | Default baseline on [AKS Automatic](https://learn.microsoft.com/en-us/azure/aks/deployment-safeguards); opt-in on Standard | Stricter by default on Autopilot; customer on Standard | Default Gatekeeper organization policies |
| **Policy engine** | Customer (Kyverno/Gatekeeper) or native CEL | Opt-in Azure Policy | Native CEL or self-managed Gatekeeper; [Policy Controller is deprecated](https://docs.cloud.google.com/kubernetes-engine/docs/deprecations/policy-controller) | Default Gatekeeper |
| **Audit logs** | [Opt-in](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) export to CloudWatch | Opt-in diagnostic settings | Admin Activity logs default | Default |
| **Runtime detection** | Paid GuardDuty | Paid Defender for Containers | Paid [Security Command Center](https://docs.cloud.google.com/security-command-center/docs/how-to-use-container-threat-detection) | Default host EDR and perimeter IDPS |
| **Image signing** | Opt-in [ECR managed signing](https://aws.amazon.com/blogs/containers/streamline-container-image-signatures-with-amazon-ecr-managed-signing/); you add verification | [Image Integrity](https://learn.microsoft.com/en-us/azure/aks/image-integrity) documented as audit-only preview | Opt-in Binary Authorization | Platform artifacts signed; Harbor supports signing |
| **Sandboxing** | Opt-in [Nitro Sandboxes](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html) (commercial regions at launch) | Opt-in Kata pod sandboxing | Opt-in [gVisor or microVMs](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods) | Verify; dedicated clusters available |
| **AI guardrails** | Paid Bedrock Guardrails | Paid Azure AI Content Safety | Paid [Model Armor](https://docs.cloud.google.com/model-armor/integrations) | Verify for your models |

### 3.2 Self-managed platforms

| Area | OpenShift | RKE2 | NKP | VKS | UDS Core (add-on layer) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pod security** | Default restricted SCC | Opt-in `profile: cis` | Verify default level | [Default restricted](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-consumption/latest/managing-vsphere-kuberenetes-service-clusters-and-workloads/managing-security-for-tkg-service-clusters/configure-psa-for-tkr-1-25-and-later.html) | Default |
| **Policy engine** | Native CEL; paid ACS or ACM | Customer, or NeuVector | Paid Gatekeeper | Opt-in Gatekeeper + [Policy Bundle](https://blogs.vmware.com/cloud-foundation/2026/08/04/simplify-kubernetes-security-with-the-vmware-vsphere-kubernetes-service-policy-bundle/) | Default Pepr policies |
| **Default-deny networking** | Customer, using templates | Opt-in `cis` adds CIS policies | Customer | Customer | **Default** |
| **mTLS / mesh** | Opt-in Service Mesh and [SPIRE-based identity](https://www.redhat.com/en/blog/zero-trust-workload-identity-manager-11-generally-available-red-hat-openshift) | Customer | Paid Istio | Opt-in [Istio add-on](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-consumption/latest/managing-vsphere-kuberenetes-service-clusters-and-workloads/installing-standard-packages-on-tkg-service-clusters/standard-package-reference/istio-package-reference.html) | **Default** strict mTLS |
| **Runtime detection** | Paid Advanced Cluster Security (ACS) | Paid [SUSE Security (NeuVector)](https://www.suse.com/support/rancher-prime/), with blocking | Verify. Falco in NKP Insights was [reported as planned](https://juliendumur.fr/en/category/nutanix-en/) for Dec 2026 | Customer | Default Falco (detect only) |
| **Image signature checks** | Opt-in `ClusterImagePolicy` | Customer | Customer | Customer | Verify |
| **Compliance scanning** | Opt-in Compliance Operator | Rancher CIS scans; paid STIG tooling in [Carbide](https://ranchergovernment.com/carbide) | Paid NKP Insights | Vendor-published artifacts | Control mappings from vendor |
| **Sandboxing** | Opt-in Kata sandboxed containers | Customer | Customer | Customer | Customer |
| **AI guardrails** | Paid [OpenShift AI](https://docs.redhat.com/en/documentation/red_hat_openshift_ai/3.6/whats_new-red_hat_openshift_ai_3_6_release_notes) | Customer | Customer | Customer | Customer |

---

## 4. Platform Notes & Gotchas

- **FIPS 140-2 sunset:** [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program/) moved FIPS 140-2 certificates to the Historical list after September 21, 2026. Ask for active FIPS 140-3 certificate numbers. The native Go module is validated under [#5247](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5247).
- **EKS:** AWS describes Bottlerocket FIPS AMIs as "FIPS ready" and says they do not make you automatically compliant. FIPS endpoints cover specific US, GovCloud, and Canadian regions.
- **AKS:** Container images on FIPS nodes are not assessed for FIPS. The node encryption offered by Advanced Container Networking Services uses WireGuard.
- **GKE:** A `fips_enabled == 1` check does not match Google's model. As of December 2026, Binary Authorization and Model Armor were still listed under DISA review for IL4/IL5.
- **GDC air-gapped:** Google's overview still describes a FIPS 140-2 certified OS image, so confirm 140-3 status. You define pod-level microsegmentation.
- **OpenShift:** Red Hat says its libraries "have been submitted" for validation, so check the [certificate status in CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search) for your release. The published STIG reviewed here targets 4.x. In [5.0](https://docs.redhat.com/en/documentation/openshift_container_platform/5.0/pdf/release_notes/OpenShift_Container_Platform-5.0-Release_notes-en-US.pdf), `X25519MLKEM768` is on by default but ignored in FIPS mode, and Red Hat's [PQC page](https://access.redhat.com/security/pqc/openshift) limits FIPS mode to specific hybrid groups.
- **RKE2:** The documented `--profile` values are `cis` and `etcd`. Only the Canal CNI is rebuilt for FIPS. The audit policy created by the CIS profile [logs nothing](https://docs.rke2.io/security/audit_logs) until you edit it. The paid [RKE2 Government](https://ranchergovernment.com/rancher-government-rke2) build ships STIG-compliant, and DISA publishes a [dedicated RKE2 STIG](https://www.suse.com/support/security/certifications/disa-security-technical-implementation-guide/).
- **NKP:** NKP 2.18 added [Kubernetes-level STIG validation](https://www.nutanix.com/tech-center/blog/security-stability-and-compliance-whats-new-in-nkp218). One 2.19 [FIPS requirements page](https://portal.nutanix.com/page/documents/details?targetId=Nutanix-Kubernetes-Platform-v2_19%3Atop-fips-140-infra-req-c.html) lists only RHEL and CentOS, so confirm the supported OS and provider combination.
- **VKS:** Broadcom does not support applying compliance changes to its node images. Its docs state that etcd certificates rotate only during upgrades.
- **UDS Core:** Runs on top of an existing cluster. FIPS-validated images come only in the [paid `unicorn` flavor](https://docs.defenseunicorns.com/core/main/concepts/platform/flavors/), and the Registry1 flavor was retired in 1.19.

---

## 5. Shared Responsibility Cheat Sheet

| Layer | Managed Cloud (EKS / AKS / GKE) | Turnkey Air-Gapped (GDC) | Vendor Distribution (OpenShift / RKE2 / NKP / VKS) | DIY (CAPI / `kubeadm`) |
| :--- | :--- | :--- | :--- | :--- |
| **L0 Hardware** | Provider | Operator; customer secures facility | Customer | Customer |
| **L1 Node OS** | Shared; provider in automated modes | Operator | Vendor image or customer (RKE2) | Customer |
| **L2 Runtime** | Shared | Operator | Vendor | Customer |
| **L3–L4 Control plane & kubelet** | Provider; customer enables options | Operator | Vendor supplies, customer operates | Customer |
| **L5–L7 Network, policy, supply chain** | Customer, using provider services | Shared | Customer, using vendor add-ons | Customer |
| **L8 Applications & data** | Customer | Customer | Customer | Customer |
| **L9 Monitoring & evidence** | Shared | Shared | Customer, using vendor tooling | Customer |

---

## 6. How to Choose Quickly

- **Fastest path to FedRAMP or commercial compliance in public cloud:** EKS GovCloud, AKS Government, or GKE with Assured Workloads.
- **Classified, disconnected, turnkey infrastructure:** GDC air-gapped.
- **Broadest single-vendor self-managed stack:** OpenShift.
- **Lightweight, defense-oriented core:** RKE2 Government, optionally with UDS Core.
- **Existing Nutanix or VMware estate:** NKP or VKS.
- **Full control and a team to sustain it:** Cluster API or `kubeadm` with [`blueprints/`](../blueprints/).
