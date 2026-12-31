# Tier-by-Tier Platform Implementation Playbook (Minimum -> Maximum)

[`docs/glossary.md`](glossary.md) groups 140+ security acronyms into **4 practical tiers** so you don't try to implement everything at once. This playbook gives the **general step-by-step actions a platform team takes to achieve each tier** — plus the **exit criteria (OSS CLI checks)** proving you are done before moving up to the next tier.

> **Related guides:** For timeline-based sequencing across Platform vs App teams, see [`docs/09-security-roadmap-quick-wins-vs-long-term.md`](09-security-roadmap-quick-wins-vs-long-term.md). For choosing a managed vs self-managed vendor first, see [`docs/17-vendor-pros-cons-and-secure-platform-path.md`](17-vendor-pros-cons-and-secure-platform-path.md). For day-two operations (backups, incident response, privileged access, GitOps, and management-cluster security), see [`docs/22-operate-recover-and-respond.md`](22-operate-recover-and-respond.md). For ransomware protection and recovery, see [`docs/23-ransomware-protection-and-recovery.md`](23-ransomware-protection-and-recovery.md). For Cluster API (`clusterctl generate cluster`) coverage of the Tier 1 list, see [Cluster API–Generated Clusters](#cluster-api-generated-clusters-what-tier-1-covers-out-of-the-box) and [what you still do on CAPI](#what-you-still-do-on-a-default-upstream-capi-cluster). For clusters created through Nutanix Cluster API Runtime Extensions (CAREN), see [CAREN Clusters](#cluster-api-runtime-extensions-nutanix-caren-what-tier-1-covers-out-of-the-box) and [what you still do on CAREN](#what-you-still-do-on-a-caren-cluster). Brief Tier 2 and Tier 3 notes for both paths follow each tier's exit criteria.

```mermaid
flowchart LR
    T1["Tier 1: Minimum Baseline (Every Prod Cluster)"] --> T2["Tier 2: Enterprise Regulated (SOC 2 / ISO / PCI / HIPAA / GDPR)"]
    T2 --> T3["Tier 3: Maximum High-Assurance (FedRAMP High / DoD IL5 / FIPS / PQC)"]
    T1 -.-> T4["Tier 4: Situational Add-Ons (AI/GPU, Windows, Sector/Region)"]
    T2 -.-> T4
    T3 -.-> T4
```

---

## Tier 1: Minimum Must-Haves (Every Production Kubernetes Platform)

**Target:** Startups, internal engineering platforms, and commercial SaaS. Eliminates **~80% of real-world Kubernetes breaches** without specialized federal licensing or heavy friction.

### General Steps the Platform Team Takes
1. **Scope the cluster, then establish a measurable baseline.**
   - Record data classification, tenancy, threat model, and trust boundary ([`docs/22`](22-operate-recover-and-respond.md)).
   - Run `kube-bench` (CIS), `kubescape scan framework nsa`, `kubescape scan framework mitre`, and `trivy k8s` before changing anything so you can prove progress.
2. **Lock down the control plane & close API server bypass paths.**
   - Make `kube-apiserver` private (or IP-allowlisted), disable `--anonymous-auth=false` and `--profiling=false`, enforce TLS 1.2/1.3, enable Kubernetes Audit Logging (`--audit-policy-file`), and encrypt `etcd` Secrets at rest (`KMS v2` or cloud-managed KMS) plus encrypted node disks (`LUKS`/cloud KMS).
   - Firewall `etcd` (`2379`) strictly to `kube-apiserver`, set kubelet `readOnlyPort: 0` + `Webhook` authz, and lock `/run/containerd/containerd.sock` to `0660 root:root` ([`docs/15`](15-k8s-official-security-concepts.md)).
   - Schedule encrypted **etcd snapshots** stored off-cluster, and write down RTO/RPO ([`docs/22`](22-operate-recover-and-respond.md)).
3. **Replace static admin credentials with OIDC + least-privilege RBAC.**
   - Connect `kubectl` access to SSO/OIDC with MFA (never share `cluster-admin` kubeconfigs). Keep the emergency kubeconfig as sealed break-glass only.
   - Audit and remove unnecessary `cluster-admin`, `*` wildcards, and escalation verbs (`impersonate`, `bind`, `escalate`, `pods/exec`, `nodes/proxy`).
4. **Enforce Pod Security Admission (PSA) & native CEL guardrails safely.**
   - Roll out namespace PSA labels in `warn`/`audit: restricted` mode first, fix breaking pods, then switch to `enforce: restricted` (`runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` caps, `seccompProfile: RuntimeDefault`).
   - Add native CEL `ValidatingAdmissionPolicy` blocking `:latest` tags, `hostPath`, and missing CPU/memory `limits` ([`labs/03`](../labs/03-policy-and-admission/README.md)).
   - Set `ResourceQuota` and `LimitRange` on every app namespace. On multi-tenant clusters, enable `AlwaysPullImages`.
   - Default workloads to `automountServiceAccountToken: false` and mount Secrets as `tmpfs` volumes instead of env vars.
   - If you install Kyverno or Gatekeeper, set webhook `failurePolicy: Fail` and run at least two replicas ([`docs/22`](22-operate-recover-and-respond.md)).
5. **Turn off the "flat network" with default-deny `NetworkPolicy`.**
   - Use a policy-enforcing CNI (**Cilium** or **Calico**).
   - Apply default-deny ingress & egress `NetworkPolicy` to application namespaces, explicitly allowing DNS (`kube-dns:53`) and required app ports, and explicitly blocking cloud IMDS (`169.254.169.254/32`) ([`labs/04`](../labs/04-network-zero-trust/README.md)).
   - If the cluster is dual-stack, write the same policies for IPv6.
   - Automate Ingress TLS via `cert-manager`.
6. **Add basic supply-chain gates, GitOps, daily CVE triage, and a named IR contact.**
   - Store cluster config, RBAC, and policies in Git. Production changes go through review; CI pins images by `@sha256:`, scans with `trivy` + `gitleaks`, and generates `syft` SBOMs (`SPDX`/`CycloneDX`).
   - Ship Kubernetes audit logs off-cluster to a central SIEM/log store and track **CISA KEV + EPSS** daily with clear EOL/upgrade SLAs ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)).
   - Name an incident commander and a break-glass path before the first production page ([`docs/22`](22-operate-recover-and-respond.md)).

### Tier 1 Exit Criteria (How You Verify You're Done)
```bash
kube-bench run --targets master,node,etcd,policies
kubescape scan framework nsa && kubescape scan framework mitre
kubectl auth can-i --as=system:anonymous get pods          # Must be: no
kubectl get ns --show-labels | grep pod-security           # App namespaces enforce: restricted
kubectl get networkpolicies -A                             # Default-deny in every app namespace
kubectl get resourcequota,limitrange -A                    # Quotas on every app namespace
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -o custom-columns='NAME:.metadata.name,FAIL:.webhooks[*].failurePolicy'   # Fail, if webhooks exist
trivy config --severity HIGH,CRITICAL ./manifests/         # 0 HIGH/CRITICAL findings
# Encrypted etcd snapshot exists off-cluster, and a named IR / break-glass owner is documented
```

### Cluster API–Generated Clusters: What Tier 1 Covers Out of the Box

> **Last reviewed: December 31, 2026.** Defaults below describe an **upstream Cluster API** workload cluster created with `clusterctl generate cluster` and the **kubeadm** bootstrap/control-plane providers. Vendor platforms that *use* Cluster API (NKP, VKS, EKS Anywhere) add their own defaults; those are listed separately at the end of this section. Confirm against your provider version.

Cluster API is a **cluster lifecycle framework**. It creates machines, runs `kubeadm init` / `kubeadm join`, and hands you a working Kubernetes cluster. A default CAPI cluster inherits **kubeadm's security baseline**, plus whatever network, disk, and image choices the infrastructure provider makes. That baseline covers a useful slice of Tier 1 (PKI, RBAC, kubelet lockdown, etcd mTLS). Completing Tier 1 still requires the remaining playbook steps, and `kube-bench` / `kubescape` will fail many CIS and NSA checks until those steps are applied.

```mermaid
flowchart TB
    CAPI["clusterctl generate cluster"] --> KADM["kubeadm bootstrap"]
    CAPI --> INFRA["Infrastructure provider: AWS / Azure / GCP / vSphere / Nutanix / OpenStack / Metal3"]
    KADM --> BASE["Default baseline: PKI, Node+RBAC, kubelet lockdown, etcd mTLS, TLS 1.2+"]
    INFRA --> NET["API exposure, disk encryption, security groups: provider-specific"]
    BASE --> GAP["Still yours: private API, audit, etcd KMS, OIDC, PSA restricted, CNI + default-deny, supply chain, SIEM"]
    NET --> GAP
```

#### How to read this section

| Status | Meaning |
| :--- | :--- |
| **Default** | Present on a standard `clusterctl generate cluster` + kubeadm cluster |
| **Partial** | A related control exists, but the Tier 1 requirement is not fully met |
| **Provider** | Depends on the infrastructure provider or cloud account setting |
| **Customer** | You must configure, install, or operate it |

#### Shared kubeadm baseline (every upstream CAPI provider)

These controls come from kubeadm itself, so they apply on CAPA, CAPZ, CAPG, CAPV, CAPX, CAPO, and Metal3 unless you override `KubeadmControlPlane` / `KubeadmConfig`.

| Tier 1 item | Status on a default CAPI + kubeadm cluster | What is actually true |
| :--- | :--- | :--- |
| Cluster PKI and component mTLS | **Default** | kubeadm generates the cluster CA, etcd CA, front-proxy CA, and component kubeconfigs. API server, etcd, kubelet, controller-manager, and scheduler talk over TLS. |
| API server authorization | **Default** | `--authorization-mode=Node,RBAC`. Node authorizer limits kubelets; RBAC applies to everyone else. |
| NodeRestriction admission | **Default** | kubeadm enables `NodeRestriction` so a kubelet can only modify its own Node and Pods. |
| Control-plane isolation | **Default** | Control-plane nodes are tainted `node-role.kubernetes.io/control-plane:NoSchedule`. |
| Controller-manager / scheduler bind address | **Default** | Both bind to `127.0.0.1`. |
| Controller-manager SA credentials | **Default** | `--use-service-account-credentials=true`. |
| etcd client and peer auth | **Default** | Local etcd uses `--client-cert-auth=true` and `--peer-client-cert-auth=true` with a dedicated etcd CA. |
| TLS 1.2 minimum | **Partial** | Current `kube-apiserver` already refuses TLS below 1.2. CIS still wants `--tls-min-version` and a restricted `--tls-cipher-suites` list set explicitly; kubeadm leaves those flags unset. |
| Anonymous API access | **Partial** | kubeadm leaves `--anonymous-auth=true` so kubelet `/livez` and `/readyz` probes work. RBAC still denies anonymous `get pods`, so `kubectl auth can-i --as=system:anonymous get pods` should return `no`. CIS 1.2.1 still wants anonymous auth disabled or tightly constrained. |
| API server / controller / scheduler profiling | **Customer** | `--profiling` stays at the Kubernetes default (`true`). |
| Kubernetes Audit Logging | **Customer** | kubeadm leaves `--audit-policy-file` and `--audit-log-path` unset. |
| etcd Secrets encryption (KMS v2) | **Customer** | No `--encryption-provider-config`. Secrets sit in etcd as plaintext (base64). |
| Private or IP-allowlisted API | **Provider** | See the provider table below. Several public-cloud providers expose `6443` on the internet by default. |
| etcd `2379` firewalled to apiserver | **Partial** | etcd requires client certs. Network isolation is provider-specific (CAPA security groups restrict `2379`/`2380` to control-plane nodes; on-prem providers leave this to your firewall). |
| kubelet lockdown | **Default** | kubeadm sets `readOnlyPort: 0`, `authentication.anonymous.enabled: false`, webhook authentication, `authorization.mode: Webhook`, and client certificate rotation. |
| kubelet `protectKernelDefaults` / serving-cert bootstrap | **Customer** | Both remain `false`. |
| CRI socket `0660 root:root` | **Provider** | Depends on the node image and containerd package, not on CAPI. |
| Admin kubeconfig file mode | **Default** | `admin.conf` / `super-admin.conf` are `0600 root:root`. Some CIS file-permission checks on static-pod manifests still fail depending on kubeadm version. |
| OIDC / SSO for `kubectl` | **Customer** | `clusterctl get kubeconfig` returns a **cluster-admin client certificate**. There is no OIDC issuer. |
| Least-privilege human RBAC | **Partial** | RBAC is on, and the default namespace ServiceAccount has no extra rights. Humans still start from `cluster-admin` unless you create tighter Roles and stop sharing that kubeconfig. |
| Pod Security Admission `restricted` | **Partial** | The `PodSecurity` admission plugin is enabled. Unlabeled namespaces default to **`privileged`**. |
| CEL `ValidatingAdmissionPolicy` | **Customer** | The admission APIs exist; no policies are installed. |
| `automountServiceAccountToken: false` | **Customer** | Default ServiceAccounts still automount tokens. |
| Policy-enforcing CNI | **Customer** | Upstream CAPI leaves CNI installation to you. Nodes stay `NotReady` until you install Calico, Cilium, or equivalent. |
| Default-deny `NetworkPolicy` + IMDS block | **Customer** | Even after a CNI is installed, Kubernetes networking is allow-all until you apply policies. |
| Ingress TLS via `cert-manager` | **Customer** | The **management** cluster often gets cert-manager because CAPI needs it. Workload clusters do not. |
| Node disk encryption (LUKS / cloud KMS) | **Provider** | See the provider table. |
| Hardened / patched node images | **Customer** | [Kubernetes Image Builder](https://github.com/kubernetes-sigs/image-builder) images exist so kubeadm can boot. Production CIS/STIG golden images are a separate build. CAPZ documents that its community gallery images are for testing. |
| Baseline scans (`kube-bench`, `kubescape`, `trivy k8s`) | **Customer** | Nothing is installed or run. |
| Supply chain, SBOM, off-cluster SIEM, KEV/EPSS | **Customer** | Entirely outside CAPI. |

**What this means for the Tier 1 steps:** Step 2 is only partly done (PKI, RBAC, kubelet, etcd mTLS). Step 3's RBAC *engine* is on, but OIDC and least-privilege human access are not. Steps 1, 4, 5, and 6 remain yours.

#### Provider-by-provider infrastructure defaults

The kubeadm baseline above is the same. What changes by provider is **who can reach the API**, **whether node disks are encrypted**, and **how much network isolation you get for free**.

| Provider | API server exposure (default) | Node disk encryption | Network isolation extras | CNI / add-ons |
| :--- | :--- | :--- | :--- | :--- |
| **CAPA (AWS)** | **Internet-facing** control-plane load balancer (`scheme` defaults to `internet-facing`). Restrict with `scheme: internal` plus security-group / ingress rules. | CAPA leaves `rootVolume.encrypted` unset. Encryption happens when the AWS account/region has **EBS encryption by default**, or when you set `encrypted: true`. | Control-plane SG limits etcd `2379`/`2380` to control-plane nodes. Node SG limits kubelet `10250` to control-plane and node SGs. NodePorts `30000–32767` default to `0.0.0.0/0`. Optional bastion SSH defaults to the world. | You install CNI. CAPA pre-creates Calico-oriented SG rules (BGP / IP-in-IP); Calico itself is still a separate install. |
| **CAPZ (Azure)** | **Public** API load balancer with a public IP and FQDN. Set `apiServerLB.type: Internal` for a private endpoint. Default public clusters also NAT **SSH (22)** through that public LB to a control-plane node. Control-plane NSGs allow SSH from any source. | Azure managed disks are encrypted at rest with platform-managed keys. Customer-managed keys are opt-in. | Private clusters need the management cluster on the same or a peered VNet. | You install CNI. |
| **CAPG (GCP)** | **External** API load balancer by default. Switch `loadBalancer` to Internal. | Compute Engine encrypts disks with Google-managed keys. CMEK is opt-in via `rootDiskEncryptionKey`. | VPC firewall rules are yours to tighten beyond provider defaults. | You install CNI. |
| **CAPV (vSphere)** | You supply `CONTROL_PLANE_ENDPOINT_IP`. Default flavor runs **kube-vip** on control-plane nodes. Exposure is whatever that VIP's network allows (typically datacenter-internal). | VM / datastore encryption is a vSphere setting, not a CAPV default. | No cloud security groups. Host firewalls and NSX / distributed firewalls are yours. | You install CNI. Default flavor can deploy CSI/CPI via ClusterResourceSet; that is storage, not a security baseline. |
| **CAPX (Nutanix AHV)** | You supply `CONTROL_PLANE_ENDPOINT_IP`. Default template runs **kube-vip**. Exposure follows that VIP's network. | AHV disk encryption is a Prism setting you enable separately from CAPX. | Network isolation comes from Prism / Flow rules you add. | Upstream CAPX leaves CNI to you. Clusters created through [CAREN](#cluster-api-runtime-extensions-nutanix-caren-what-tier-1-covers-out-of-the-box) can install Cilium/Calico/Flow from `clusterConfig.addons.cni`. |
| **CAPO (OpenStack)** | Creates a load balancer and, by default, a **floating IP** on the external network. Disable with `apiServer.enableFloatingIP: false`. | Volume encryption depends on the cloud's Cinder/Barbican setup. | Security groups are provider-managed; CNI ports (BGP, VXLAN, IP-in-IP) still need explicit rules. | You install CNI. |
| **Metal3 (bare metal)** | You must provide the API endpoint (DHCP reservation, external LB, or kube-vip/keepalived). Exposure is whatever that network allows. | LUKS / SED is part of the OS image you build. | No cloud security groups. | You install CNI. |
| **CAPD (Docker)** | Local Kind-style endpoint. Lab use only. | N/A (container nodes). | N/A | You install CNI. Use CAPD for labs; production Tier 1 belongs on a real infrastructure provider. |

#### Vendor platforms built on Cluster API

These products use Cluster API under the hood and ship as **distributions**, so more of Tier 1 is already done. The full Tier 1 exit list still needs the remaining customer steps. See also [`docs/13`](13-k8s-distros-and-cloud-fips-matrix.md) and [`docs/17`](17-vendor-pros-cons-and-secure-platform-path.md).

| Platform | Extra Tier 1 coverage beyond upstream CAPI | Still typically yours |
| :--- | :--- | :--- |
| **Nutanix NKP** | Installs a CNI (Cilium on AHV; Calico on several other providers). CIS-aligned node images are available (`release-cis`). Control-plane CIS/STIG kubeadm flags are part of the NKP ClusterClass. | Default-deny `NetworkPolicy`, restricted PSA on every app namespace, OIDC, etcd KMS, off-cluster SIEM, supply-chain gates. Confirm encryption and PSA for your NKP release. |
| **VMware VKS** | Restricted PSA and per-cluster etcd encryption are documented defaults. Immutable vendor node images. | Default-deny networking, OIDC, signature verification, runtime detection, SIEM. |
| **EKS Anywhere** | Cilium is the default CNI. A default Kubernetes audit policy is configured. | Default-deny policies, etcd encryption (opt-in, and only on some providers), OIDC, PSA restricted, supply chain, SIEM. |

#### What you still do on a default upstream CAPI cluster

Treat a freshly generated CAPI cluster as **kubeadm-complete, Tier-1-incomplete**. kubeadm already gave you PKI, `Node,RBAC`, `NodeRestriction`, kubelet lockdown, and etcd mTLS. Everything below is extra work. Put control-plane flags in `KubeadmControlPlane` / `KubeadmConfigTemplate` (or a ClusterClass) so the next Machine rollout keeps them. Use [`blueprints/cluster-api/kubeadm-control-plane-hardened.yaml`](../blueprints/cluster-api/kubeadm-control-plane-hardened.yaml) as the starting patch set.

**1. Measure the gap, then freeze the baseline in Git.**
- Run `kube-bench run --targets master,node,etcd,policies`, `kubescape scan framework nsa`, `kubescape scan framework mitre`, and `trivy k8s` on the new cluster.
- Store the CAPI manifests, CNI values, and later policy YAML in Git. Manual `kubectl edit` on a live Machine is lost on the next Cluster API rollout.

**2. Finish control-plane and node lockdown.**
- Make the API private or allowlisted:
  - **CAPA:** `AWSCluster.spec.controlPlaneLoadBalancer.scheme: internal`, then restrict `6443` with security-group / ingress rules.
  - **CAPZ:** `AzureCluster.spec.networkSpec.apiServerLB.type: Internal`. Also remove the default public SSH NAT on port 22.
  - **CAPG:** set the API load balancer to Internal.
  - **CAPO:** `apiServer.enableFloatingIP: false`.
  - **CAPV / CAPX / Metal3:** place the VIP on a restricted management network and firewall `6443`.
- Patch `kube-apiserver`: `--profiling=false`, `--service-account-lookup=true`, `--tls-min-version=VersionTLS12`, explicit `--tls-cipher-suites`, `--audit-policy-file`, `--audit-log-path`, and `--encryption-provider-config` for **KMS v2**. Keep anonymous health probes working, and confirm `kubectl auth can-i --as=system:anonymous get pods` stays `no`. CIS still prefers `--anonymous-auth=false` only if probes are rewritten to authenticate.
- Patch controller-manager and scheduler: `--profiling=false`, `--tls-min-version=VersionTLS12`.
- Firewall etcd `2379`/`2380` to control-plane nodes. CAPA already scopes those ports to the control-plane security group; on-prem providers need host or hypervisor firewalls.
- On every node image: kubelet `protectKernelDefaults: true`, `serverTLSBootstrap: true`, and `/run/containerd/containerd.sock` at `0660 root:root`.
- Encrypt node disks: CAPA `rootVolume.encrypted: true` (or account-level EBS default encryption), CAPZ/CAPG customer-managed keys if required, vSphere VM encryption, Nutanix/Prism disk encryption, Metal3 LUKS in the golden image.

**3. Replace the cluster-admin kubeconfig with OIDC and least-privilege RBAC.**
- `clusterctl get kubeconfig` is a cluster-admin client certificate. Store it as sealed, MFA-gated break-glass only ([`docs/22`](22-operate-recover-and-respond.md)).
- Configure API server OIDC (`--oidc-*` or structured authentication) against your IdP, with MFA.
- Create human Roles/ClusterRoles. Remove extra `cluster-admin` bindings and audit `impersonate`, `bind`, `escalate`, `pods/exec`, and `nodes/proxy`.

**4. Enforce PSA, CEL, and ServiceAccount token defaults.**
- Label app namespaces `pod-security.kubernetes.io/enforce=restricted` after a warn/audit pass ([`labs/03`](../labs/03-policy-and-admission/README.md)).
- Apply CEL `ValidatingAdmissionPolicy` objects that block `:latest`, `hostPath`, and missing CPU/memory limits.
- Set workload ServiceAccounts to `automountServiceAccountToken: false` unless the pod needs the API.

**5. Install a policy CNI and close the flat network.**
- Upstream CAPI leaves nodes `NotReady` until you install Cilium or Calico.
- Apply default-deny ingress and egress in every app namespace, allow DNS to `kube-dns:53`, allow required app ports, and block `169.254.169.254/32` ([`labs/04`](../labs/04-network-zero-trust/README.md)).
- Install `cert-manager` on the **workload** cluster and issue Ingress certificates. Management-cluster cert-manager does not cover workload Ingress.

**6. Images, scans, supply chain, and SIEM.**
- Build patched golden images with Image Builder / Packer. Community CAPZ gallery images are for testing.
- Pin workload images by `@sha256:`, scan with `trivy` + `gitleaks`, and generate `syft` SBOMs.
- Ship `/var/log/kubernetes/audit/` (after you enable audit) to an off-cluster SIEM.
- Track CISA KEV + EPSS and keep Kubernetes inside the supported N-2 window ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)).
- Schedule encrypted etcd snapshots, store cluster config in Git, and harden the **management cluster** to the same Tier 1 bar as the workload cluster ([`docs/22`](22-operate-recover-and-respond.md)).

**Provider extras that CAPI will not do for you**

| Provider | Extra Tier 1 work after `clusterctl generate cluster` |
| :--- | :--- |
| **CAPA** | Internal API LB, encrypted EBS, tighten NodePort `30000–32767` from `0.0.0.0/0`, lock bastion SSH CIDRs |
| **CAPZ** | Internal API LB, disable public SSH NAT, prefer customer-managed disk keys if policy requires them |
| **CAPG** | Internal API LB, CMEK if Google-managed disk keys are not enough |
| **CAPV** | Restrict the kube-vip network, enable vSphere VM/datastore encryption, install CNI |
| **CAPX** | Restrict the kube-vip network, enable Prism disk encryption, install CNI (or use [CAREN](#cluster-api-runtime-extensions-nutanix-caren-what-tier-1-covers-out-of-the-box)) |
| **CAPO** | Disable the API floating IP, confirm Cinder volume encryption, open only required CNI ports |
| **Metal3** | Provide a firewalled API VIP, bake LUKS into the image, install CNI |

Re-run the [Tier 1 exit criteria](#tier-1-exit-criteria-how-you-verify-youre-done). A stock CAPI cluster already passes anonymous `get pods` = `no` and kubelet `readOnlyPort: 0`. `kube-bench`, PSA labels, and default-deny NetworkPolicies pass only after the steps above.

### Cluster API Runtime Extensions (Nutanix CAREN): What Tier 1 Covers Out of the Box

> **Last reviewed: December 31, 2026.** This section covers clusters created with [Cluster API Runtime Extensions - Nutanix (CAREN)](https://github.com/nutanix-cloud-native/cluster-api-runtime-extensions-nutanix), using the published ClusterClasses (`nutanix-quick-start`, `aws-quick-start`, `docker-quick-start`, `eks-quick-start`) and the official getting-started Cluster manifests. CAREN is the open-source ClusterClass / Runtime SDK layer. It is distinct from the paid NKP product. Confirm against the CAREN release you install.

CAREN sits on top of Cluster API. It mutates `ClusterClass` resources during topology reconciliation and installs add-ons from lifecycle hooks. The published ClusterClasses already include CIS- and STIG-oriented kubeadm flags. The official create-cluster examples then add a CNI and `aescbc` etcd encryption. That is more of Tier 1 than a raw `clusterctl generate cluster`, and it still leaves identity, default-deny networking, restricted PSA, KMS v2, scans, and SIEM to you.

Use two layers when reading the tables:

| Layer | What it is | What it turns on |
| :--- | :--- | :--- |
| **ClusterClass defaults** | `nutanix-quick-start` / `aws-quick-start` / `docker-quick-start` | CIS/STIG control-plane flags, kubelet CIS settings, local audit policy |
| **Official quick-start Cluster YAML** | Manifests such as `nutanix-cluster-cilium-helm-addon.yaml` | CNI (`Cilium` in the documented path), `encryptionAtRest.providers: [aescbc]`, CoreDNS, CSI/CCM as needed |

A Cluster that references the ClusterClass and omits `addons.cni` or `encryptionAtRest` leaves those two controls unset. CAREN documents both as opt-in variables; the getting-started examples set them for you.

#### What the default CAREN ClusterClass applies

These settings are baked into the published kubeadm ClusterClasses. They apply on Nutanix, AWS, and Docker unless you replace the ClusterClass.

| Tier 1 item | Status on a default CAREN ClusterClass | What is actually true |
| :--- | :--- | :--- |
| kubeadm PKI, `Node,RBAC`, `NodeRestriction`, kubelet lockdown, etcd mTLS | **Default** | Same kubeadm baseline as upstream CAPI. |
| API server / controller / scheduler profiling | **Default** | `--profiling=false` on all three. |
| Service-account lookup | **Default** | `--service-account-lookup=true`. |
| Extra admission plugins | **Default** | `DenyServiceExternalIPs,EventRateLimit,NodeRestriction`, plus an EventRateLimit config file. |
| TLS cipher suites | **Default** | API server, controller-manager, and scheduler set an explicit `--tls-cipher-suites` list (AES-GCM plus ChaCha20). Controller-manager and scheduler also set `--tls-min-version=VersionTLS12`. |
| kubelet CIS settings | **Default** | `readOnlyPort: 0`, `streamingConnectionIdleTimeout: 5m`, `eventRecordQPS: 5`, explicit `tlsCipherSuites`, `podPidsLimit: 4096`. Eviction thresholds are also set. |
| kubelet file permissions | **Default** | Post-kubeadm commands `chmod 600` the kubelet unit, drop-ins, and `/var/lib/kubelet/config.yaml`. |
| Kubernetes Audit Logging | **Partial** | Audit is always applied when the ClusterClass includes the CAREN cluster-config patch. Policy file is `/etc/kubernetes/audit-policy.yaml`. Logs go to `/var/log/audit/kube-apiserver-audit.log` with `maxage=30`, `maxbackup=90`, `maxsize=100`, compression on. Shipping those logs off-cluster is still yours. |
| Anonymous API auth | **Partial** | ClusterClass does not set `--anonymous-auth=false`. RBAC still denies anonymous `get pods`. |
| Private API | **Provider** | Nutanix still uses the VIP you supply. AWS ClusterClass sets an NLB and HTTPS health checks; CAPA `scheme` remains internet-facing until you set `clusterConfig.aws.controlPlaneLoadBalancer.scheme: internal`. |
| etcd encryption | **Customer** on ClusterClass alone | `encryptionAtRest` is skipped unless the Cluster variable is set. |
| CNI | **Customer** on ClusterClass alone | CNI install is a Cluster variable (`addons.cni.provider`). |
| OIDC | **Customer** | `clusterConfig.authentication.jwt` is opt-in and requires Kubernetes >= 1.34. |
| PSA `restricted` | **Customer** | `clusterConfig.podSecurityAdmission` is opt-in. If you enable the block and omit levels, enforce/audit/warn default to `privileged`, with `kube-system` exempt. |
| kubelet `protectKernelDefaults` / `seccompDefault` | **Customer** | Both are optional `kubeletConfiguration` fields. |
| Default-deny `NetworkPolicy` | **Customer** | Cilium/Calico can enforce policy after install. CAREN does not create default-deny policies or IMDS blocks. |
| Node disk encryption | **Provider / Customer** | AWS volume `encrypted` defaults to `false` in CAREN docs unless you set it (account-level EBS default encryption can still encrypt volumes). Nutanix disk encryption remains a Prism setting. |
| Hardened node images, `kube-bench`, SIEM, supply chain | **Customer** | CAREN looks up or accepts the AMI / Nutanix image you provide. It does not run CIS scans or ship SBOMs. |

#### What the official quick-start Cluster manifests add

The [Nutanix](https://nutanix-cloud-native.github.io/cluster-api-runtime-extensions-nutanix/getting-started/create-cluster/nutanix/) and AWS getting-started manifests set extra `clusterConfig` values on top of the ClusterClass:

| Control | Official Cilium quick-start | Notes |
| :--- | :--- | :--- |
| Policy-capable CNI | **Default** (`addons.cni.provider: Cilium`) | Alternate examples use Calico. Nutanix also supports Flow. Cilium default values enable Hubble; they do not install default-deny policies. |
| kube-proxy | Cilium examples set `kubeProxy.mode: disabled` | Cilium replaces kube-proxy. Calico examples leave kube-proxy in place. |
| etcd Secrets/ConfigMap encryption | **Partial** | `encryptionAtRest.providers: [aescbc]`. CAREN generates a local key in `<cluster>-encryption-config` and does not rotate it. This encrypts `secrets` and `configmaps`. It is **not** KMS v2. |
| CoreDNS | **Default** (`dns.coreDNS: {}`) | Needed for cluster DNS; not a security control by itself. |

#### Provider notes for CAREN clusters

| Provider | Extra CAREN behavior that matters for Tier 1 |
| :--- | :--- |
| **Nutanix (`nutanix-quick-start`)** | kube-vip for the control-plane VIP. CNI can be Cilium, Calico, or Flow. Official Cilium example enables `aescbc` and disables kube-proxy. API exposure follows the VIP network you choose. |
| **AWS self-managed (`aws-quick-start`)** | Same kubeadm CIS/STIG flags as Nutanix. Official examples enable Cilium or Calico and `aescbc`. Control-plane LB is an internet-facing NLB unless you set `scheme: internal`. Root-volume encryption stays off unless you set `encrypted: true` or the account has EBS encryption by default. |
| **Docker (`docker-quick-start`)** | Same kubeadm hardening flags. Lab use only. |
| **EKS (`eks-quick-start`)** | Managed control plane, so the kubeadm CIS/STIG flags above do not apply. CAREN disables kube-proxy and VPC CNI so you can install Cilium. Worker metadata uses IMDSv2 (`httpTokens: required`). EKS audit, encryption, and API exposure follow AWS EKS defaults, not the kubeadm ClusterClass. |

#### Opt-in CAREN variables that close remaining Tier 1 gaps

These exist in CAREN and are **not** enabled by the default ClusterClass or the official quick-start YAML:

```yaml
# On the Cluster, under spec.topology.variables[name=clusterConfig].value
podSecurityAdmission:
  enforce: restricted
  audit: restricted
  warn: restricted
authentication:                    # Kubernetes >= 1.34
  jwt:
    - issuer:
        url: https://issuer.example.com
        audiences: ["k8s"]
      claimMappings:
        username: { claim: email, prefix: "" }
        groups: { claim: groups, prefix: "" }
controlPlane:
  kubeletConfiguration:
    protectKernelDefaults: true
    seccompDefault: true
aws:
  controlPlaneLoadBalancer:
    scheme: internal
```

Worker `seccompDefault` / `protectKernelDefaults` go under `workerConfig.kubeletConfiguration`. AWS disk encryption goes under `controlPlane.aws.volumes.root.encrypted` and `workerConfig.aws.volumes.root.encrypted`.

#### What you still do on a CAREN cluster

Start from the official Cilium quick-start, not from a bare ClusterClass. That path already turns off profiling, writes local audit logs, applies CIS kubelet settings, installs Cilium, and encrypts Secrets with local `aescbc`. Skip re-doing those items. Do the remaining work in `clusterConfig` where CAREN exposes a variable, and on the workload cluster where it does not.

**1. Measure, and confirm the quick-start variables are actually set.**
- Run the same Tier 1 scans as upstream CAPI.
- Confirm the Cluster has `addons.cni.provider` and `encryptionAtRest`. A Cluster that only references `nutanix-quick-start` or `aws-quick-start` still has no CNI and no etcd encryption.

**2. Close the remaining control-plane and node gaps.**
- Private API:
  - **AWS CAREN:** set `clusterConfig.aws.controlPlaneLoadBalancer.scheme: internal` and restrict `6443`.
  - **Nutanix CAREN:** keep the kube-vip on a management network that is not internet-reachable; firewall `6443`.
- API server flags CAREN still leaves unset: `--anonymous-auth` (RBAC already blocks anonymous `get pods`) and `--tls-min-version` on the API server itself. Add them in the ClusterClass if CIS requires the flags explicit.
- Ship CAREN's local audit files (`/var/log/audit/kube-apiserver-audit.log`) off-cluster. CAREN writes and rotates them; it does not install a SIEM agent.
- Disk encryption:
  - **AWS:** `controlPlane.aws.volumes.root.encrypted: true` and the same on `workerConfig` (or enable account-level EBS default encryption). Add `encryptionKey` for a customer-managed KMS key.
  - **Nutanix:** enable Prism / AHV disk encryption; CAREN does not toggle it.
- Set kubelet `protectKernelDefaults: true` and `seccompDefault: true` on both `clusterConfig.controlPlane.kubeletConfiguration` and `workerConfig.kubeletConfiguration`.
- Confirm containerd socket permissions on the AMI / Nutanix image you selected.

**3. Turn on OIDC and stop using the admin kubeconfig for humans.**
- On Kubernetes >= 1.34, set `clusterConfig.authentication.jwt` to your IdP issuer, audiences, and claim mappings, with MFA.
- Bind IdP groups to least-privilege Roles. Keep `clusterctl get kubeconfig` as sealed break-glass ([`docs/22`](22-operate-recover-and-respond.md)).
- On Kubernetes older than 1.34, configure OIDC on the ClusterClass yourself; CAREN's structured authentication handler rejects older versions.

**4. Enforce restricted PSA and add CEL guardrails.**
- Preferred: set `clusterConfig.podSecurityAdmission` to `enforce/audit/warn: restricted` (keep `kube-system` exempt, and add any other platform namespaces that cannot run restricted).
- Alternative: label each app namespace, same as upstream CAPI.
- CAREN does not install CEL `ValidatingAdmissionPolicy` objects. Apply those on the workload cluster ([`labs/03`](../labs/03-policy-and-admission/README.md)).
- Default `automountServiceAccountToken: false` on workload ServiceAccounts.

**5. Keep Cilium/Calico, then apply default-deny.**
- The quick-start CNI enforces NetworkPolicy; it does not create default-deny rules.
- Apply default-deny ingress/egress, DNS allows, app allows, and IMDS blocks in every app namespace ([`labs/04`](../labs/04-network-zero-trust/README.md)).
- Install `cert-manager` on the workload cluster for Ingress TLS. CAREN's add-on set does not include it.

**6. Encryption bar, images, supply chain, SIEM.**
- Official quick-start `aescbc` is local-key encryption for `secrets` and `configmaps`. If Tier 1 for your platform means **KMS v2**, replace that path with a KMS provider; CAREN does not ship KMS v2.
- Point AMI lookup / Nutanix image lookup at patched golden images, not an unmaintained base OS.
- Add CI image pinning, `trivy` / `gitleaks`, SBOMs, KEV/EPSS tracking, and Kubernetes upgrade SLAs.
- Schedule encrypted etcd snapshots, store Cluster / ClusterClass config in Git, and harden the management cluster to the same Tier 1 bar ([`docs/22`](22-operate-recover-and-respond.md)).

**CAREN vs upstream CAPI: remaining work at a glance**

| Tier 1 task | Upstream CAPI | CAREN official Cilium quick-start |
| :--- | :--- | :--- |
| Profiling off, CIS kubelet flags, local audit policy | You add them | Already on |
| Install Cilium or Calico | You install | Already on if the example set `addons.cni` |
| etcd encryption | You configure KMS v2 | `aescbc` local key is on; KMS v2 is still yours |
| Private API | You configure per provider | Still yours (`scheme: internal` on AWS; restricted VIP on Nutanix) |
| OIDC | You configure API server flags | Set `clusterConfig.authentication` on Kubernetes >= 1.34 |
| PSA `restricted` | You label namespaces | Set `clusterConfig.podSecurityAdmission` or label namespaces |
| Default-deny NetworkPolicy + IMDS | You apply | You apply |
| CEL policies, `cert-manager`, SA token automount | You apply | You apply |
| Disk encryption, golden images, SIEM, supply chain, scans | You do all of it | You do all of it |
| etcd snapshots, GitOps, management-cluster hardening | You do all of it | You do all of it |

Re-run the [Tier 1 exit criteria](#tier-1-exit-criteria-how-you-verify-youre-done). On a CAREN Cilium quick-start, `kube-bench` should already pass more master/node CIS checks than raw CAPI. PSA labels (or cluster-wide PSA), `kubectl get networkpolicies -A`, and the supply-chain/`trivy` gates still fail until you finish the list above.

---

## Tier 2: Enterprise Regulated (SOC 2 Type II, ISO 27001, PCI-DSS v4.0, HIPAA, GDPR)

**Target:** Platforms selling to regulated enterprises, healthcare, payments, or EU customers. Builds **immutable automation, cryptographic provenance, Zero Trust identity, and runtime detection** on top of Tier 1.

### General Steps the Platform Team Takes
1. **Move to immutable, pre-hardened golden node images (zero SSH patching).**
   - Build RHEL 9 or Ubuntu Pro LTS node images in CI via **Packer / Kubernetes Image Builder** (and **Cluster API** / managed NodeGroups) with **SELinux / AppArmor** enforcing, `auditd`, **AIDE** file integrity monitoring, and **Kubernetes-tailored OpenSCAP (`oscap`) / Canonical USG (`usg`) CIS Level 1–2** baselines baked in ([`docs/04`](04-stig-cis-nsa-deep-dive.md), [`blueprints/`](../blueprints/)).
   - Enable Ubuntu Pro **ESM** (or RHEL EUS) so OS CVE SLAs never stall.
2. **Adopt Zero Trust networking & cryptographic workload identity.**
   - Enable transparent CNI node-to-node encryption (**Cilium** / **Calico**).
   - Deploy **SPIFFE/SPIRE** with **Istio** or **Cilium mTLS** so east-west service traffic uses short-lived cryptographic X.509 **SVIDs** instead of static secrets or IP trust ([`docs/06`](06-supply-chain-and-zero-trust.md)).
   - Enforce hard or segmented multi-tenancy (separate clusters or dedicated node pools for PCI-DSS **CDE** or GDPR regional residency).
3. **Eliminate static secrets with external secret managers.**
   - Deploy **HashiCorp Vault / OpenBao** or cloud Secrets Manager + **External Secrets Operator (ESO)** / Secrets Store CSI Driver with short-lived dynamic DB/cloud credentials.
4. **Enforce signed supply chain & VEX-backed vulnerability automation.**
   - Sign every container image, Helm chart, and SBOM in CI with **Cosign / Notation** (aiming for **SLSA Level 2+** / **NIST SSDF**) and mirror approved artifacts into an internal **Harbor** registry.
   - Enforce admission-time signature verification via **Kyverno** or **OPA Gatekeeper** ([`labs/03`](../labs/03-policy-and-admission/README.md), [`labs/05`](../labs/05-supply-chain-sbom-cosign/README.md)).
   - Automate daily advisory/SBOM rescanning across **NVD / OSV / GHSA / CSAF** feeds (`trivy-operator`, Dependency-Track) and publish **VEX** statements for non-exploitable CVEs ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)).
5. **Deploy eBPF runtime threat detection & continuous offensive testing.**
   - Install **Falco** or **Tetragon** DaemonSets mapped to MITRE ATT&CK and wire alerts into your off-cluster SIEM with defined incident SLAs (e.g., 72h GDPR notice) ([`labs/07`](../labs/07-runtime-falco-tetragon/README.md)).
   - Run scheduled **SAST/DAST** (`Nuclei`, `OWASP ZAP`, or scoped staging AI pentesting like **OpenHack/ARTEX**) and verify SIEM alerts fire ([`docs/16`](16-offensive-testing-and-ai-pentesting.md)).
   - Publish an IR runbook (contain, preserve, rotate, rebuild, notify) and run a tabletop twice a year ([`docs/22`](22-operate-recover-and-respond.md)).
6. **Add privacy-by-design, privileged-access operations, and audit evidence pipelines.**
   - Scrub PII from stdout logs, use per-tenant encryption keys for GDPR Right to Erasure (crypto-shredding), and archive monthly scan/config/RBAC reports for SOC 2 / ISO 27001 / QSA auditors.
   - Require phishing-resistant MFA, just-in-time cluster-admin, session recording for `exec`, and quarterly RBAC recertification.
   - Back up PVs with Velero/CSI, keep an immutable copy, and restore etcd + a sample volume at least quarterly.
   - Give GitOps controllers least privilege, protect the production Git branch, and harden the management cluster to this same Tier 2 bar ([`docs/22`](22-operate-recover-and-respond.md)).
   - Encrypt PersistentVolumes, restrict snapshot RBAC, and send required internet egress through a gateway or FQDN allowlist.

### Tier 2 Exit Criteria
```bash
# OS MAC + CIS/SCAP baseline verified on golden images
getenforce || sudo aa-status
oscap xccdf eval --tailoring-file k8s.xml ...   # Or: sudo usg audit --tailoring-file k8s.xml
# Signed supply chain + continuous cluster monitoring + runtime eBPF active
cosign verify <private-registry/app@sha256:...>
kubectl get clusterpolicies,vulnerabilityreports,configauditreports -A
kubectl -n falco get ds falco || kubectl -n kube-system get ds tetragon
# Recovery and privileged access
velero backup get                                          # Recent successful backup
kubectl get clusterrolebindings | grep cluster-admin       # Standing human cluster-admin is absent or JIT-only
```

### Cluster API and CAREN clusters: Tier 2 in brief

> **Last reviewed: December 31, 2026.** Finish the Tier 1 remaining-work lists for [CAPI](#what-you-still-do-on-a-default-upstream-capi-cluster) or [CAREN](#what-you-still-do-on-a-caren-cluster) first. Tier 2 sits on that baseline.

Cluster API's useful Tier 2 contribution is **lifecycle**. `MachineDeployment` rolling updates, `MachineHealthCheck`, and ClusterClass upgrades replace nodes from a new image. That is the machinery for immutable golden images. CAPI does not build those images, turn on SELinux/AppArmor, or install SPIRE, Vault, Cosign admission, or Falco.

CAREN keeps that CAPI machinery and adds ClusterClass rollout of kubeadm flags plus CNI/CSI/CCM add-ons. The official Cilium quick-start enables Hubble, which gives flow visibility. Hubble is network telemetry; Falco or Tetragon is still a separate install. CAREN image lookup uses whatever AMI or Nutanix image you point it at.

| Tier 2 item | Upstream CAPI | CAREN Cilium quick-start |
| :--- | :--- | :--- |
| Immutable node replacement | **Default** (`MachineDeployment` / ClusterClass rollout) | **Default** (same CAPI machinery) |
| Hardened golden images (SELinux/AppArmor, `auditd`, AIDE, SCAP) | **Customer** | **Customer** (image lookup only) |
| CNI node-to-node encryption | **Customer** (after you install Cilium/Calico) | **Customer** (CAREN Cilium defaults leave `encryption.enabled` unset) |
| SPIFFE/SPIRE and mesh mTLS | **Customer** | **Customer** |
| Vault / OpenBao / ESO | **Customer** | **Customer** |
| Cosign signing + Kyverno/Gatekeeper admission | **Customer** | **Customer** |
| Falco / Tetragon + SIEM incident SLAs | **Customer** | **Customer** |
| Privacy pipelines and auditor evidence | **Customer** | **Customer** |

**What you still do on both paths**
1. Build RHEL 9 or Ubuntu Pro images with Image Builder / Packer, point CAPI machine templates or CAREN image lookup at those IDs, and roll nodes. Keep SSH patching out of the runbook.
2. Enable Cilium or Calico encryption. On CAREN, pass Cilium Helm values through `addons.cni.values`.
3. Install SPIRE plus Istio or Cilium mTLS. Split PCI CDE and GDPR residency onto dedicated clusters or node pools.
4. Install Vault/OpenBao or a cloud secret manager plus ESO. Stop putting long-lived DB passwords in Kubernetes Secrets.
5. Sign images, charts, and SBOMs in CI; verify signatures at admission; run `trivy-operator` and publish VEX.
6. Install Falco or Tetragon, ship alerts off-cluster, schedule SAST/DAST, and archive monthly scan/RBAC reports for SOC 2 / ISO / QSA.
7. Add JIT admin access, PV backups with a restore drill, an IR runbook, and management-cluster hardening ([`docs/22`](22-operate-recover-and-respond.md)).

CAREN extra: keep ClusterClass + Git so image IDs and kubeadm flags survive upgrades. Use Hubble for network evidence; still install a runtime detector.

Re-run the [Tier 2 exit criteria](#tier-2-exit-criteria). A stock CAPI or CAREN cluster fails `getenforce` / `aa-status`, `cosign verify`, and the Falco/Tetragon DaemonSet check until the list above is done.

---

## Tier 3: Maximum High-Assurance / Federal / Defense / Quantum-Ready (FedRAMP High, FISMA, DoD IL4–IL6, Air-Gapped)

**Target:** US Federal agencies, DoD contractors (CMMC / IL4–IL6), National Security Systems, sovereign clouds, and critical infrastructure. Adds **end-to-end CMVP-validated FIPS 140-3, DISA STIGs, hardware roots of trust, air-gap capability, continuous ATO automation, and Post-Quantum Cryptography (PQC)** on top of Tier 2.

### General Steps the Platform Team Takes
1. **Define your Authorization Boundary & choose a FIPS-validated foundation.**
   - Document every component inside the boundary (including CI/CD, registry, Vault/HSM, and off-cluster **SIEM** — nothing processing federal data/logs may leak outside the boundary!) ([`docs/07`](07-audit-and-ato-readiness.md)).
   - Select a FIPS-validated control plane & distro (**EKS GovCloud, AKS Gov, OpenShift FIPS, RKE2, UDS Core**, or **CAPI** with FIPS-compiled binaries — [`docs/13`](13-k8s-distros-and-cloud-fips-matrix.md), [`docs/17`](17-vendor-pros-cons-and-secure-platform-path.md)).
2. **Enforce hardware root of trust & OS FIPS 140-3 + DISA STIG.**
   - Enable **UEFI Secure Boot**, **TPM 2.0** measured boot, and FIPS-cipher **LUKS** disk encryption; back KMS/PKI root keys with a **FIPS 140-3 Level 2/3 HSM**.
   - Bake **RHEL 9 FIPS** or **Ubuntu Pro `fips-updates`** golden images (`fips=1` -> `/proc/sys/crypto/fips_enabled == 1`) hardened against **DISA STIG** (zero unresolved **CAT I** findings) with explicit Kubernetes tailoring XML exceptions cross-referenced in your **SSP** ([`docs/03`](03-fips-deep-dive.md), [`docs/04`](04-stig-cis-nsa-deep-dive.md)).
3. **Close the entire FIPS 140-3 cryptographic boundary (every layer!).**
   - Verify **every** binary handling TLS/crypto is built with a CMVP-validated module (`kube-apiserver`, `etcd`, `kubelet`, `containerd`, Ingress/Envoy/Istio mesh, backup agents, and polyglot apps: Go 1.24 `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only`, OpenSSL 3 FIPS, Java **BCFIPS**).
   - Switch CNI encryption to **IPSec (AES-GCM)** — **never** WireGuard/ChaCha20 in strict FIPS mode.
   - Maintain a **FIPS 140-3 CMVP Certificate Matrix** mapping every component to its active NIST CMVP Certificate #.
4. **Build SLSA Level 3+ hermetic pipelines & air-gapped operations (IL5/IL6).**
   - Mirror all OCI images (e.g., **DoD Iron Bank** / Chainguard FIPS / UBI), Helm charts, OS repos, and Trivy vulnerability DBs into an internal **Harbor** registry using **Zarf / Hauler / `skopeo`**, with offline Cosign/Notation verification and internal PKI + NTP.
   - Enforce **gVisor / Kata Containers** sandboxing for untrusted or multi-tenant workloads and hard multi-tenancy (dedicated clusters per Impact Level).
5. **Execute your Post-Quantum Cryptography (PQC) & crypto-agility plan.**
   - Upgrade all at-rest symmetric encryption (`etcd` KMS v2, LUKS, backups, IPSec) to **AES-256** and hashes to **SHA-384/512**.
   - Generate a **CBOM** (CycloneDX 1.6), automate 100% of certificate rotation (`cert-manager` + Vault + SPIRE), enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** to defeat **HNDL**, and track **ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and LMS/XMSS** for **NSA CNSA 2.0 (2026–2033)** and **NIST IR 8547 (2030/2035)** ([`docs/14`](14-post-quantum-cryptography-pqc.md)).
6. **Automate Continuous ATO (cATO), ConMon & formal assessment readiness.**
   - Map all controls to **NIST SP 800-53 Rev 5** (and **FedRAMP 20x** KSIs) via machine-readable **OSCAL** (**Lula**) and **MITRE SAF** (`cinc-auditor` -> `.ckl` checklists / Heimdall).
   - Enforce **CISA BOD 26-04** (3–14 day KEV) and 30/90/180-day **POA&M** remediation SLAs via automated immutable node/image rebuilds.
   - Run pre-audit purple-teaming (**Stratus Red Team**) and scoped staging pentesting (using an **in-boundary LLM** if using AI tools!) ahead of your independent **3PAO / SCA** penetration test (**SAP -> SAR -> AO ATO**).
   - Keep backups, restore drills, IR evidence, and the SIEM **inside the authorization boundary**. Use immutable or air-gapped backup copies and HSM-backed backup keys ([`docs/22`](22-operate-recover-and-respond.md)).

### Tier 3 Exit Criteria
```bash
# 1. Kernel + OpenSSL + Binary + TLS + PQC cryptographic verification
cat /proc/sys/crypto/fips_enabled                                # Must be: 1
openssl list -providers                                          # Must show: fips
./bin/fips-inspector binary /usr/bin/kube-apiserver              # Must show: GOFIPS140 / BoringCrypto
./bin/fips-inspector tls <apiserver-or-ingress>:6443             # FIPS 140-3 / NIST 800-52 PASS
./bin/fips-inspector pqc <ingress>:443                           # Hybrid ML-KEM check
# 2. DISA STIG + CNI FIPS + OSCAL evidence
oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig --tailoring-file k8s-stig.xml ...
cilium status --verbose | grep -i ipsec                          # IPSec AES-GCM active
lula validate -f oscal-component.yaml                            # Automated OSCAL PASS
# 3. In-boundary recovery evidence
# Last restore drill date, immutable backup location, and IR runbook are in the ConMon package
```

### Cluster API and CAREN clusters: Tier 3 in brief

> **Last reviewed: December 31, 2026.** Tier 3 on CAPI or CAREN is a **DIY authorization**. You supply FIPS binaries, FIPS/STIG images, HSM-backed keys, and air-gap mirrors. kubeadm TLS and etcd mTLS are transport security; CMVP validation is a separate claim. Paid [NKP](https://portal.nutanix.com/page/documents/details?targetId=Nutanix-Kubernetes-Platform-v2_19%3Atop-nkp-license-feature-support-matrix-r.html) FIPS builds are a different product from open-source CAREN. See [`docs/13`](13-k8s-distros-and-cloud-fips-matrix.md).

| Tier 3 item | Upstream CAPI | CAREN |
| :--- | :--- | :--- |
| FIPS-compiled control plane / kubelet / containerd | **Customer** (you build or buy the binaries and images) | **Customer** (same; ClusterClass CIS/STIG flags are kubeadm settings, and FIPS mode lives in the OS and binaries) |
| OS FIPS + DISA STIG + Secure Boot / TPM / LUKS | **Customer** | **Customer** |
| etcd encryption suitable for federal KMS | **Customer** (KMS v2 + HSM) | **Partial** if you enabled `aescbc` or `secretbox`: local key, no rotation. Replace with KMS v2 + HSM for Tier 3. |
| CNI FIPS encryption (IPSec AES-GCM) | **Customer** | **Customer** (Cilium encryption is off in CAREN defaults; pass IPSec AES-GCM via Helm values. WireGuard stays off the FIPS path.) |
| Private registry / air-gap pulls | **Customer** (set kubeadm `imageRepository` yourself) | **Partial**: `kubernetesImageRepository`, `proxy`, and `imageRegistries` exist as Cluster variables. You still mirror every image, chart, OS repo, and vuln DB. |
| SLSA L3, gVisor/Kata, dedicated IL clusters | **Customer** | **Customer** |
| PQC, CBOM, hybrid PQ TLS | **Customer** | **Customer** |
| OSCAL / cATO / 3PAO evidence | **Customer** | **Customer** |
| etcd/PV backups, restore drills, IR runbooks | **Customer** | **Customer** |

**What you still do on both paths**
1. Draw the authorization boundary around the management cluster, workload clusters, CI, registry, KMS/HSM, and SIEM.
2. Boot FIPS golden images (`fips=1`), enable Secure Boot and TPM measured boot, and encrypt disks with FIPS LUKS or cloud KMS backed by an HSM.
3. Run FIPS-built `kube-apiserver`, `etcd`, `kubelet`, and `containerd`. Enable Cilium/Calico **IPSec AES-GCM**. Keep a CMVP certificate matrix.
4. Mirror artifacts into Harbor with Zarf / Hauler / `skopeo`. On CAREN, set `kubernetesImageRepository` and registry credentials so kubeadm and add-ons pull from that mirror.
5. Move etcd to KMS v2 with AES-256, generate a CBOM, automate cert rotation, and enable hybrid PQ TLS on Ingress.
6. Map controls in OSCAL (Lula), enforce KEV/POA&M SLAs with immutable image rebuilds, and keep 3PAO evidence inside the boundary.
7. Keep encrypted, immutable backups and restore-drill evidence inside the boundary, with an in-boundary IR runbook ([`docs/22`](22-operate-recover-and-respond.md)).

Re-run the [Tier 3 exit criteria](#tier-3-exit-criteria). `/proc/sys/crypto/fips_enabled`, FIPS OpenSSL providers, `fips-inspector` on `kube-apiserver`, Cilium IPSec, and Lula all fail on a stock CAPI or CAREN cluster until you finish the list above.

---

## Tier 4: Situational Add-Ons (Apply Only What Matches Your Platform)

Only execute the sub-playbooks below if they apply to your workloads, OS mix, or legal jurisdiction:

### A. If You Run AI / ML, LLMs, GPUs, or Autonomous Agents
1. **Ban untrusted Python Pickle weights** (`.pkl`/`.pt`); enforce **SafeTensors** + CI `modelscan` + Sigstore `model-signing` + **ML-BOMs** ([`labs/08`](../labs/08-ai-ml-security/README.md)).
2. **Isolate GPUs & AI agents**: Partition multi-tenant GPUs with **NVIDIA MIG**, enforce GPU `ResourceQuota`, sandbox code-executing agents on **gVisor / Kata** `RuntimeClass`, and apply strict egress `NetworkPolicy` blocking public internet & IMDS.
3. **Protect inference & RAG**: Isolate vector DBs per tenant, add prompt/output guardrails + PII redaction (Presidio / NeMo Guardrails), and run continuous LLM red-teaming (`garak` / `PyRIT`).
4. **High-sensitivity AI governance**: Evaluate **Confidential GPUs** (**AMD SEV-SNP / Intel TDX** + NVIDIA Confidential Computing) and align documentation/logging to **NIST AI RMF**, **ISO/IEC 42001**, **MITRE ATLAS**, and the **EU AI Act** ([`docs/11`](11-ai-ml-security-standards-and-k8s.md)).

### B. If You Run Windows Worker Nodes
1. Block `hostProcess: true` for untrusted pods, enforce non-Administrator `runAsUserName`, authenticate to Active Directory via **gMSA** (never hardcoded passwords), and enable Windows FIPS mode via Group Policy ([`docs/15`](15-k8s-official-security-concepts.md)).

### C. If Specific Sector or Regional Regulations Apply
- Use [`docs/02-compliance-crosswalk.md`](02-compliance-crosswalk.md) and [`docs/08-certifications-and-regulations.md`](08-certifications-and-regulations.md) to layer only the delta controls on top of Tier 2/3 (e.g., **ITAR/EAR** US-Persons-only ops; **EU DORA** exit strategy + **TLPT**; **EU CRA/NIS2** 24h exploit reporting + mandatory SBOMs; **OECD CRS/FATCA/SOX** immutable financial audit trails; **NERC CIP** electronic security perimeters; **BSI C5 / SecNumCloud / IRAP** sovereign cloud hosting).
