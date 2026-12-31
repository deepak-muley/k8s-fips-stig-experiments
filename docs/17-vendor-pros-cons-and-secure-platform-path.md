# Choosing a Kubernetes Vendor for Maximum Security: Pros, Cons & the Path Forward

> **Last reviewed: December 30, 2026.** Feature status and source links are in [`docs/13-k8s-distros-and-cloud-fips-matrix.md`](13-k8s-distros-and-cloud-fips-matrix.md). The pros and cons below are engineering judgments based on public documentation.

No platform is "most secure" in the abstract. The right choice depends on your threat model, where the platform must run, and how much security engineering your team can sustain. For most organizations, the most secure outcome is a **supported vendor platform with a hardened, independently verified layer on top**.

This guide covers:
1. Using a vendor versus building your own
2. Pros, cons, and remaining work for each platform
3. The general path for a team adopting a platform
4. The general path for a vendor or internal team that builds the platform

---

## 1. Using a Vendor vs. Building Your Own

### Pros of using a vendor

- **Faster time to a defensible baseline.** Hardened OS images, FIPS builds, and secure control-plane settings arrive pre-integrated.
- **Inherited or pre-mapped compliance.** Cloud services contribute authorized controls. Distributions contribute STIGs, CIS profiles, and scan evidence that assessors recognize.
- **Validated cryptography without running a certification program.** FIPS 140-3 validation is slow and expensive to do yourself.
- **Tested upgrades and patch commitments.** The vendor tests that hardening survives upgrades and publishes CVE fix timelines.
- **Accountable support** during incidents and audits.
- **Smaller team.** Your engineers focus on policy, applications, and detection.

### Cons of using a vendor

- **Less control.** Managed control planes and locked node images limit custom hardening and forensic access.
- **You wait on the vendor** for patches, FIPS certificates, STIG updates, and post-quantum support.
- **Cost grows with coverage.** Runtime security, FIPS images, and AI guardrails are often paid extras.
- **Lock-in.** Proprietary policy, identity, and operations tooling make exits harder.
- **Vendor roadmap risk.** Features get retired, as with GKE Policy Controller and the UDS Core Registry1 flavor.
- **Larger or opaque attack surface.** Bundled dashboards, operators, and management planes add privileged components you must trust.
- **False confidence.** "Compliant" marketing can hide controls that are off by default, and a passing scan does not prove a control works.
- **Lag in regulated regions.** New security features often reach commercial regions before government ones.

### When building your own makes sense

Consider DIY Cluster API or `kubeadm` when you need control no vendor offers, must avoid a particular supplier, or treat the platform itself as your product. Budget for a permanent team that owns image builds, FIPS rebuilds, upgrades, CVE response, and audit evidence.

| Approach | Speed | Control | Ongoing team effort | Best fit |
| :--- | :--- | :--- | :--- | :--- |
| Managed cloud | Fastest | Low–medium | Low | Public-cloud workloads |
| Turnkey air-gapped | Medium (procurement) | Low | Low–medium | Classified, disconnected sites |
| Integrated vendor platform | Fast | Medium | Medium | On-prem and hybrid with one supplier |
| Hardened core + add-on layer | Medium | High | Medium–high | Defense and edge teams wanting flexibility |
| DIY | Slowest | Highest | Highest | Specialized needs with a dedicated team |

---

## 2. Pros, Cons & Path by Platform

Each path lists the steps specific to that platform. All of them also need the common steps in Section 3.

### AWS EKS

**Pros**
- Default KMS v2 envelope encryption for all Kubernetes API data.
- Auto Mode provides immutable, SELinux-enabled nodes with no SSH and a 21-day maximum lifetime.
- Broad ecosystem: GuardDuty, Inspector, ECR managed signing, Nitro Sandboxes.

**Cons**
- You assemble most controls yourself, including audit log export, pod security, and policy enforcement.
- FIPS endpoints and FIPS AMIs are limited to certain regions.
- Nitro Sandboxes launched in commercial regions only.

**Path**
1. Create a landing zone in GovCloud or an in-scope region with a private API endpoint and a customer-managed KMS key.
2. Enable all control-plane log types and archive them in a separate account.
3. Use Auto Mode with `fips: true` and `kernelLockdown: "integrity"`, or Bottlerocket FIPS AMIs.
4. Enforce restricted PSA, default-deny network policies, and Kyverno or Gatekeeper.
5. Sign images in ECR and verify signatures at admission.
6. Turn on GuardDuty EKS runtime monitoring and Inspector, and use EKS Pod Identity for workloads.

### Azure AKS

**Pros**
- AKS Automatic preconfigures Azure RBAC, workload identity, and deployment safeguards.
- Tight integration with Entra ID, Azure Policy, Key Vault, and Defender.
- A disconnected option exists through Azure Local.

**Cons**
- AKS Standard defaults to local accounts and no pod security enforcement.
- The newer KMS experience is not yet in Azure Government, and managed image verification is documented as an audit-only preview.
- Disconnected Azure Local has a narrower feature set and eligibility requirements.

**Path**
1. Create a private cluster with Entra ID integration, Azure RBAC, and local accounts disabled.
2. Use FIPS-enabled node pools and customer-managed keys in Key Vault.
3. Send `kube-audit` logs to a protected workspace.
4. Enforce the restricted pod security initiative and default-deny network policies.
5. Enable Defender for Containers and add an enforcing image-signature check.
6. Use the Istio add-on with strict mTLS where FIPS in-transit protection is required.

### Google GKE

**Pros**
- Strong defaults, especially in Autopilot, with encryption at rest and inside the VPC.
- Mature isolation: gVisor, microVMs, Agent Sandbox, and confidential GPUs.
- Binary Authorization provides managed deploy-time signature enforcement.

**Cons**
- Google's FIPS approach may need explanation to assessors who expect OS FIPS mode.
- Some controls conflict, such as Container Threat Detection and GKE Sandbox.
- Several add-on services lag GKE in DoD authorization, and Policy Controller is being retired.

**Path**
1. Deploy inside an Assured Workloads folder and confirm every service is in scope.
2. Restrict control-plane access and use a least-privilege node service account with Workload Identity Federation.
3. Enable application-layer secrets encryption with Cloud KMS.
4. Enforce PSA and `ValidatingAdmissionPolicy`, plus default-deny network policies.
5. Require attestations through Binary Authorization.
6. Choose per cluster between GKE Sandbox and Container Threat Detection, and add Model Armor at the inference gateway.

### Google Distributed Cloud air-gapped

**Pros**
- The most complete default posture reviewed, from hardware roots of trust to signed platform releases.
- DoD IL6 provisional authorization and physical isolation between organizations.
- Managed AI services available inside the disconnected boundary.

**Cons**
- Requires Google-supplied hardware, an accredited facility, and a substantial procurement.
- Limited freedom to customize infrastructure, and a smaller catalog than public Google Cloud.
- Heavy dependence on one supplier and its operator model.

**Path**
1. Prepare the accredited facility and agree on the operator model.
2. Design organizations, projects, and dedicated clusters around trust boundaries.
3. Connect your identity provider with MFA and assign least-privilege roles.
4. Configure customer-managed keys, organization policies, and pod-level network policies.
5. Set up a controlled process to import, scan, and sign your own artifacts.
6. Export logs to your security operations center and complete your system's authorization.

### Red Hat OpenShift

**Pros**
- One vendor owns the OS, Kubernetes, and most security add-ons.
- Secure pod defaults, a dedicated DISA STIG for 4.x, and automated compliance remediation.
- The widest self-managed coverage of mesh, workload identity, sandboxing, and AI security.

**Cons**
- Higher licensing cost and resource footprint. Full coverage needs extra subscriptions.
- FIPS, etcd encryption, and STIG scanning are opt-in, and FIPS must be chosen at install.
- OpenShift-specific APIs increase lock-in, and some advanced features remain in preview.

**Path**
1. Pick a release with confirmed FIPS 140-3 certificates and STIG coverage, then install with `fips: true` and encrypted disks.
2. Enable AES-GCM etcd encryption.
3. Apply the Compliance Operator STIG profiles and install the File Integrity Operator.
4. Add default-deny project templates, egress firewalls, and OVN IPsec.
5. Enforce `ClusterImagePolicy` signatures and deploy Service Mesh with strict mTLS.
6. Add Advanced Cluster Security, forward logs off-cluster, and enable OpenShift AI guardrails if needed.

### RKE2 / Rancher Government Solutions

**Pros**
- Lightweight, hardened core with FIPS builds and secrets encryption by default.
- Dedicated DISA STIG and wide adoption in defense environments.
- Runs on many operating systems and infrastructures.

**Cons**
- You own host OS hardening and most layers above the core.
- Only Canal is FIPS-built, there is no documented KMS provider, and the CIS audit policy logs nothing by default.
- The STIG-ready build, attested supply chain, and supported runtime security are commercial offerings.

**Path**
1. Build a FIPS and STIG hardened golden OS image.
2. Install RKE2 Government, or standard RKE2 with `profile: cis` and Canal.
3. Write a real audit policy and ship logs off-cluster.
4. Add UDS Core or an equivalent set of policy, mesh, and SSO components.
5. Add NeuVector for runtime blocking and a private registry with signature enforcement.

### Defense Unicorns UDS Core (add-on layer)

**Pros**
- Default-deny networking, strict mTLS, admission policy, SSO, and Falco arrive pre-integrated.
- Built for air-gapped delivery with Zarf and backed by control mappings.

**Cons**
- It is not a distribution. You still secure the OS and cluster underneath.
- FIPS images require a support agreement, and applications must adopt the UDS packaging model.
- Combining it with hardened hosts can require documented exceptions.

**Path**
1. Start from a hardened, tested distribution such as RKE2.
2. Build a bundle with the `unicorn` flavor and test it on your exact FIPS OS.
3. Onboard applications as UDS packages and keep exemptions minimal.
4. Record any host or CIS exceptions and export logs to an external store.

### Nutanix NKP

**Pros**
- Upstream-aligned Kubernetes on Cluster API and Flux, with CIS hardening by default.
- FIPS builds, STIG-hardened images, Gatekeeper, Istio, and fleet scanning in paid tiers.
- Air-gapped deployment in every tier and close integration with Nutanix infrastructure.

**Cons**
- Key security features require Pro or Ultimate, and the Pro Ubuntu images are limited to AHV.
- Runtime detection, sandboxing, and AI guardrails are less established in public documentation.
- Support follows the upstream 14-month Kubernetes window.

**Path**
1. License Pro or Ultimate and confirm the supported FIPS OS and infrastructure combination.
2. Create clusters in FIPS mode from hardened images, with `aescbc` etcd encryption and restricted PSA.
3. Roll out Gatekeeper constraints and default-deny policies through GitOps.
4. Enable Istio strict mTLS and Harbor scanning with signature verification.
5. Add runtime detection and forward logs to an external SIEM.

### VMware vSphere Kubernetes Service

**Pros**
- Restricted PSA and secrets encryption by default.
- Inherits vSphere security, and workload clusters hold no broad infrastructure credentials.
- Curated NSA/CISA policy bundle and a FIPS-compliant Istio add-on.

**Cons**
- Tied to the VMware Cloud Foundation stack and its licensing.
- Node images cannot be modified, so you rely on Broadcom's STIG evidence.
- Runtime detection and sandboxing need third-party tools.

**Path**
1. Harden the underlying VCF environment and enable VM encryption.
2. Create clusters with FIPS enabled and explicit TLS settings.
3. Install Gatekeeper and move the Policy Bundle from warn to deny.
4. Apply default-deny network policies and Istio strict mTLS.
5. Use Harbor with signature enforcement and add runtime detection and log forwarding.

### DIY Cluster API / `kubeadm`

**Pros**
- Complete control over components, configuration, and forensics.
- No platform license and minimal lock-in.

**Cons**
- Highest engineering cost and the greatest risk of gaps or drift.
- You produce all evidence and carry all patching responsibility.

**Path**
1. Source FIPS-validated OS and Go cryptographic modules, and buy hardened images where that saves effort.
2. Automate golden images and cluster templates from [`blueprints/`](../blueprints/).
3. Follow the builder path in Section 4.

---

## 3. General Path for a Team Adopting a Platform

[`docs/09`](09-security-roadmap-quick-wins-vs-long-term.md) sequences individual controls. These steps cover the decisions around choosing and operating a platform.

```mermaid
flowchart LR
    A["1. Define target"] --> B["2. Shortlist"] --> C["3. Prove"] --> D["4. Codify baseline"] --> E["5. Close gaps"] --> F["6. Onboard apps"] --> G["7. Authorize"] --> H["8. Operate"]
```

1. **Define the target.** Write down data classification, required frameworks, threat model, tenancy model, and where clusters run. *Done when:* you have an agreed control list and authorization boundary.
2. **Shortlist two or three platforms.** Score each control as Default, Opt-in, Paid, Preview, or Customer, and price the full set. *Done when:* every mandatory control has an owner and a cost.
3. **Prove it in a pilot.** Deploy with every required control enabled together, run representative workloads, and perform an upgrade. *Done when:* conflicts are found and resolved.
4. **Codify the baseline.** Capture cluster settings and policies in infrastructure as code and GitOps. *Done when:* a new cluster comes up compliant without manual steps.
5. **Close the gaps.** Add identity, default-deny networking, mTLS, signed supply chain, external secrets, runtime detection, and off-cluster logging. *Done when:* each gap is fixed or formally accepted.
6. **Onboard applications.** Provide hardened templates and pipelines, and move policies from audit to enforce. *Done when:* production workloads run under enforcement with tracked exceptions.
7. **Validate and authorize.** Run independent scans and [offensive validation](16-offensive-testing-and-ai-pentesting.md), then assemble evidence. *Done when:* the assessor or authorizing official accepts the package.
8. **Operate continuously.** Monitor drift, meet patch SLAs, rehearse incident response and recovery ([`docs/22`](22-operate-recover-and-respond.md)), and reassess the vendor yearly.

### Questions to ask every vendor

- Which controls are on by default, and which need another license?
- What are the active FIPS 140-3 certificate numbers, and which components fall outside them?
- Which STIG or CIS version applies to this release, and what are the known exceptions?
- What are the fix SLAs for critical CVEs, and how long is each release supported? See [public advisories](18-vendor-security-advisories-and-cve-tracking.md) and [vendor fix policies](19-vendor-security-fix-policies-and-slas.md).
- Do you publish SBOMs, VEX, signatures, and build provenance?
- Does every security feature work disconnected and in my regulated region?
- What access do your support staff and telemetry have?
- What is the post-quantum roadmap for key exchange and signatures?
- How do I export my policies, logs, and workloads if I leave?

---

## 4. General Path for a Vendor Building the Platform

This applies to a commercial vendor or an internal team that delivers Kubernetes as a product. The timelines are rough planning ranges.

| Stage | Indicative timing | Outcome |
| :--- | :--- | :--- |
| 1. Scope and threat model | Months 0–2 | Target frameworks, trust boundaries, shared-responsibility matrix |
| 2. Secure foundation | Months 1–6 | Hardened immutable OS, secure control plane, safe defaults |
| 3. Trusted supply chain | Months 2–9 | Minimal images, SBOMs, signed provenance, CVE SLAs |
| 4. Validated cryptography | Start early; 6–18+ months | FIPS 140-3 coverage across every cryptographic component |
| 5. Integrated security services | Months 6–12 | Policy, zero-trust networking, secrets, runtime detection |
| 6. Evidence and certification | Months 9–18+ | Automated evidence, benchmarks or STIG, third-party attestations |
| 7. Advanced isolation and agility | Months 12–24+ | Sandboxes, confidential computing, AI security, post-quantum readiness |

1. **Scope and threat model.** Choose the customers and frameworks you serve first. Map them to one control baseline using the [crosswalk](02-compliance-crosswalk.md).
2. **Secure foundation.** Ship a minimal, immutable node OS with Secure Boot and disk encryption. Enable audit logging, etcd encryption, restricted pod security, and SSO by default. Remove standing admin credentials from the management plane.
3. **Trusted supply chain.** Build in isolated pipelines, sign every artifact, publish SBOMs and VEX, and commit to remediation SLAs. Keep the add-on catalog small, because each component must be patched and validated.
4. **Validated cryptography.** Reuse already validated modules such as the Go Cryptographic Module or an OS vendor's module. Inventory every component that does cryptography, including CNI, ingress, mesh, and backup agents, and test them together in FIPS mode.
5. **Integrated security services.** Offer one supported choice per function. Package strict settings as a single **hardened profile** so regulated customers get them together while others keep compatible defaults. Provide audit modes and auditable exemptions.
6. **Evidence and certification.** Gate releases on compliance scans and upgrade tests. Publish machine-readable evidence (OSCAL, STIG checklists) and a responsibility matrix. Pursue a product STIG, Common Criteria, or, for a hosted service, FedRAMP as your market requires.
7. **Advanced isolation and agility.** Add sandboxed runtimes, attested confidential workloads, model signing, and AI guardrails. Centralize crypto policy so algorithms can change by configuration, and plan dual certificate chains for ML-DSA.

**Sustain it:** fund a product security incident response team, commission independent penetration tests, keep a long-term support branch, and make hardened upgrades routine. A platform stays secure only while customers can keep it patched.
