# Federal Audit, RMF & ATO Readiness Guide

Understanding how federal **Authority to Operate (ATO)** and commercial audits (SOC 2, ISO 27001, PCI-DSS) actually operate prevents engineers from building secure clusters that still fail audits due to missing evidence, documentation, or boundary clarity.

---

## 1. NIST Risk Management Framework (RMF — SP 800-37)

Every US Federal / FedRAMP / DoD system follows the 7-step RMF lifecycle:
1. **Prepare**: Define system authorization boundary, roles (System Owner, ISSO, ISSM, AO), and control inheritance (what AWS GovCloud / Azure Gov / Bare Metal provides vs what your K8s platform provides).
2. **Categorize (FIPS 199 / SP 800-60)**: Classify Confidentiality, Integrity, and Availability impact (**Low**, **Moderate**, **High** — or DoD **IL2 / IL4 / IL5 / IL6**).
3. **Select (NIST SP 800-53)**: Choose baseline controls + overlays (e.g., FedRAMP High = ~410 controls).
4. **Implement**: Configure OS FIPS/STIG, hardened Kubernetes, Zero Trust, audit logging, and document every control in the **SSP (System Security Plan)**.
5. **Assess**: An independent assessor (**3PAO** for FedRAMP, **SCA** for DoD) runs technical tests (`oscap`, `kube-bench`, STIG checklists, penetration test) and reviews evidence.
6. **Authorize (ATO / cATO)**: Authorizing Official (AO) reviews residual risk, approves any **POA&M** items, and grants an **ATO** (typically 3 years) or **cATO (Continuous ATO)** when DevSecOps continuous monitoring is proven.
7. **Monitor (ConMon)**: Monthly vulnerability scans, annual penetration tests, 30/90/180-day remediation SLAs, and continuous drift detection.

---

## 2. Core Audit Artifacts Engineers Must Produce

| Artifact | Purpose | How to Automate for Kubernetes |
| :--- | :--- | :--- |
| **System Security Plan (SSP)** | Master document describing architecture, data flows, authorization boundary, and how every NIST 800-53 control is implemented | Write in **OSCAL** (JSON/YAML) alongside GitOps repos using **Lula** or Compliance Trestle |
| **STIG Checklists (`.ckl` / `.cklb`)** | Line-by-line pass/fail/NA status for OS STIG, Container SRG, and Kubernetes STIG | Generate automatically via **OpenSCAP (`oscap`)**, **CINC Auditor / MITRE SAF**, and visualize in **Heimdall** |
| **FIPS Validation Matrix** | Table listing every binary/component in the boundary, its crypto module, and its **NIST CMVP Certificate #** | Track base OS (RHEL/Ubuntu CMVP #), K8s Go module version, Envoy BoringSSL-FIPS, and app runtimes; verify via `fips-inspector` |
| **Monthly ConMon Vulnerability Package** | OS, container image, and K8s CVE scan reports + **SBOMs** + **VEX** justifications | Export monthly JSON/CSV from **Trivy Operator**, **Harbor**, **Syft**, and **OpenSCAP** |
| **POA&M (Plan of Action & Milestones)** | Formal tracker for any open finding/exception with root cause, compensating control, and target remediation date | Standard FedRAMP remediation SLAs: **Critical/High: 30 days**, **Moderate: 90 days**, **Low: 180 days** |
| **Audit Log & Incident Evidence** | Proof that K8s audit logs, `auditd`, and Falco alerts are collected, retained, and reviewed | Off-cluster SIEM retention policy + automated alert test reports |

---

## 3. Air-Gapped / Disconnected Environments (DoD IL5 / IL6 & Sovereign)

High-security federal and defense clusters often have **zero outbound internet access**:
- **Private Artifact Mirroring**: Mirror all OCI images, Helm charts, OS RPM/DEB repos, Trivy vulnerability DBs (`trivy-db`, `trivy-java-db`), and AI model weights into an internal registry (**Harbor**) using **Zarf**, **Hauler**, or **`skopeo`**.
- **Internal PKI & Time**: Run an internal Root/Intermediate CA (Vault PKI / Step-CA + `cert-manager`) and internal authenticated NTP/Chrony servers (critical for TLS cert validity and audit log timestamps).
- **Admission Lockdown**: Enforce Kyverno / CEL policies allowing images **only** from `registry.internal.corp/*` and verified against your internal Cosign public key (using offline/local verification — no public Rekor transparency log access!).

---

## 4. Continuous ATO (cATO) & Compliance-as-Code

Traditional 3-year paper ATOs cannot keep pace with Kubernetes releases. Modern DoD and federal programs adopt **cATO**:
- **Immutable Infrastructure**: Rebuild hardened FIPS/STIG node images via CI (Packer / Image Builder + Cluster API) instead of SSH patching live nodes.
- **GitOps Everything**: Store all cluster configs, NetworkPolicies, RBAC, and Kyverno policies in signed Git commits (Flux / Argo CD) for complete change auditability (`CM-3`).
- **Automated OSCAL Verification**: Run **Lula** or **MITRE SAF** in CI/CD to continuously validate live cluster state against NIST 800-53 controls and emit machine-readable OSCAL Assessment Results.
