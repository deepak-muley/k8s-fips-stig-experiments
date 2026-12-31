# FISMA, FedRAMP, DoD RMF & ATO Readiness Guide

Understanding how **FISMA**, **FedRAMP (Rev 5 & 20x)**, and federal **Authority to Operate (ATO)** actually work prevents engineers from building technically hardened Kubernetes clusters that still fail federal assessments due to boundary leaks, missing FIPS CMVP mappings, or incomplete Continuous Monitoring (ConMon) evidence.

---

## 1. FISMA vs FedRAMP — How They Relate

| Dimension | FISMA (Federal Information Security Modernization Act) | FedRAMP (Federal Risk and Authorization Management Program) |
| :--- | :--- | :--- |
| **What It Is** | US federal **law** (2002, modernized 2014) mandating information security across all federal executive agencies and contractor-operated federal systems. | Standardized, government-wide **cloud authorization program** (codified by the FedRAMP Authorization Act) implementing FISMA for Cloud Service Offerings (CSOs). |
| **Who Needs It** | Any system operated **by or on behalf of a single federal agency** (on-prem bare-metal, agency data center, or dedicated agency cloud VPC). | Any **commercial Cloud Service Provider (CSP)** / SaaS / PaaS / managed Kubernetes platform sold to **multiple federal agencies** ("do once, use many times"). |
| **Core Technical Backbone** | FIPS 199 + FIPS 200 + **NIST SP 800-53 Rev 5** + **NIST SP 800-37 (RMF)**. | **NIST SP 800-53 Rev 5** + FedRAMP-specific parameters/overlays + mandatory **FIPS 140-3** + standardized **3PAO** testing & monthly ConMon. |
| **Assessor & Authorizer** | Agency Security Control Assessor (**SCA**) -> Agency Authorizing Official (**AO**) issues a **FISMA ATO**. | Accredited independent **3PAO** (Third-Party Assessment Organization) -> Sponsoring Agency AO (or FedRAMP PMO / 20x pathway) issues a **FedRAMP Authorization** listed on the FedRAMP Marketplace. |
| **Oversight & Reporting** | Annual OMB / Inspector General (OIG) FISMA audit & CISA BOD directives (e.g., BOD 26-04). | Ongoing monthly ConMon package + annual 3PAO assessment + Significant Change Requests (SCR). |

> **Kubernetes Rule of Thumb**: If you build a Kubernetes cluster *for one agency inside their environment*, you pursue a **FISMA ATO**. If you operate a *cloud-hosted platform or SaaS running on Kubernetes* for federal customers, you pursue **FedRAMP** (inheriting IaaS physical/hypervisor controls from a FedRAMP High cloud such as AWS GovCloud, Azure Government, or GCP Assured Workloads).

---

## 2. FISMA & FedRAMP Impact Levels (FIPS 199 + NIST SP 800-53 Rev 5)

Under **FIPS 199** and **NIST SP 800-60**, every federal system is categorized by the worst-case impact (**Low**, **Moderate**, or **High**) of a loss of **Confidentiality**, **Integrity**, or **Availability** (High-Water Mark rule):

| Impact Level | Approx. NIST 800-53 Rev 5 Controls | Typical Data & Mission Scope | Key Kubernetes & Platform Requirements |
| :--- | :--- | :--- | :--- |
| **FedRAMP LI-SaaS** | Tailored Low (~36 core SaaS controls) | Low-risk SaaS holding no PII (other than login credentials) and no sensitive federal data | Standard TLS/FIPS, MFA, cloud inheritance, vulnerability scanning, basic audit logging. |
| **FISMA / FedRAMP Low** | ~156 controls | Publicly available or low-sensitivity operational data; limited adverse effect if compromised | Hardened OS & K8s baseline (CIS/STIG), FIPS 140-3 crypto, RBAC + MFA, audit logging, monthly scanning, POA&M. |
| **FISMA / FedRAMP Moderate** | ~323 controls (~80% of federal workloads) | PII, financial/operational data, non-classified CUI; serious adverse effect if compromised | Full FIPS 140-3 in transit & at rest (`etcd` KMS v2 + PV encryption), strict network segmentation (`NetworkPolicy`), phishing-resistant MFA (PIV/CAC/FIDO2 for admins), off-cluster SIEM, runtime IDS/FIM (Falco/AIDE), annual 3PAO pen test (6 attack vectors). |
| **FISMA / FedRAMP High** | ~410 controls | Law enforcement, healthcare, emergency services, financial systems, High-Value Assets (HVAs); severe/catastrophic adverse effect | Everything in Moderate PLUS: **US-based US Persons only** for operations/support/data, dedicated/strongly isolated GovCloud tenancy, stricter physical & media sanitization, hardware-backed KMS/HSM, strict egress filtering, enhanced incident response & DR/failover testing. |

*(For US Department of Defense workloads, **DoD Cloud SRG IL2 / IL4 / IL5 / IL6** builds directly on FedRAMP Moderate/High with mandatory DISA STIGs and DoD-specific overlays.)*

---

## 3. FedRAMP Modernization: Rev 5 -> FedRAMP 20x

Historically, FedRAMP required massive static Word documents (600+ page SSPs) and 12–18 month review cycles. **FedRAMP 20x** (launched 2025–2026) modernizes authorization around cloud-native engineering:
- **Key Security Indicators (KSIs)**: Shifts focus from narrative prose to verifiable, outcome-based technical indicators mapped to NIST SP 800-53.
- **Automated Machine-Readable Validation (OSCAL)**: Encourages continuous automated evidence generation (via tools like **Lula**, **Trivy Operator**, **OpenSCAP**, and **Kyverno**) rather than point-in-time screenshots.
- **Continuous Reporting**: Real-time compliance posture visibility replacing static annual snapshots.

---

## 4. The #1 Kubernetes Audit Trap: The Authorization Boundary

In both FISMA and FedRAMP audits, assessors scrutinize your **Authorization Boundary Diagram (ABD)** first. Every component that processes, stores, or transmits **federal data OR federal security metadata** (logs, metrics, traces, container vulnerability reports, secrets) MUST be inside the boundary — or be a separately FedRAMP-authorized service at an equal or higher impact level!

### What Must Be Inside a FedRAMP Kubernetes Boundary
- Control plane (`kube-apiserver`, `etcd`, `kube-controller-manager`, `kube-scheduler`) and all worker/GPU nodes
- Private container & Helm registry (**Harbor** / AWS ECR GovCloud / ACR Gov) — **never** pull live production images from public Docker Hub!
- Internal CI/CD deployment agents (Flux / Argo CD / self-hosted runners with cluster write access)
- Secrets management & PKI (Vault / GovCloud KMS HSM / `cert-manager`)
- Observability, SIEM, and vulnerability scanning stack (Fluent Bit, OpenTelemetry, Prometheus, Elastic/Splunk/GovCloud SIEM, Trivy Operator) — **never** ship cluster logs or alerts to a commercial non-FedRAMP SaaS Datadog/PagerDuty/Slack!
- Bastion / Jump hosts / VPN / Zero Trust admin access gateways (enforcing phishing-resistant MFA — `IA-2(1)`/`IA-2(6)`)
- Any AI/LLM inference engine or vector database touching federal prompts/documents

---

## 5. NIST Risk Management Framework (RMF — SP 800-37)

Every FISMA, FedRAMP, and DoD system follows the 7-step RMF lifecycle:
1. **Prepare**: Define authorization boundary, roles (System Owner, ISSO, ISSM, AO), and inherited controls (IaaS/cloud vs K8s platform vs tenant app).
2. **Categorize (FIPS 199 / SP 800-60)**: Assign Confidentiality, Integrity, and Availability impact levels (`Low`, `Moderate`, `High`).
3. **Select (NIST SP 800-53)**: Select the baseline control set + FedRAMP/agency overlays and tailor exceptions.
4. **Implement**: Configure OS FIPS/STIG, hardened Kubernetes, Zero Trust, SIEM, and document every control in the **SSP (System Security Plan)**.
5. **Assess**: Independent assessor (**3PAO** / **SCA**) executes the Security Assessment Plan (**SAP**), validates `oscap`/`kube-bench`/STIG checklists, runs a 6-vector penetration test, and produces the Security Assessment Report (**SAR**).
6. **Authorize (ATO / cATO)**: Authorizing Official reviews the SSP + SAR + POA&M and grants an **ATO** (or **cATO** for continuous DevSecOps pipelines).
7. **Monitor (ConMon)**: Execute continuous monthly vulnerability scanning, drift detection, POA&M remediation, and annual reassessments.

---

## 6. Mandatory FISMA / FedRAMP Core Artifacts & ConMon Deliverables

| Artifact / Cadence | Purpose | How to Automate on Kubernetes |
| :--- | :--- | :--- |
| **System Security Plan (SSP)** *(Initial + Annual)* | Master blueprint of architecture, ABD, data flows, FIPS modules, and all NIST 800-53 controls | Author as **OSCAL** alongside GitOps repos using **Lula** / Compliance Trestle |
| **Integrated Inventory Workbook (IIW)** *(Monthly)* | Exact inventory of every host, IP, OS, container image digest, and software asset (`CM-8`) | Auto-export from Kubernetes API (`kubectl get nodes,pods -o json`) + `syft` SBOMs |
| **Monthly ConMon Vulnerability Package** *(Monthly)* | Authenticated OS (`OpenSCAP`/Tenable), container image (`Trivy`/Harbor), and web/API scan results (`RA-5`) | Export monthly JSON/CSV from **Trivy Operator**, **Harbor**, and **OpenSCAP** |
| **POA&M (Plan of Action & Milestones)** *(Monthly)* | Formal tracker of open findings, deviation requests (False Positive / Operational Requirement / Risk Adjustment), and remediation dates | Legacy FedRAMP SLAs: **High/Critical: 30 days**, **Moderate: 90 days**, **Low: 180 days**. The 2026 [VDR rules](19-vendor-security-fix-policies-and-slas.md#4-regulatory-benchmarks) replace these with risk-based timeframes, and CISA **KEV** items are due in **3–14 days**. |
| **FIPS 140-3 Cryptographic Matrix** *(Initial + Changes)* | Every component inside the boundary mapped to its **NIST CMVP Certificate #** (`SC-13`) | Track OS CMVP # (RHEL/Ubuntu Pro) + K8s/Envoy/app FIPS builds; verify with `./bin/fips-inspector` |
| **STIG / CIS Hardening Checklists** *(Monthly / Quarterly)* | Pass/fail evidence for OS STIG, Container SRG, and K8s STIG/CIS (`CM-6`) | Automate via **OpenSCAP**, **`kube-bench`**, **`kubescape`**, and **CINC Auditor / MITRE SAF** |
| **Annual Assessment & Penetration Test** *(Annual)* | 3PAO tests core + rotating subset of controls and executes 6-vector pen test (including K8s container breakout & tenant isolation) | Run pre-audit internal red-team drills using **MITRE ATT&CK** (`docs/05-mitre-attack-k8s.md`) |
| **Significant Change Request (SCR)** *(Before Major Changes)* | Required before altering the authorization boundary, swapping CNI/mesh/KMS, adding AI/LLM services, or upgrading major control-plane architecture | Gate via GitOps PR review + 3PAO Security Impact Analysis (SIA) |

---

## 7. Quick Engineering Mapping: High-Scrutiny FISMA / FedRAMP Controls on Kubernetes

| NIST 800-53 Control | FISMA / FedRAMP Requirement | Concrete Kubernetes Implementation |
| :--- | :--- | :--- |
| **`AC-2` / `AC-6`** | Account management & least privilege | OIDC federation (no static kubeconfigs), periodic RBAC reviews, zero unnecessary `cluster-admin` or `*` wildcards |
| **`IA-2(1)` / `IA-2(6)`** | Phishing-resistant MFA for privileged & non-privileged access | Hardware FIDO2/WebAuthn or PIV/CAC via IdP (Okta Gov / Entra Gov / Keycloak) for `kubectl`, Harbor, Vault, SIEM |
| **`SC-7`** | Boundary protection & microsegmentation | Private API server, egress firewall/proxy, default-deny `NetworkPolicy` everywhere, block cloud IMDS (`169.254.169.254`) |
| **`SC-8` / `SC-13` / `SC-28`** | FIPS 140-3 encryption in transit & at rest | Kernel `fips=1`, FIPS K8s/containerd/Envoy binaries, TLS 1.2/1.3 FIPS ciphers, `etcd` KMS v2 + encrypted PVs/backups, IPSec FIPS CNI |
| **`AU-2` / `AU-6` / `AU-9`** | Comprehensive audit logging & tamper protection | K8s `AuditPolicy` + OS `auditd` + Falco shipped off-cluster to immutable SIEM inside the boundary (90d online / 1yr+ archive) |
| **`CM-6` / `CM-7` / `CM-8`** | Hardened config, least functionality & inventory | Immutable STIG/CIS golden nodes, Distroless/Iron Bank images, PSA `restricted`, Kyverno/CEL policies, automated asset inventory |
| **`RA-5` / `SI-2`** | Vulnerability scanning & timely flaw remediation | CI + runtime `trivy` + OS OpenSCAP scans meeting 30/90/180-day (and 14-day KEV) SLAs via immutable node/image rebuilds |
| **`IR-4` / `IR-6`** | Incident handling & federal reporting | Falco/Tetragon SIEM alerts + documented runbook meeting **US-CERT / CISA** incident reporting timelines (1 hour for major incidents!). Operating procedure: [`docs/22`](22-operate-recover-and-respond.md) |
| **`CP-9` / `CP-10`** | System backups & recovery testing | Encrypted `etcd` snapshots + Velero/CSI backups stored in separate GovCloud region, tested annually (`CP-4`). Restore drills and immutable copies: [`docs/22`](22-operate-recover-and-respond.md). Ransomware rebuild path: [`docs/23`](23-ransomware-protection-and-recovery.md) |

---

## 8. Vulnerability Prioritization & Exception Governance (CVSS vs EPSS vs CISA KEV + VEX)

Running `trivy` or OpenSCAP on a real Kubernetes cluster often returns hundreds of CVEs — many unfixable or unreachable. High-security teams avoid alert fatigue and pass audits cleanly using a **4-tier triage pipeline**:
1. **Tier 1 — CISA KEV (Known Exploited Vulnerabilities — BOD 26-04)**: Actively exploited in the wild. Treat as emergency **P0** regardless of CVSS score (federal deadline: **3–14 days**).
2. **Tier 2 — High EPSS (>= 10%) + Critical/High CVSS + Fixable**: High real-world exploit probability. Patch immediately in CI/CD (**<= 30 days** under legacy FedRAMP rules for High/Critical; see [current timeframes](19-vendor-security-fix-policies-and-slas.md#4-regulatory-benchmarks)).
3. **Tier 3 — Unreachable / Not Affected -> VEX (Vulnerability Exploitability eXchange)**: If a CVE lives in a library never invoked at runtime (e.g., an unused Go/OS utility), publish an **OpenVEX / CycloneDX VEX** statement paired with your SBOM so scanners and auditors suppress false-positive noise transparently.
4. **Tier 4 — Unfixable Upstream CVE -> POA&M Deviation Request**: Document a compensating control (e.g., blocked by `NetworkPolicy`, `readOnlyRootFilesystem`, dropped capabilities, or WAF), set a review cadence, and track in the monthly **POA&M** (or DoD Iron Bank justification).

---

## 9. Air-Gapped / Disconnected Environments (DoD IL5 / IL6 & Sovereign)

High-security federal and defense clusters often have **zero outbound internet access**:
- **Private Artifact Mirroring**: Mirror all OCI images, Helm charts, OS RPM/DEB repos, Trivy vulnerability DBs (`trivy-db`, `trivy-java-db`), and AI model weights into an internal registry (**Harbor**) using **Zarf**, **Hauler**, or **`skopeo`**.
- **Internal PKI & Time**: Run an internal Root/Intermediate CA (Vault PKI / Step-CA + `cert-manager`) and internal authenticated NTP/Chrony servers (critical for TLS cert validity and audit log timestamps).
- **Admission Lockdown**: Enforce Kyverno / CEL policies allowing images **only** from `registry.internal.corp/*` and verified against your internal Cosign public key (using offline/local verification — no public Rekor transparency log access!).

---

## 10. Continuous ATO (cATO) & Compliance-as-Code

Traditional 3-year paper ATOs cannot keep pace with Kubernetes releases. Modern DoD and federal programs adopt **cATO**:
- **Immutable Infrastructure**: Rebuild hardened FIPS/STIG node images via CI (Packer / Image Builder + Cluster API) instead of SSH patching live nodes.
- **GitOps Everything**: Store all cluster configs, NetworkPolicies, RBAC, and Kyverno policies in signed Git commits (Flux / Argo CD) for complete change auditability (`CM-3`).
- **Automated OSCAL Verification**: Run **Lula** or **MITRE SAF** in CI/CD to continuously validate live cluster state against NIST 800-53 controls and emit machine-readable OSCAL Assessment Results.

---

## 11. Primary Official Sources & Evidence
- **Federal Authorization & Controls**: [FedRAMP Portal](https://www.fedramp.gov/) · [FedRAMP 20x](https://www.fedramp.gov/20x/) · [NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST CSF 2.0](https://www.nist.gov/cyberframework) · [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program)
- **Vulnerability Triage & Compliance Automation**: [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [CISA ZTMM](https://www.cisa.gov/zero-trust-maturity-model) · [MITRE SAF](https://saf.mitre.org/) · [Defense Unicorns Blog (cATO & Zarf)](https://www.defenseunicorns.com/blog)
