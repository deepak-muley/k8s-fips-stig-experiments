# Security, Compliance & Kubernetes Acronyms Glossary

A single-page **A–Z full-form decoder** for every acronym and standard referenced across this repository (`docs/00`–`docs/23`, `labs/`, `blueprints/`, and `blog/`). Use **Ctrl/Cmd + F** to jump straight to any term.

---

## Quick Filter: Which Ones Are Actually Must-Haves? (Minimum -> Maximum)

Over 140 acronyms is too many to memorize at once. You do **not** need all of them — filter by the security tier your Kubernetes platform actually targets:

| Tier | Who Needs It | Must-Have Acronyms / Concepts (Ignore the Rest Until Needed!) | How to Get There |
| :--- | :--- | :--- | :--- |
| **Tier 1 — Minimum Must-Haves** *(~22 terms)* | **Every production K8s platform** (startups, internal apps, commercial SaaS) | **K8s Controls:** `4C's`, `RBAC`, `SA`, `OIDC`, `PSA` / `PSS` (`restricted`), `CEL`, `CNI` + default-deny `NetworkPolicy`, `IMDS` / `SSRF` blocking, `seccomp`, `CRI` socket lock.<br>**Crypto:** `TLS` (1.2/1.3), `PKI` / `CA`, `KMS` (`etcd` encryption), `LUKS`.<br>**Scanning & Posture:** `CIS`, `NSA` / `CISA`, `CVE`, `CVSS`, `KEV`, `EPSS`, `SBOM` (`SPDX` / `CycloneDX`), `SIEM`, `EOL` / `SLA`, `MITRE ATT&CK`, `OWASP`.<br>**Operate:** `MFA`, `GitOps`, encrypted `etcd` snapshots, `RTO` / `RPO`. | [Tier 1 Playbook](21-tier-by-tier-platform-playbook.md#tier-1-minimum-must-haves-every-production-kubernetes-platform) |
| **Tier 2 — Enterprise Regulated** *(+~18 terms)* | **SOC 2, ISO 27001, PCI-DSS, HIPAA, GDPR** platforms | **OS & Runtime:** `MAC` (`SELinux` / AppArmor), `FIM` (`AIDE`), `eBPF` / `LSM` (Falco/Tetragon/Cilium), `SCAP` / `OpenSCAP` / `USG`, `ESM`, `CAPI` (immutable golden images).<br>**Zero Trust & Supply Chain:** `ZTA` / `ZTMM`, `mTLS`, `SPIFFE` / `SPIRE` / `SVID`, `SLSA`, `SSDF`, `VEX`, `CSAF` / `OSV` / `NVD` / `GHSA`, `DAST` / `SAST`.<br>**Operate:** `JIT` admin, `IR` runbooks, PV restore drills, management-cluster hardening.<br>**Certs (pick yours):** `SOC 2`, `ISO 27001`, `PCI-DSS` (`CDE` / `QSA`), `HIPAA` / `HITRUST`, `GDPR`. | [Tier 2 Playbook](21-tier-by-tier-platform-playbook.md#tier-2-enterprise-regulated-soc-2-type-ii-iso-27001-pci-dss-v40-hipaa-gdpr) |
| **Tier 3 — Maximum High-Assurance / Federal / Quantum-Ready** *(+~30 terms)* | **FedRAMP High, FISMA, DoD IL4–IL6, Air-Gapped, National Security** | **Validated Crypto & Hardware:** `FIPS` 140-3 (`CMVP` / `CAVP` / `POST` / `BCFIPS`), `IPSec` (AES-GCM FIPS CNI), `HSM`, `TPM` 2.0 + Secure Boot, `CC` / `EAL` / `NIAP`.<br>**Post-Quantum (PQC):** `PQC`, `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), `LMS` / `XMSS`, `CNSA 2.0`, `HNDL`, `CBOM`.<br>**Federal Hardening & ATO:** `DISA STIG` (`CAT I/II/III`, `SRG`, `XCCDF` / `OVAL` / `ARF` / `CKL`, `SAF`), `NIST` (`SP` 800-53, `RMF`, `CSF`), `FISMA`, `FedRAMP` / `GovRAMP`, `ATO` / `cATO` (`AO`, `3PAO`, `SCA`, `SSP`, `SAP`, `SAR`, `POA&M`, `ConMon`, `OSCAL`), `IL2–IL6`, `CUI` / `FCI`, `CMMC`, `BOD` 26-04, `TLPT`. | [Tier 3 Playbook](21-tier-by-tier-platform-playbook.md#tier-3-maximum-high-assurance--federal--defense--quantum-ready-fedramp-high-fisma-dod-il4il6-air-gapped) |
| **Tier 4 — Situational Only** *(skip unless it applies to you!)* | **Specific workloads, industries, regions, or vendors** | **Only if running AI/LLM/GPUs:** `AI RMF`, `ISO 42001`, `MITRE ATLAS`, `OWASP` LLM, `ML-BOM` / `AI-BOM`, `RAG`, `MCP`, `MIG`, `SEV-SNP` / `TDX`, `AICM`, `MAESTRO`, `SAIF`.<br>**Only if running Windows nodes:** `gMSA`.<br>**Only if your sector/region requires it:** `CJIS`, `ITAR`/`EAR`, `OECD CRS`/`FATCA`, `SOX`/`NYDFS`/`FFIEC`/`SWIFT CSP`, `NERC CIP`, `FDA 21 CFR Part 11`/`GxP`, `FERPA`, `DORA`/`CRA`/`NIS2`/`BSI C5`/`ENS`, `CCPA`/`LGPD`/`PIPEDA`/`DPDP`/`PIPL`/`IRAP`/`ISMAP`/`MTCS`/`K-ISMS`.<br>**Only for your chosen vendor/advisories:** `EKS`, `AKS`, `GKE`, `GDC`, `OCP`/`RHCOS`, `RKE2`/`RGS`, `UDS`, `NKP`, `VKS`, `RHSA`/`USN`/`VMSA`. *(And `PSP` is historical only — removed in K8s v1.25!)* | [Tier 4 Playbook](21-tier-by-tier-platform-playbook.md#tier-4-situational-add-ons-apply-only-what-matches-your-platform) |

> **Rule of thumb:** Master **Tier 1 (~22 terms)** first — that alone eliminates ~80% of real-world Kubernetes risk. Add **Tier 2** when selling to enterprise/regulated customers, **Tier 3** only when targeting Federal/DoD/FIPS/PQC mandates, and cherry-pick from **Tier 4** strictly for your workload (AI/Windows) and geography. For the exact step-by-step platform actions and exit checks for each tier, follow **[`docs/21-tier-by-tier-platform-playbook.md`](21-tier-by-tier-platform-playbook.md)**. For backups, incident response, privileged access, and GitOps operations, follow **[`docs/22-operate-recover-and-respond.md`](22-operate-recover-and-respond.md)**. For ransomware protection and recovery, follow **[`docs/23-ransomware-protection-and-recovery.md`](23-ransomware-protection-and-recovery.md)**.

---

## 1. Cryptography, FIPS & Post-Quantum (PQC)

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **AES / AES-GCM** | Advanced Encryption Standard / Galois/Counter Mode | Industry-standard symmetric encryption; **AES-256-GCM** is FIPS-approved and quantum-resistant against Grover's algorithm. |
| **BCFIPS** | Bouncy Castle FIPS | FIPS 140-2/140-3 validated Java cryptography provider (`org.bouncycastle`). |
| **CA** | Certificate Authority | Trusted entity that signs and issues X.509 TLS/identity certificates. |
| **CAVP** | Cryptographic Algorithm Validation Program | NIST program that tests individual cryptographic algorithms before a full CMVP module validation. |
| **CBOM** | Cryptographic Bill of Materials | Machine-readable inventory (e.g., CycloneDX 1.6 CBOM) of every cert, cipher, key, and crypto library in a system for PQC migration. |
| **CMVP** | Cryptographic Module Validation Program | Joint US NIST & Canadian CSE program that certifies cryptographic modules under **FIPS 140-2 / FIPS 140-3**. |
| **CNSA 2.0** | Commercial National Security Algorithm Suite 2.0 | NSA's mandated post-quantum algorithm suite (**ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512**) for National Security Systems. |
| **CSR** | Certificate Signing Request | Request sent to a CA (or Kubernetes `certificatesigningrequests` API) to issue an X.509 certificate. |
| **ECDHE / ECDSA** | Elliptic Curve Diffie-Hellman Ephemeral / Elliptic Curve Digital Signature Algorithm | Modern elliptic-curve key exchange (providing Forward Secrecy) and digital signatures (`P-256`, `P-384`). |
| **FIPS** | Federal Information Processing Standards | Public US federal standards published by NIST — most famously **FIPS 140-2/140-3** (crypto modules) and **FIPS 203/204/205** (Post-Quantum Crypto). |
| **HNDL** | Harvest Now, Decrypt Later | Threat model where adversaries record encrypted TLS traffic today to decrypt it once a future quantum computer breaks RSA/ECDH. |
| **HSM** | Hardware Security Module | Tamper-resistant physical cryptographic appliance (often FIPS 140-3 Level 2/3) protecting root KMS/CA keys. |
| **IPSec** | Internet Protocol Security | Network-layer encryption protocol supporting FIPS-approved **AES-GCM** (used by Cilium/Calico in FIPS mode instead of WireGuard/ChaCha20). |
| **KMS** | Key Management Service | Service (Cloud KMS, Vault, HSM) that manages encryption keys; Kubernetes **KMS v2** encrypts `etcd` Secrets at rest. |
| **LMS / XMSS** | Leighton-Micali Signature / eXtended Merkle Signature Scheme | NIST SP 800-208 stateful hash-based post-quantum signatures approved by CNSA 2.0 for firmware & software signing. |
| **LUKS** | Linux Unified Key Setup | Standard Linux full-disk encryption format for OS and data volumes. |
| **ML-DSA** | Module-Lattice-Based Digital Signature Algorithm | NIST **FIPS 204** post-quantum digital signature standard (formerly CRYSTALS-Dilithium). |
| **ML-KEM** | Module-Lattice-Based Key-Encapsulation Mechanism | NIST **FIPS 203** post-quantum key-exchange standard (formerly CRYSTALS-Kyber; used in Hybrid PQ TLS 1.3 `X25519MLKEM768`). |
| **mTLS** | Mutual Transport Layer Security | Two-way TLS where **both** client and server verify each other's X.509 certificates (core to Zero Trust service meshes). |
| **PKI** | Public Key Infrastructure | System of CAs, certificates, policies, and rotation tooling (`cert-manager`, Vault PKI, SPIRE) managing cryptographic trust. |
| **POST** | Power-On Self-Test | Mandatory cryptographic integrity check a FIPS 140-3 module must pass at startup before serving crypto operations. |
| **PQC** | Post-Quantum Cryptography | Classical software/hardware cryptographic algorithms resistant to both classical and quantum computers. |
| **SLH-DSA** | Stateless Hash-Based Digital Signature Algorithm | NIST **FIPS 205** stateless hash-based post-quantum signature standard (formerly SPHINCS+). |
| **TLS** | Transport Layer Security | Cryptographic protocol encrypting data in transit (TLS 1.2 / TLS 1.3; governed by NIST SP 800-52 Rev 2). |
| **TPM** | Trusted Platform Module | Dedicated hardware security chip (TPM 2.0) for measured boot, hardware attestation, and disk key sealing. |

---

## 2. OS Hardening, SCAP & Technical Benchmarks

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **AIDE** | Advanced Intrusion Detection Environment | Open-source Linux File Integrity Monitoring (FIM) tool verifying system binaries/configs haven't been tampered with. |
| **ARF** | Asset Reporting Format | Machine-readable XML output format produced by OpenSCAP scans. |
| **CAT I / II / III** | Category I (High) / Category II (Medium) / Category III (Low) | DISA STIG finding severity levels; unresolved **CAT I** findings typically block federal ATO immediately. |
| **CIS** | Center for Internet Security | Nonprofit publishing industry-standard **CIS Benchmarks** (Level 1 baseline & Level 2 defense-in-depth) for Linux, Docker/containerd, and Kubernetes. |
| **CISA** | Cybersecurity and Infrastructure Security Agency | US federal civilian cyber defense agency (co-author of the NSA/CISA Kubernetes Hardening Guide, KEV catalog, and ZTMM). |
| **CKL** | Checklist (`.ckl`) | DISA STIG Viewer XML checklist file format reviewed by federal assessors (often generated via MITRE SAF). |
| **DISA** | Defense Information Systems Agency | US DoD agency that publishes **DISA STIGs** and the **DoD Cloud Computing SRG**. |
| **ESM** | Expanded Security Maintenance | Canonical Ubuntu Pro service providing 10–12 years of CVE security patching across `main` (`esm-infra`) and `universe` (`esm-apps`). |
| **FIM** | File Integrity Monitoring | Detecting unauthorized modifications to OS binaries, `/etc/kubernetes`, or PKI files (e.g., AIDE, Wazuh). |
| **MAC** | Mandatory Access Control | Kernel-enforced security confinement (**SELinux** on RHEL, **AppArmor** on Ubuntu) restricting even `root` processes. |
| **NSA** | National Security Agency | US national security signals/cyber agency (co-author of the NSA/CISA K8s Hardening Guide and CNSA 2.0). |
| **OVAL** | Open Vulnerability and Assessment Language | Machine-readable SCAP language that inspects files, packages, and `sysctl` settings to evaluate Pass/Fail. |
| **SAF** | Security Automation Framework (MITRE SAF) | MITRE's open-source ecosystem (`cinc-auditor`, Heimdall, `saf convert`) for automating STIG/CIS scans and `.ckl`/OSCAL evidence. |
| **SCAP** | Security Content Automation Protocol | NIST standard suite (XCCDF + OVAL + CPE + ARF) implemented by **OpenSCAP (`oscap`)** and **Ubuntu USG**. |
| **SELinux** | Security-Enhanced Linux | Linux kernel Mandatory Access Control (MAC) framework enforced by default on RHEL/OpenShift/Bottlerocket. |
| **SRG** | Security Requirements Guide | High-level DISA baseline (e.g., Container Platform SRG, Cloud Computing SRG) from which product-specific STIGs are derived. |
| **STIG** | Security Technical Implementation Guide | Prescriptive technical hardening checklist published by DISA (e.g., RHEL 9 STIG, Ubuntu STIG, Kubernetes STIG). |
| **USG** | Ubuntu Security Guide | Canonical's official Ubuntu Pro CLI (`usg`) wrapping OpenSCAP to audit, tailor, and remediate CIS & DISA STIG profiles. |
| **XCCDF** | Extensible Configuration Checklist Description Format | SCAP XML format defining benchmark profiles, rules, severities, and tailoring overlays. |

---

## 3. US Federal, Defense & Audit / ATO Terms

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **3PAO** | Third-Party Assessment Organization | Independent accredited security assessor required to audit FedRAMP cloud offerings. |
| **AO** | Authorizing Official | Senior government executive who formally accepts risk and signs an **ATO**. |
| **ATO / cATO** | Authority to Operate / Continuous Authority to Operate | Formal federal authorization to run a system in production (**cATO** replaces 3-year paper snapshots with continuous automated assurance). |
| **BOD** | Binding Operational Directive | Mandatory cybersecurity directive issued by CISA to federal agencies (e.g., **BOD 26-04**, replacing BOD 22-01, enforcing KEV patching deadlines). |
| **CC / EAL** | Common Criteria (ISO/IEC 15408) / Evaluation Assurance Level | International product security certification (US NIAP Protection Profiles / EAL1–EAL7). |
| **CJIS** | Criminal Justice Information Services | FBI Security Policy governing US law-enforcement and criminal justice data (requires FIPS 140-3, MFA, strict background checks). |
| **CMMC** | Cybersecurity Maturity Model Certification | US DoD certification program (Levels 1–3, based on NIST SP 800-171/172) for defense contractors handling FCI/CUI. |
| **ConMon** | Continuous Monitoring | Ongoing monthly/annual vulnerability scanning, POA&M tracking, and security reporting required to keep an ATO active. |
| **CSF** | Cybersecurity Framework (NIST CSF 2.0) | Executive risk-management framework organized into 6 functions: Govern, Identify, Protect, Detect, Respond, Recover. |
| **CUI / FCI** | Controlled Unclassified Information / Federal Contract Information | Sensitive unclassified US government data protected under NIST SP 800-171, CMMC, and DoD IL4. |
| **EAR / ITAR** | Export Administration Regulations / International Traffic in Arms Regulations | US export-control laws restricting foreign-person access to dual-use or defense technical data (often requires US-Persons-only operations). |
| **FedRAMP** | Federal Risk and Authorization Management Program | Standardized US federal cloud authorization program (**LI-SaaS, Low, Moderate, High**, plus modernized **FedRAMP 20x**). |
| **FISMA** | Federal Information Security Modernization Act | US federal law requiring federal agencies (and contractors) to secure information systems using NIST RMF & SP 800-53. |
| **GovRAMP** | Government Risk and Authorization Management Program | State & local government cloud authorization program (formerly StateRAMP) modeled on FedRAMP. |
| **IL2 / IL4 / IL5 / IL6** | DoD Impact Levels 2, 4, 5, and 6 | US DoD Cloud Computing SRG sensitivity tiers from public (`IL2`) to CUI (`IL4`), National Security Systems (`IL5`), and Secret/air-gapped (`IL6`). |
| **NIAP** | National Information Assurance Partnership | US body managing Common Criteria evaluations for national security products. |
| **NIST** | National Institute of Standards and Technology | US agency publishing **FIPS**, **SP 800-53**, **SP 800-190**, **SP 800-207**, **CSF 2.0**, **RMF**, and **AI RMF**. |
| **OSCAL** | Open Security Controls Assessment Language | NIST machine-readable JSON/YAML/XML standard for automating SSPs, assessments, and cATO evidence (e.g., via Lula). |
| **POA&M** | Plan of Action and Milestones | Formal federal tracking log of open vulnerabilities/deviations, compensating controls, and target remediation dates. |
| **RMF** | Risk Management Framework (NIST SP 800-37) | 7-step lifecycle for federal ATOs: Prepare -> Categorize -> Select -> Implement -> Assess -> Authorize -> Monitor. |
| **SAP / SAR** | Security Assessment Plan / Security Assessment Report | Assessor's test plan (**SAP**) and resulting independent audit report (**SAR**) produced by a 3PAO/SCA. |
| **SCA** | Security Control Assessor | Independent assessor evaluating controls for a FISMA or DoD RMF authorization. |
| **SP** | Special Publication (NIST SP) | NIST technical publication series (e.g., **SP 800-53** controls, **SP 800-190** containers, **SP 800-207** Zero Trust, **SP 800-218** SSDF). |
| **SSP** | System Security Plan | Master compliance document describing the system boundary, architecture, and how every required control is implemented (including documented STIG exceptions). |

---

## 4. Global Privacy, Financial, Critical Infra & Commercial Standards

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **BSI C5** | Cloud Computing Compliance Criteria Catalogue (Germany) | German Federal Office for Information Security (BSI) cloud security attestation standard. |
| **CCPA / CPRA** | California Consumer Privacy Act / California Privacy Rights Act | California consumer data privacy law granting access, deletion, and opt-out rights. |
| **CDE** | Cardholder Data Environment | Strictly segmented network/cluster scope storing, processing, or transmitting payment card data under PCI-DSS. |
| **CRA** | Cyber Resilience Act (EU) | EU regulation mandating secure-by-default products, SBOMs, and 24-hour active-exploit reporting. |
| **CRS** | Common Reporting Standard (OECD) | Global automatic tax/financial account information exchange standard requiring strong confidentiality, encryption, and immutable audit trails. |
| **CSA CCM / STAR** | Cloud Security Alliance — Cloud Controls Matrix / Security, Trust, Assurance, and Risk | Widely used cloud security control catalog and 3-level certification registry. |
| **DORA** | Digital Operational Resilience Act (EU) | EU financial-sector resilience regulation mandating ICT risk controls, incident reporting, exit strategies, and **TLPT**. |
| **DPDP** | Digital Personal Data Protection Act (India) | India's national personal data privacy law. |
| **ENS** | Esquema Nacional de Seguridad (Spain) | Spain's mandatory national security framework for public-sector IT and cloud providers. |
| **FATCA** | Foreign Account Tax Compliance Act (US) | US financial/tax reporting law with strict data confidentiality and cross-border transmission security requirements. |
| **FDA 21 CFR Part 11 / GxP** | US Food & Drug Administration Electronic Records/Signatures / Good Practice | Life-sciences/pharma rules requiring tamper-evident audit trails, validated systems, and access controls. |
| **FERPA** | Family Educational Rights and Privacy Act (US) | US law protecting student education records. |
| **FFIEC** | Federal Financial Institutions Examination Council | US banking regulator body issuing IT and cybersecurity examination guidance. |
| **GDPR** | General Data Protection Regulation (EU/UK) | Strict personal data privacy law (Art. 32 encryption, 72h breach notification, data residency, Right to Erasure). |
| **HIPAA / HITECH** | Health Insurance Portability and Accountability Act / Health Information Technology for Economic and Clinical Health | US healthcare privacy and security laws protecting Protected Health Information (PHI). |
| **HITRUST CSF** | Health Information Trust Alliance — Common Security Framework | Certifiable healthcare/enterprise framework harmonizing HIPAA, NIST, ISO, and PCI controls. |
| **IRAP** | Information Security Registered Assessors Program (Australia) | Australian Signals Directorate (ASD) cloud assessment program aligned with the ISM. |
| **ISMAP** | Information System Security Management and Assessment Program (Japan) | Japanese government cloud security accreditation program. |
| **ISO/IEC 27001 / 27017 / 27701 / 42001** | International Organization for Standardization / International Electrotechnical Commission | Global certifiable management standards for InfoSec (`27001`), Cloud (`27017`), Privacy (`27701`), and AI (`42001`). |
| **K-ISMS** | Korea Information Security Management System | South Korea's national information security certification. |
| **LGPD** | Lei Geral de Proteção de Dados (Brazil) | Brazil's national data protection law modeled closely on GDPR. |
| **MTCS** | Multi-Tier Cloud Security (Singapore) | Singapore's 3-tier cloud security certification standard. |
| **NERC CIP** | North American Electric Reliability Corporation — Critical Infrastructure Protection | Mandatory cybersecurity standards for North American bulk electric grid operators. |
| **NIS2** | Network and Information Systems Directive 2 (EU) | EU-wide cybersecurity directive for essential & important entities (24h early-warning incident notice). |
| **NYDFS 500** | New York Department of Financial Services — 23 NYCRR Part 500 | Strict cybersecurity regulation for financial institutions licensed in New York. |
| **PCI-DSS** | Payment Card Industry Data Security Standard (v4.0) | Mandatory security standard for any organization handling payment cards (audited by a **QSA**). |
| **PIPEDA / PIPL** | Personal Information Protection and Electronic Documents Act (Canada) / Personal Information Protection Law (China) | National personal data protection laws in Canada and China. |
| **QSA** | Qualified Security Assessor | Accredited independent auditor who certifies PCI-DSS compliance. |
| **SOC 1 / 2 / 3** | System and Organization Controls (AICPA) | Independent attestation reports covering financial reporting controls (`SOC 1`) and Trust Services Criteria (`SOC 2 Type I/II`). |
| **SOX** | Sarbanes-Oxley Act (US) | US public-company law requiring strict IT General Controls (ITGCs), change management, and audit trails over financial systems. |
| **SWIFT CSP** | Society for Worldwide Interbank Financial Telecommunication — Customer Security Programme | Mandatory cybersecurity controls for banks connected to the SWIFT international payment network. |
| **TLPT** | Threat-Led Penetration Testing | Real-world red-team testing mandated for critical EU financial institutions under DORA. |

---

## 5. Kubernetes Architecture, Hardening & Zero Trust

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **4C's** | Cloud, Cluster, Container, Code | Official upstream Kubernetes layered security mental model (`docs/15`). |
| **CAPI** | Cluster API | Kubernetes SIG Cluster Lifecycle project for declarative, immutable multi-cluster provisioning across clouds and bare metal. |
| **CEL** | Common Expression Language | Fast, non-Turing-complete expression language used by Kubernetes native GA `ValidatingAdmissionPolicy`. |
| **CNI** | Container Network Interface | Kubernetes networking plugin specification (e.g., Cilium, Calico) responsible for pod IPs, `NetworkPolicy`, and IPSec/WireGuard encryption. |
| **CR / CRD** | Custom Resource / Custom Resource Definition | Kubernetes API extension mechanism used by operators (Kyverno, Cilium, Flux, CAPI, Cert-Manager). |
| **CRI** | Container Runtime Interface | gRPC interface between `kubelet` and container runtimes (`containerd`, `CRI-O`). |
| **CSI** | Container Storage Interface | Standard Kubernetes storage plugin API (also used by the Secrets Store CSI Driver). |
| **eBPF** | Extended Berkeley Packet Filter | Linux kernel technology powering high-performance networking/encryption (Cilium), observability (Hubble), and runtime security (Falco/Tetragon). |
| **GitOps** | Git Operations | Cluster config, RBAC, and policies live in Git; a controller (Argo CD / Flux) syncs reviewed commits. The GitOps controller is cluster-admin equivalent and must be least-privilege. |
| **gMSA** | Group Managed Service Account | Windows Active Directory identity mechanism for Windows containers on Kubernetes without hardcoded passwords. |
| **IMDS** | Instance Metadata Service | Cloud VM metadata IP (`169.254.169.254`) often targeted via SSRF to steal node IAM credentials — must be blocked from workload pods. |
| **IR** | Incident Response | Detect, contain, preserve evidence, eradicate, recover, notify, and learn. See [`docs/22`](22-operate-recover-and-respond.md). |
| **JIT** | Just-In-Time (privileged access) | Grant cluster-admin or other high privilege only for a ticketed, time-boxed window instead of standing access. |
| **LSM** | Linux Security Module | Kernel security hook framework used by SELinux, AppArmor, and Tetragon BPF LSM enforcement. |
| **MFA** | Multi-Factor Authentication | Second factor for `kubectl`, registry, Vault, GitOps, and SIEM. Prefer phishing-resistant FIDO2/WebAuthn or PIV/CAC. |
| **OCI** | Open Container Initiative | Open industry standards for container image formats, registries, and runtimes (`runc`). |
| **OIDC** | OpenID Connect | Modern identity federation protocol used for `kubectl` SSO (replacing static kubeconfig certs/tokens). |
| **PSA / PSS** | Pod Security Admission / Pod Security Standards | Built-in Kubernetes admission controller (`PSA`) enforcing `privileged`, `baseline`, or `restricted` profiles (`PSS`) via namespace labels. |
| **PSP** | PodSecurityPolicy | Legacy Kubernetes admission mechanism **removed in Kubernetes v1.25** (replaced by PSA + CEL/Kyverno). |
| **RBAC** | Role-Based Access Control | Kubernetes authorization model (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`). |
| **RPO** | Recovery Point Objective | Maximum acceptable data loss measured in time (for example, etcd snapshots every hour means RPO ≈ 1 hour). |
| **RTO** | Recovery Time Objective | Maximum acceptable time to restore service after an outage or ransomware event. |
| **SA** | ServiceAccount | Non-human Kubernetes workload identity (prefer `automountServiceAccountToken: false` and bound short-lived projected tokens). |
| **seccomp** | Secure Computing Mode | Linux kernel filter restricting which system calls a container can invoke (`RuntimeDefault` blocks ~40+ dangerous escape syscalls). |
| **SPIFFE / SPIRE** | Secure Production Identity Framework for Everyone / SPIFFE Runtime Environment | CNCF Zero Trust workload identity standard issuing short-lived cryptographic X.509 **SVIDs**. |
| **SSRF** | Server-Side Request Forgery | Vulnerability allowing an attacker to make a server/pod issue internal HTTP requests (e.g., to cloud IMDS or internal APIs). |
| **SVID** | SPIFFE Verifiable Identity Document | Short-lived cryptographic identity document (X.509 cert or JWT) proving a workload's SPIFFE ID. |
| **ZTA / ZTMM** | Zero Trust Architecture (NIST SP 800-207) / Zero Trust Maturity Model (CISA) | Security model eliminating implicit network trust in favor of continuous identity verification, mTLS, and microsegmentation. |

---

## 6. Software Supply Chain, Vulnerabilities & Daily Monitoring

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **CSAF** | Common Security Advisory Framework | Machine-readable JSON standard for publishing vendor security advisories and VEX documents (used by Red Hat, SUSE, Cisco, CISA). |
| **CVE** | Common Vulnerabilities and Exposures | Public standardized identifier for a disclosed security vulnerability (e.g., `CVE-2026-126533`). |
| **CVSS** | Common Vulnerability Scoring System | Numerical severity score (`0.0–10.0`: Low/Medium/High/Critical) measuring theoretical vulnerability severity. |
| **CWE** | Common Weakness Enumeration | Catalog classifying underlying software flaw types (e.g., `CWE-78` OS Command Injection). |
| **DAST / SAST** | Dynamic / Static Application Security Testing | Testing a **running** app/API (`DAST`: OpenHack, ZAP, Nuclei) vs analyzing **source code** (`SAST`: Semgrep, CodeQL). |
| **EOL** | End of Life | Date after which an upstream project or vendor stops shipping security patches for a release minor. |
| **EPSS** | Exploit Prediction Scoring System | Data-driven score (`0–100%`) estimating the probability a CVE will be exploited in the wild within 30 days. |
| **GHSA** | GitHub Security Advisory | GitHub's structured vulnerability advisory database covering open-source packages and repositories. |
| **KEV** | Known Exploited Vulnerabilities (CISA KEV) | CISA's authoritative catalog of CVEs actively exploited in the wild — always highest patching priority (`P0`). |
| **NVD** | National Vulnerability Database | NIST's US government CVE repository with CVSS scores and CPE software mappings. |
| **OSV** | Open Source Vulnerabilities | Google-led distributed vulnerability database (`osv.dev`) indexing Go, Python, npm, Rust, Linux, and Kubernetes advisories. |
| **RHSA / USN / VMSA** | Red Hat Security Advisory / Ubuntu Security Notice / VMware Security Advisory | Official vendor advisory identifiers mapping CVEs to exact patched packages/releases. |
| **SBOM** | Software Bill of Materials | Machine-readable inventory (**SPDX** or **CycloneDX**) listing every package and dependency inside a container image or binary. |
| **SIEM / SOAR** | Security Information and Event Management / Security Orchestration, Automation, and Response | Centralized off-cluster log aggregation, correlation, alerting, and automated incident response platform. |
| **SLA / SLO** | Service Level Agreement / Service Level Objective | Contractual or internal target timelines for patching CVEs (e.g., 14d KEV, 30d Critical/High, 90d Medium). |
| **SLSA** | Supply-chain Levels for Software Artifacts | OpenSSF framework (Levels 1–3+) verifying tamper-resistant CI builds and cryptographic build provenance. |
| **SPDX** | Software Package Data Exchange | Linux Foundation / ISO standard SBOM format (alternative to OWASP **CycloneDX**). |
| **SSDF** | Secure Software Development Framework (NIST SP 800-218 / 218A) | NIST secure SDLC practice framework (`218A` adds Generative AI model development). |
| **VEX** | Vulnerability Exploitability eXchange | Machine-readable attestation explaining whether a CVE present in an SBOM is actually exploitable or `not_affected` in your product. |

---

## 7. Threat Frameworks, AI / ML Security & Kubernetes Platforms

| Acronym / Term | Full Form | Plain-English Meaning |
| :--- | :--- | :--- |
| **AI RMF** | Artificial Intelligence Risk Management Framework (NIST AI 100-1 / 600-1) | NIST governance framework (Govern, Map, Measure, Manage) for trustworthy and secure AI/GenAI systems. |
| **AICM** | AI Controls Matrix (Cloud Security Alliance) | Cloud Security Alliance's security control matrix tailored for AI workloads. |
| **AKS / EKS / GKE** | Azure Kubernetes Service / Amazon Elastic Kubernetes Service / Google Kubernetes Engine | Managed Kubernetes services from Microsoft Azure, AWS, and Google Cloud. |
| **ATT&CK** | Adversarial Tactics, Techniques, and Common Knowledge (MITRE) | Industry-standard knowledge base of real-world attacker tactics and techniques (including a dedicated Containers/K8s matrix). |
| **ATLAS** | Adversarial Threat Landscape for Artificial-Intelligence Systems (MITRE) | MITRE's AI/ML counterpart to ATT&CK covering model poisoning, prompt injection, pickle exploits, and extraction. |
| **GDC** | Google Distributed Cloud | Google's sovereign / air-gapped on-premises Kubernetes cloud offering. |
| **LLM / GenAI** | Large Language Model / Generative AI | Foundation AI models generating text, code, or media — subject to OWASP LLM Top 10 and EU AI Act controls. |
| **MAESTRO** | Multi-Agent Environment, Security, Threat, Risk, and Outcome (CSA) | Cloud Security Alliance's 7-layer threat-modeling framework for Agentic AI systems. |
| **MCP** | Model Context Protocol | Open protocol connecting LLM agents to external tools and data sources (requires strict least-privilege egress & sandboxing). |
| **MIG** | Multi-Instance GPU (NVIDIA) | Hardware-level GPU partitioning isolating memory and compute across separate Kubernetes pods/tenants. |
| **ML-BOM / AI-BOM** | Machine Learning / AI Bill of Materials | Inventory of model weights, base models, training datasets, hyperparameters, and licenses (CycloneDX 1.6 / SPDX 3.0 AI). |
| **NKP** | Nutanix Kubernetes Platform | Nutanix's enterprise Kubernetes platform (built on Cluster API / formerly DKP). |
| **OCP / RHCOS** | OpenShift Container Platform / Red Hat Enterprise Linux CoreOS | Red Hat's enterprise Kubernetes platform and immutable RHEL-based container host OS with built-in FIPS & Compliance Operator. |
| **OWASP** | Open Worldwide Application Security Project | Nonprofit publishing the **OWASP Kubernetes Top 10** and **OWASP Top 10 for LLM & Agentic AI**. |
| **RAG** | Retrieval-Augmented Generation | AI architecture fetching context from vector databases at inference time (requires strict per-tenant isolation & access control). |
| **RGS / RKE2** | Rancher Government Solutions / Rancher Kubernetes Engine 2 | Federal-focused Kubernetes distribution (RKE Government) featuring built-in FIPS Go binaries and CIS/STIG profiles. |
| **SAIF** | Secure AI Framework (Google) | Google's conceptual framework for securing AI systems across data, models, infrastructure, and monitoring. |
| **SEV-SNP / TDX** | Secure Encrypted Virtualization – Secure Nested Paging (AMD) / Trust Domain Extensions (Intel) | Hardware Confidential Computing technologies encrypting VM memory in use (paired with NVIDIA Confidential GPUs for sensitive AI). |
| **TTP** | Tactics, Techniques, and Procedures | Specific behaviors and methods used by adversaries (cataloged in MITRE ATT&CK / ATLAS). |
| **UDS** | Unicorn Delivery Service (Defense Unicorns) | Open-source/enterprise air-gapped Kubernetes software delivery & security add-on stack (`UDS Core`) built on Zarf for DoD IL4–IL6. |
| **VKS** | VMware vSphere Kubernetes Service | Broadcom/VMware's enterprise Kubernetes service integrated with vSphere/VCF. |
