# Global Certifications, Attestations & Regulatory Regimes

When building or selling a Kubernetes platform (or running regulated applications on it), customers and governments ask for specific **certifications, attestations, and regulatory compliance regimes** — such as **Common Criteria, FIPS CMVP, FedRAMP, GDPR, OECD CRS, ISO 27001/42001, SOC 2, PCI-DSS, HIPAA, EU DORA, EU CRA, and EU AI Act**.

This guide lists **all major certifications and regulations**, who audits them, their general requirements, recertification cadence, and **what they specifically require from a Kubernetes platform**.

---

## 1. Product, Hardware & Cryptographic Certifications (Component Level)

These certify the **software or hardware product itself**, rather than an organization's operations.

| Certification | Issuing / Auditing Body | General Requirements | Cadence | Kubernetes Platform Implications |
| :--- | :--- | :--- | :--- | :--- |
| **FIPS 140-2 / FIPS 140-3 (CMVP)** | NIST (US) & CSE (Canada) via accredited CSTL labs | Cryptographic module must pass algorithm testing (CAVP), physical/logical boundary validation, Power-On Self-Tests (POST), and approved key zeroization (Levels 1–4). | Certificate valid ~5 years (FIPS 140-2 sunsets 2026 -> FIPS 140-3) | Must run CMVP-validated OS crypto (RHEL/Ubuntu Pro FIPS), FIPS-compiled K8s/etcd/containerd/Envoy binaries, and HSMs for Level 2/3 KMS roots. |
| **Common Criteria (CC — ISO/IEC 15408)** | NIAP (US) / Common Criteria Recognition Arrangement (CCRA, 31 nations) | Independent lab evaluation of a Target of Evaluation (TOE) against a **Protection Profile (PP)** (e.g., OS PP, Virtualization PP, Container PP, TLS/VPN PP) or Evaluation Assurance Level (**EAL2–EAL4+**). | Re-evaluated on major product releases / Assurance Continuity | Enterprise Linux OS (RHEL, SLES, Ubuntu) and virtualization/security appliances often require CC/NIAP listing for DoD, NATO, and sovereign procurement. |
| **CNCF Certified Kubernetes Conformance** | Cloud Native Computing Foundation (CNCF) | Passing the official Kubernetes conformance test suite (`sonobuoy` / `hydrophone`) proving API compatibility without breaking upstream behavior. | Per Kubernetes minor release | Critical when building custom **FIPS/STIG-hardened Kubernetes** distributions — proves your hardening didn't break standard K8s APIs. |
| **DoD APL (Approved Products List) / JITC** | DISA / Joint Interoperability Test Command | Cybersecurity (STIG/FIPS) + interoperability testing for network/infrastructure/platform products deployed on DoD Information Networks (DoDIN). | Renewal / major version updates | Required for selling turnkey hardware/software infrastructure appliances directly into DoD networks. |
| **DoD Iron Bank Approval (CTO / cATO)** | DoD Platform One | Container images must pass automated hardening scans, minimal base OS, non-root, SBOM generation, and security reviewer sign-off ("Certificate to Field" / "Approval to Use"). | Continuous (re-scanned daily for CVEs) | Applications deployed into DoD IL4–IL6 clusters must pull base and app images from Iron Bank (or an equivalent approved hardened pipeline). |

---

## 2. US Federal, State & Defense Authorizations

| Framework / Mandate | Issuing / Auditing Body | General Requirements | Cadence | Kubernetes Platform Implications |
| :--- | :--- | :--- | :--- | :--- |
| **FedRAMP (Low / Moderate / High / LI-SaaS)** | GSA FedRAMP PMO + accredited **3PAO** | Full NIST SP 800-53 Rev 5 baseline (~125–410 controls), SSP, FIPS 140-3 crypto, monthly ConMon vulnerability scans, annual 3PAO assessment & pen test. | Annual assessment + monthly ConMon | Hardened FIPS/STIG nodes, etcd KMS encryption, off-cluster SIEM, immutable audit logs, 30-day High/Critical CVE SLA, US-based support for High. |
| **GovRAMP (formerly StateRAMP)** | GovRAMP PMO + 3PAO | Mirrors FedRAMP Low/Moderate for US state, local, and educational (SLED) governments. | Annual + monthly ConMon | Same technical Kubernetes baseline as FedRAMP Low/Moderate. |
| **DoD Cloud SRG (IL2, IL4, IL5, IL6)** | DISA (Provisional Authorization — PA) | Escalating isolation & hardening: **IL2** (public), **IL4** (CUI), **IL5** (NSS / dedicated hardware / US persons only), **IL6** (Secret / SIPRNet air-gapped). | Continuous / Annual | Mandatory OS & K8s DISA STIGs, FIPS 140-3 everywhere, strict dedicated tenancy (IL5), completely air-gapped registries & PKI (IL6). |
| **CMMC 2.0 (Levels 1–3)** | DoD / Cyber AB + **C3PAO** | Protects FCI & CUI for Defense Industrial Base contractors. Level 2 = 110 controls of **NIST SP 800-171**; Level 3 adds **NIST SP 800-172**. | Every 3 years + annual affirmation | FIPS 140-3 encryption for CUI in transit/at rest, MFA/OIDC RBAC, audit logging, media/storage encryption, incident reporting (72h DFARS). |
| **FISMA** | US Federal Agencies / OMB / NIST | Legal mandate requiring all federal agencies to implement NIST RMF (SP 800-37) & SP 800-53 controls and maintain an ATO. | Ongoing / Annual IG audit | Same core NIST 800-53 + FIPS + STIG technical posture as FedRAMP. |
| **CJIS Security Policy** | FBI CJIS Division | Protects Criminal Justice Information (CJI) for law enforcement: FIPS 140-2/3 encryption, advanced authentication (MFA), personnel fingerprint background checks, strict audit logs. | Triennial audit | FIPS encryption in transit/at rest, US-only physical storage, strict RBAC & personnel access controls to cluster admin / etcd. |
| **IRS Publication 1075** | US IRS (Office of Safeguards) | Safeguards for Federal Tax Information (FTI) based on NIST SP 800-53 Moderate + strict media sanitization, encryption, and physical/logical isolation. | Triennial review + annual Safeguard Activity Report | Dedicated/isolated namespaces or clusters for FTI, FIPS crypto, strict audit trail & access logging. |
| **ITAR / EAR (Export Controls)** | US Dept. of State (DDTC) / Commerce (BIS) | Restricts access to defense articles and controlled technical data exclusively to **US Persons**; prohibits unauthorized foreign access or cross-border transmission. | Ongoing legal compliance | Cluster nodes, backups, SIEM logs, and cluster operators/SREs must be US-based US Persons; end-to-end FIPS encryption so even cloud providers cannot inspect data (customer-managed HSM keys). |

---

## 3. Privacy, Data Protection & Financial/Tax Reporting Regulations

These are **legally binding statutes** (with heavy fines — e.g., GDPR up to 4% of global turnover). They are not "checkbox certificates" you buy once, though you can support compliance with ISO 27701 / SOC 2.

| Regulation | Jurisdiction / Scope | General Requirements | Kubernetes Platform Implications |
| :--- | :--- | :--- | :--- |
| **GDPR (EU & UK GDPR)** | European Union & UK (applies globally to anyone processing EU/UK residents' personal data) | Lawful basis & consent, data minimization, **Privacy by Design & Default (Art. 25)**, **state-of-the-art security — encryption & pseudonymization (Art. 32)**, **72-hour breach notification (Art. 33)**, Data Protection Impact Assessments (**DPIA**), cross-border transfer controls (**Schrems II** / SCCs), and Data Subject Rights including **Right to Erasure ("Right to be Forgotten", Art. 17)**. | **1. Data Residency**: Pin clusters, PVs, backups, and SIEM logs inside EU/EEA regions.<br>**2. Encryption**: TLS 1.2/1.3 everywhere + etcd & PV encryption.<br>**3. Right to Erasure**: Never dump raw PII into immutable K8s logs/audit streams; use per-user/per-tenant encryption keys ("crypto-shredding") so deleting keys renders historical backups unreadable.<br>**4. Breach Detection**: Falco/SIEM alerting to meet the strict 72h clock. |
| **OECD CRS (Common Reporting Standard) & US FATCA** | Global (100+ OECD jurisdictions) & US IRS — Financial institutions & cross-border tax/banking platforms | Automatic Exchange of Financial Account Information (AEOI) to combat tax evasion. Requires **OECD Confidentiality & Data Safeguards** framework: strong legal/technical confidentiality, encryption of financial/tax records in transit and at rest, strict role-based least-privilege access, data integrity verification, retention & secure disposal controls, and immutable audit trails of who accessed or transmitted reporting payloads. | **1. Strong Crypto**: TLS 1.2/1.3 + FIPS/NIST-grade encryption for stored tax/account data and cross-border XML/API exchanges.<br>**2. Strict Tenant & Data Isolation**: Dedicated namespaces/clusters + default-deny `NetworkPolicy` + least-privilege RBAC.<br>**3. Auditability & Non-Repudiation**: Tamper-evident K8s audit logs & application access logs proving every read/export of reportable financial data.<br>**4. Key Management**: HSM/KMS-backed keys with strict separation of duties between platform admins and financial data owners. |
| **CCPA / CPRA (California)** & US State Privacy Laws | California & ~20 US states | Consumer rights to know, delete, opt-out of sale/sharing, data minimization, and "reasonable security procedures" (often benchmarked against CIS Controls). | Same technical controls as GDPR: PII inventory, encryption, access controls, log scrubbing, deletion pipelines. |
| **LGPD (Brazil), PIPEDA (Canada), DPDP Act (India), PIPL (China)** | Sovereign national privacy laws | Local data protection officers, consent/purpose limitation, breach reporting (India CERT-In has a 6-hour incident reporting rule!), and strict **data localization** (especially PIPL & sector rules in India/Brazil). | Regional cluster deployment with zero unintended cross-border telemetry/log/backup replication (check SaaS monitoring agents!). |

---

## 4. Global Commercial, Financial & Healthcare Certifications

| Certification / Standard | Issuing / Auditing Body | General Requirements | Cadence | Kubernetes Platform Implications |
| :--- | :--- | :--- | :--- | :--- |
| **ISO/IEC 27001** (+ **27017** Cloud, **27018** Cloud PII, **27701** Privacy PIMS) | Accredited Registrar (BSI, Schellman, Bureau Veritas, etc.) | Establish, operate, and continually improve an **Information Security Management System (ISMS)** across 93 Annex A controls (2022 revision): risk assessment, asset inventory, access control, cryptography, change management, vulnerability management, supplier security, incident response. | 3-year certificate with annual surveillance audits | GitOps change control, RBAC reviews, automated CVE/IaC scanning, encryption at rest/transit, centralized logging, documented DR/backup tests. |
| **SOC 2 Type I / Type II** (& **SOC 1 / SSAE 18**) | Independent CPA Firm (AICPA Trust Services Criteria) | Evaluates design (**Type I**) and operating effectiveness over 6–12 months (**Type II**) across Security (mandatory) + Availability, Processing Integrity, Confidentiality, Privacy. **SOC 1** covers financial reporting controls. | Annual Type II audit | Automated evidence of RBAC access reviews, CI/CD PR approvals, `trivy` vulnerability remediation, encrypted etcd/storage, SIEM monitoring, and tested backups. |
| **PCI-DSS v4.0** | PCI Security Standards Council + **QSA** (Qualified Security Assessor) | 12 requirement families protecting Cardholder Data Environments (**CDE**): network segmentation, no vendor defaults, strong encryption (TLS 1.2+, PAN encryption/tokenization), vulnerability management, File Integrity Monitoring (**FIM**), quarterly ASV scans, annual pen test. | Annual ROC/SAQ + quarterly ASV scans | Isolate CDE workloads in dedicated clusters/nodes + strict default-deny `NetworkPolicy`, FIPS-grade TLS, HSM/KMS key rotation, FIM (AIDE/Falco/Tetragon), strict `kube-audit` retention (1 year, 3 months online). |
| **HIPAA / HITECH & HITRUST CSF** | US HHS OCR (HIPAA) / HITRUST Alliance (CSF Certified) | Protects electronic Protected Health Information (**ePHI**): Administrative, Physical, and Technical Safeguards (access control, audit controls, integrity, transmission security) + Business Associate Agreements (**BAA**). HITRUST CSF harmonizes HIPAA + NIST + ISO + PCI into one certifiable framework. | HITRUST: 2 years (interim 1-year review); HIPAA: continuous | Encrypted PVs/etcd/in-transit traffic, strict RBAC & MFA, immutable audit logs for ePHI access, zero PII/PHI in container logs, signed BAA with underlying cloud/KMS providers. |
| **CSA STAR (Levels 1, 2, 3)** | Cloud Security Alliance | Cloud-specific security assurance based on the **Cloud Controls Matrix (CCM)**: Level 1 (CAIQ self-assessment), Level 2 (third-party audited alongside ISO 27001 or SOC 2), Level 3 (continuous monitoring). | Annual | Maps directly to K8s multi-tenancy, supply chain, IAM, encryption, and ConMon controls. |

---

## 5. EU Cyber Resilience, AI & Global Sovereign Cloud Certifications

| Regime / Certification | Region / Issuing Body | General Requirements | Cadence | Kubernetes Platform Implications |
| :--- | :--- | :--- | :--- | :--- |
| **EU DORA (Digital Operational Resilience Act)** | European Union (Financial Sector — active since Jan 2025) | ICT risk management, strict major incident reporting, **Threat-Led Penetration Testing (TLPT)**, ICT third-party/cloud concentration risk management, and tested resilience/failover. | Continuous + periodic TLPT | Multi-AZ/multi-region K8s resilience & chaos testing, immutable backups, vendor-neutral portable K8s (avoid single-cloud lock-in), Falco/SIEM incident detection. |
| **EU CRA (Cyber Resilience Act)** | European Union (Products with Digital Elements — phased 2026–2027) | Mandatory **secure-by-default** design, **SBOM** generation, continuous vulnerability handling over product lifecycle, and **24-hour** notification of actively exploited vulnerabilities. | Ongoing product lifecycle | Automated `syft` SBOMs per release, `trivy` CVE remediation SLAs, signed artifacts (`cosign`), hardened default K8s/Helm configurations (no insecure defaults!). |
| **EU NIS2 Directive** | European Union (Essential & Important Entities) | Risk management, supply-chain security, encryption, business continuity, and 24h early-warning / 72h incident notification. | Ongoing national oversight | Supply-chain signing/SBOM, Zero Trust segmentation, SIEM alerting, tested DR. |
| **ISO/IEC 42001 & EU AI Act** | ISO / European Union | **ISO 42001** = certifiable AI Management System (AIMS). **EU AI Act** = risk-tiered AI regulation (Prohibited, High-Risk, GPAI) mandating data governance, technical docs, robustness/cybersecurity, human oversight, and immutable event logging. | ISO 42001: 3-year cycle; EU AI Act: phased 2025–2027 | ML-BOM, signed SafeTensors models, isolated GPU/RAG environments, prompt/output audit logging, guardrails — see [`docs/11-ai-ml-security-standards-and-k8s.md`](11-ai-ml-security-standards-and-k8s.md). |
| **BSI C5 (Germany)** | German BSI | Cloud Computing Compliance Controls Catalogue (17 domains, Type 1 & Type 2 CPA attestation) — required for German federal/healthcare cloud. | Annual | Similar rigor to SOC 2 + ISO 27001 + EU data residency + transparent crypto/subprocessor disclosure. |
| **SecNumCloud (France)** | ANSSI (France) | Highest-assurance French sovereign cloud certification — strict technical hardening + **immunity from extraterritorial laws** (e.g., US CLOUD Act). | 3-year cycle + annual surveillance | EU-owned/operated infrastructure, strict encryption with customer-controlled sovereign keys, hardened OS/K8s. |
| **ENS (Spain), UK Cyber Essentials Plus, IRAP (Australia), ISMAP (Japan), MTCS (Singapore), K-ISMS (Korea)** | National Cyber Agencies | Regional government cloud security certifications (e.g., Australia **ISM/IRAP** for PROTECTED workloads, Japan **ISMAP**, Singapore **MTCS Tier 3**, Spain **ENS High**). | Annual / 2–3 year cycles | Strong overlap with NIST SP 800-53 + ISO 27001 + local data sovereignty + FIPS/approved crypto + continuous vulnerability patching. |

---

## Key Takeaway: How to Design a "Certifiable Once, Compliant Everywhere" Platform

You do **not** need a different Kubernetes architecture for each certification. Build **one hardened platform core**:
1. **FIPS 140-3 + DISA STIG/CIS OS & Control Plane** (covers FedRAMP, DoD IL, CMMC, CJIS, Common Criteria alignment, PCI-DSS).
2. **Zero Trust NetworkPolicies + mTLS + External KMS/HSM** (covers NIST 800-207, PCI-DSS CDE, GDPR Art. 32, OECD CRS, HIPAA, ITAR).
3. **Supply Chain SBOM + CVE Gates + Cosign Signing** (covers SLSA, EO 14028, Iron Bank, EU CRA, SOC 2, ISO 27001).
4. **Regional Data Pinning + Crypto-Shredding + Off-Cluster SIEM** (covers GDPR, CRS, DORA, NIS2, BSI C5, IRAP).
5. **AI Model Signing + ML-BOM + GPU/Agent Isolation + Guardrails** (covers ISO 42001, EU AI Act, NIST AI RMF, MITRE ATLAS).

Then layer **jurisdiction-specific governance** (BAA, DPIA, SSP, 3PAO/QSA/CPA audit) on top of the exact same automated engineering baseline.
