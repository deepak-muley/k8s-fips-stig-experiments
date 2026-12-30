# Part 1: Decoding the Kubernetes & AI Security Compliance Alphabet Soup

*FIPS, DISA STIG, CIS, NSA/CISA, MITRE ATT&CK/ATLAS, FedRAMP, GDPR, OECD CRS, ISO 27001/42001, DORA, CRA & the EU AI Act — how they fit together in 4 minutes.*

---

Platform engineers building Kubernetes for federal, financial, healthcare, or global enterprise customers constantly encounter an intimidating wall of acronyms. The trick to mastering them is realizing they fall into **four distinct layers of intent** — not 25 unrelated checklists:

### 1. Regulations & Certifications (Legal & Audit Mandates)
- **US Federal & Defense**: **FISMA** (agency ATOs under federal law), **FedRAMP (Low/Mod/High & 20x)** (reusable cloud authorizations), **GovRAMP**, **DoD IL2–IL6**, **CMMC 2.0**, **CJIS**, **IRS Pub 1075**, and **ITAR/EAR** (US Persons & export controls).
- **Product & Crypto Certifications**: **FIPS 140-3 CMVP** (validated crypto modules), **Common Criteria (ISO 15408 / NIAP)**, **CNCF Certified Kubernetes Conformance**, and **DoD Iron Bank**.
- **Privacy & Financial/Tax Reporting**: **GDPR** (Art. 32 encryption, 72h breach notice, data residency, Right to Erasure across backups/logs) and **OECD CRS / FATCA** (confidentiality, cross-border encryption, least-privilege access, immutable audit trails for financial/tax data).
- **Global Industry, Critical Infra & Sovereign Cloud**: **ISO/IEC 27001/27017/27701**, **SOC 2 Type II**, **PCI-DSS v4.0**, **HIPAA/HITRUST**, **SOX / NYDFS 500**, **NERC CIP** (energy), **FDA 21 CFR Part 11**, **EU DORA**, **EU CRA** (mandatory SBOMs + 24h vulnerability notice), **NIS2**, **BSI C5**, **SecNumCloud**, and **IRAP**.
- **AI Governance (2025–2026)**: **ISO/IEC 42001** (certifiable AI Management System) and the **EU AI Act** (risk-tiered transparency, cybersecurity, and immutable logging).

### 2. Control Catalogs (Structured Requirements)
- **NIST SP 800-53 Rev 5** (master 20-family catalog mapped by almost every global standard), **NIST CSF 2.0** (executive framework), **NIST SP 800-190** (containers), **NIST SP 800-207 & CISA ZTMM v2.0** (Zero Trust), and **NIST AI RMF (AI 100-1 & GenAI Profile AI 600-1)**.

### 3. Technical Hardening & Post-Quantum Crypto Standards (Exact Engineer Settings)
- **DISA STIG** (CAT I/II/III OS & K8s rules), **CIS Benchmarks** (Level 1/2), **NSA/CISA Kubernetes Hardening Guide**, **NIST SP 800-52 Rev 2** (TLS), **Post-Quantum FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) / NSA CNSA 2.0 / NIST IR 8547**, **CISA KEV/EPSS**, and **SLSA / NIST SSDF (SP 800-218 / 218A)**.

### 4. Threat Frameworks (Real Attacker Reality Check)
- **MITRE ATT&CK for Kubernetes**, **OWASP K8s Top 10**, **MITRE ATLAS** (adversarial AI), and **OWASP Top 10 for LLM & Agentic AI**.

### The Golden Takeaway
Build **one** strong technical baseline (FIPS + PQC crypto-agility + STIG/CIS + Zero Trust + Supply Chain + ConMon + AI Isolation), tag controls to **NIST SP 800-53**, and you automatically satisfy **70–85% of the technical controls** across *every* framework above.

---

**Full reference tables, FISMA/FedRAMP deep dive, PQC migration guide & certification crosswalks:**
👉 [github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments) (`docs/00`, `docs/02`, `docs/07`, `docs/08`, `docs/11`, `docs/13`, and `docs/14`).

*Up next in Part 2: Mapping every standard across all 10 layers of a Kubernetes platform — and the biggest FIPS/STIG traps that catch teams off guard.*
