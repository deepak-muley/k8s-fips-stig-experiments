# Part 1: Decoding the Kubernetes & AI Security Compliance Alphabet Soup

*FIPS, DISA STIG, CIS, NSA/CISA, MITRE ATT&CK/ATLAS, FedRAMP, GDPR, OECD CRS, ISO 27001/42001, DORA, CRA & the EU AI Act — how they fit together in 4 minutes.*

---

Platform engineers building Kubernetes for federal, financial, healthcare, or global enterprise customers constantly encounter an intimidating wall of acronyms. The trick to mastering them is realizing they fall into **four distinct layers of intent** — not 25 unrelated checklists:

### 1. Regulations & Certifications (Legal & Audit Mandates)
- **US Federal & Defense**: **FISMA** (agency ATOs under federal law), **[FedRAMP (Low/Mod/High & 20x)](https://www.fedramp.gov/20x/)** (reusable cloud authorizations), **GovRAMP**, **DoD IL2–IL6**, **CMMC 2.0**, **CJIS**, **IRS Pub 1075**, and **ITAR/EAR** (US Persons & export controls).
- **Product & Crypto Certifications**: **[FIPS 140-3 CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program)** (validated crypto modules), **[Common Criteria (ISO 15408 / NIAP)](https://www.commoncriteriaportal.org/)**, **CNCF Certified Kubernetes Conformance**, and **[DoD Iron Bank](https://ironbank.dso.mil/)**.
- **Privacy & Financial/Tax Reporting**: **[GDPR](https://gdpr-info.eu/)** (Art. 32 encryption, 72h breach notice, data residency, Right to Erasure across backups/logs) and **[OECD CRS](https://www.oecd.org/en/topics/sub-issues/automatic-exchange-of-information.html) / FATCA** (confidentiality, cross-border encryption, least-privilege access, immutable audit trails for financial/tax data).
- **Global Industry, Critical Infra & Sovereign Cloud**: **ISO/IEC 27001/27017/27701**, **SOC 2 Type II**, **[PCI-DSS v4.0](https://www.pcisecuritystandards.org/)**, **HIPAA/HITRUST**, **SOX / NYDFS 500**, **NERC CIP** (energy), **FDA 21 CFR Part 11**, **EU DORA**, **[EU CRA](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)** (mandatory SBOMs + 24h vulnerability notice), **NIS2**, **BSI C5**, **SecNumCloud**, and **IRAP**.
- **AI Governance (2025–2026)**: **ISO/IEC 42001** (certifiable AI Management System) and the **[EU AI Act](https://artificialintelligenceact.eu/)** (risk-tiered transparency, cybersecurity, and immutable logging).

### 2. Control Catalogs (Structured Requirements)
- **[NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)** (master 20-family catalog mapped by almost every global standard), **[NIST CSF 2.0](https://www.nist.gov/cyberframework)** (executive framework), **[NIST SP 800-190](https://csrc.nist.gov/publications/detail/sp/800-190/final)** (containers), **[NIST SP 800-207](https://csrc.nist.gov/publications/detail/sp/800-207/final) & [CISA ZTMM v2.0](https://www.cisa.gov/zero-trust-maturity-model)** (Zero Trust), and **[NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)** (AI 100-1 & GenAI Profile AI 600-1).

### 3. Technical Hardening & Post-Quantum Crypto Standards (Exact Engineer Settings)
- **[DISA STIG](https://public.cyber.mil/stigs/)** (CAT I/II/III OS & K8s rules), **[CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)** (Level 1/2), **[NSA/CISA Kubernetes Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)**, **[NIST SP 800-52 Rev 2](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)** (TLS), **Post-Quantum [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) / [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) / [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)**, **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)/EPSS**, and **[SLSA](https://slsa.dev/) / NIST SSDF (SP 800-218 / 218A)**.

### 4. Threat Frameworks (Real Attacker Reality Check)
- **[MITRE ATT&CK for Kubernetes](https://attack.mitre.org/matrices/enterprise/containers/)**, **[OWASP K8s Top 10](https://owasp.org/www-project-kubernetes-top-ten/)**, **[MITRE ATLAS](https://atlas.mitre.org/)** (adversarial AI), and **[OWASP Top 10 for LLM & Agentic AI](https://genai.owasp.org/)**.

### The Golden Takeaway
Build **one** strong technical baseline (FIPS + PQC crypto-agility + STIG/CIS + Zero Trust + Supply Chain + ConMon + AI Isolation), tag controls to **NIST SP 800-53**, and you automatically satisfy **70–85% of the technical controls** across *every* framework above.

---

### Primary Sources, Docs & Videos
- **Official Portals**: [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) · [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography) · [FedRAMP](https://www.fedramp.gov/) · [DISA STIG Library](https://public.cyber.mil/stigs/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [MITRE ATLAS](https://atlas.mitre.org/) · [OWASP GenAI](https://genai.owasp.org/)
- **Videos & Briefings**: [NIST Official YouTube](https://www.youtube.com/@NIST) (FIPS 140-3, PQC, AI RMF) · [CNCF Official YouTube](https://www.youtube.com/@cncf) (KubeCon & CloudNativeSecurityCon tracks)

**Full reference tables, FISMA/FedRAMP deep dive, PQC migration guide & certification crosswalks:**
👉 [github.com/deepak-muley/k8s-fips-stig-experiments](https://github.com/deepak-muley/k8s-fips-stig-experiments) (`docs/00`, `docs/02`, `docs/07`, `docs/08`, `docs/11`, `docs/13`, and `docs/14`).

*Up next in Part 2: Mapping every standard across all 10 layers of a Kubernetes platform — and the biggest FIPS/STIG traps that catch teams off guard.*
