# Curated Public References, Docs, Blogs, Videos & Playgrounds

A hand-picked directory of the best **official portals, engineering guides, talks, and hands-on playgrounds** to go deeper on every topic covered in this repository.

---

## 1. Official Standards & Government Portals

### Cryptography, FIPS & Post-Quantum (PQC)
- **NIST CMVP (Cryptographic Module Validation Program)**: [https://csrc.nist.gov/projects/cryptographic-module-validation-program](https://csrc.nist.gov/projects/cryptographic-module-validation-program) — Search active FIPS 140-3 validated modules and Security Policies.
- **Go Native FIPS 140-3 Docs & Blog**: [https://go.dev/doc/security/fips140](https://go.dev/doc/security/fips140) · [https://go.dev/blog/fips140](https://go.dev/blog/fips140) · [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) — Official guide to `GOFIPS140`, `GODEBUG=fips140=only`, and native FIPS 203 ML-KEM in Go 1.24+.
- **OpenSSL 3 FIPS Module Guide**: [https://docs.openssl.org/master/man7/fips_module/](https://docs.openssl.org/master/man7/fips_module/) — Official OpenSSL 3 FIPS provider configuration & self-tests.
- **NIST Post-Quantum Cryptography Standards**: [PQC Portal](https://csrc.nist.gov/projects/post-quantum-cryptography) · [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) · [NIST IR 8547 (Transition Timeline)](https://csrc.nist.gov/pubs/ir/8547/ipd)
- **NSA CNSA 2.0 Advisory**: [https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) — Post-quantum algorithm transition timelines.
- **OWASP CycloneDX CBOM (Cryptographic Bill of Materials)**: [https://cyclonedx.org/capabilities/cbom/](https://cyclonedx.org/capabilities/cbom/) — Standard schema for cryptographic asset discovery and PQC migration tracking.
- **NIST SP 800-52 Rev 2 (TLS Guidelines)**: [https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)

### Kubernetes & OS Hardening (DISA STIG, CIS, NSA/CISA, OpenSCAP, Ubuntu Pro/USG, NIST)
- **DISA Cyber Exchange (STIG Library)**: [https://public.cyber.mil/stigs/](https://public.cyber.mil/stigs/) — Official Kubernetes STIG, RHEL 9 STIG, Ubuntu STIG, and Container Platform SRG downloads.
- **OpenSCAP Official Portal**: [https://www.open-scap.org/](https://www.open-scap.org/) — SCAP 1.3 engine, XCCDF/OVAL docs, and ComplianceAsCode guides.
- **Red Hat RHEL 9 Security Hardening Guide**: [https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index) — Official RHEL 9 FIPS 140-3, crypto-policies, SELinux, and OpenSCAP STIG docs.
- **Ubuntu Pro, FIPS & Canonical USG Docs**: [Ubuntu Pro](https://ubuntu.com/pro) · [Ubuntu Pro FIPS Docs](https://documentation.ubuntu.com/security/compliance/fips/) · [Canonical USG Docs](https://documentation.ubuntu.com/security/compliance/usg/) — Official `pro enable fips-updates`, `usg audit`, `usg fix`, and tailoring file guides.
- **MITRE Security Automation Framework (SAF)**: [https://saf.mitre.org/](https://saf.mitre.org/) — Automated STIG `.ckl` conversion, Heimdall dashboards, and OSCAL validation.
- **CIS Benchmarks Portal**: [https://www.cisecurity.org/cis-benchmarks](https://www.cisecurity.org/cis-benchmarks) — Official CIS Kubernetes, Linux, and Docker/containerd Benchmarks.
- **NSA & CISA Kubernetes Hardening Guide**: [https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
- **Kubernetes Official Security Documentation**: [Security Concepts Home](https://kubernetes.io/docs/concepts/security/) · [4C's of Cloud Native Security](https://kubernetes.io/docs/concepts/security/cloud-native-security/) · [API Server Bypass Risks](https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/) · [RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) · [Secrets Good Practices](https://kubernetes.io/docs/concepts/security/secrets-good-practices/) · [Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/) · [Multi-Tenancy](https://kubernetes.io/docs/concepts/security/multi-tenancy/) · [Cluster Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist/) · [App Security Checklist](https://kubernetes.io/docs/concepts/security/application-security-checklist/) · [Hardening Guide](https://kubernetes.io/docs/concepts/security/hardening-guide/) · [Linux Kernel Security Constraints](https://kubernetes.io/docs/concepts/security/linux-kernel-security-constraints/) · [Windows Node Security](https://kubernetes.io/docs/concepts/security/windows-security/)
- **NIST Frameworks**: [NIST SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST CSF 2.0](https://www.nist.gov/cyberframework) · [NIST SP 800-190 (Containers)](https://csrc.nist.gov/publications/detail/sp/800-190/final) · [NIST SP 800-207 (Zero Trust)](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- **CISA Operational Catalogs**: [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [CISA Zero Trust Maturity Model (ZTMM)](https://www.cisa.gov/zero-trust-maturity-model)
- **DoD Iron Bank (Registry1)**: [https://ironbank.dso.mil/](https://ironbank.dso.mil/) — Hardened DoD container images & build standards.

### Threat Frameworks & Supply Chain
- **MITRE ATT&CK Containers Matrix**: [https://attack.mitre.org/matrices/enterprise/containers/](https://attack.mitre.org/matrices/enterprise/containers/)
- **OWASP Kubernetes Security Cheat Sheet & Top 10**: [https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) and [https://owasp.org/www-project-kubernetes-top-ten/](https://owasp.org/www-project-kubernetes-top-ten/)
- **SLSA Framework**: [https://slsa.dev/](https://slsa.dev/)
- **Sigstore / Cosign Documentation**: [https://docs.sigstore.dev/](https://docs.sigstore.dev/)
- **CNCF Cloud Native Security Whitepaper**: [https://tag-security.cncf.io/](https://tag-security.cncf.io/)
- **Vendor Security Advisories & CVE Feeds**: [`docs/18-vendor-security-advisories-and-cve-tracking.md`](18-vendor-security-advisories-and-cve-tracking.md)
- **Vendor Security Fix Policies & SLAs**: [`docs/19-vendor-security-fix-policies-and-slas.md`](19-vendor-security-fix-policies-and-slas.md)
- **Daily Vulnerability Monitoring & Automation**: [`docs/20-daily-vulnerability-monitoring-and-automation.md`](20-daily-vulnerability-monitoring-and-automation.md)
- **Operate, Recover & Respond**: [`docs/22-operate-recover-and-respond.md`](22-operate-recover-and-respond.md)
- **Ransomware Protection & Recovery**: [`docs/23-ransomware-protection-and-recovery.md`](23-ransomware-protection-and-recovery.md)
- **CISA #StopRansomware Guide**: [https://www.cisa.gov/stopransomware/ransomware-guide](https://www.cisa.gov/stopransomware/ransomware-guide)
- **NIST IR 8374 Rev. 1 (Ransomware Risk Management)**: [https://csrc.nist.gov/pubs/ir/8374/r1/final](https://csrc.nist.gov/pubs/ir/8374/r1/final)
- **NIST SP 800-61 Incident Response & SP 800-34 Contingency Planning**: [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final) · [https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final)
- **Kubernetes etcd disaster recovery**: [https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster)
- **Velero backup & restore**: [https://velero.io/docs/](https://velero.io/docs/)
- **Offensive Validation & AI Pentesting Tools**: [OpenHack](https://github.com/openhackai/OpenHack) · [ARTEX](https://github.com/BaaRai/ARTEX) · [Nuclei](https://github.com/projectdiscovery/nuclei) · [OWASP ZAP](https://www.zaproxy.org/docs/) · [Stratus Red Team](https://stratus-red-team.cloud/) · [Peirates](https://github.com/inguardians/peirates) · [NVIDIA `garak`](https://github.com/NVIDIA/garak) · [Microsoft `PyRIT`](https://github.com/Azure/PyRIT)

### Global Certifications & Privacy Regulations
- **FedRAMP Official Portal & FedRAMP 20x**: [https://www.fedramp.gov/](https://www.fedramp.gov/) · [https://www.fedramp.gov/20x/](https://www.fedramp.gov/20x/)
- **Common Criteria Portal (CCRA & NIAP)**: [https://www.commoncriteriaportal.org/](https://www.commoncriteriaportal.org/) & [https://www.niap-ccevs.org/](https://www.niap-ccevs.org/)
- **EU GDPR Official Text**: [https://gdpr-info.eu/](https://gdpr-info.eu/)
- **OECD CRS (Common Reporting Standard) Portal**: [https://www.oecd.org/en/topics/sub-issues/automatic-exchange-of-information.html](https://www.oecd.org/en/topics/sub-issues/automatic-exchange-of-information.html)
- **PCI Security Standards Council**: [https://www.pcisecuritystandards.org/](https://www.pcisecuritystandards.org/)
- **EU DORA & Cyber Resilience Act (CRA)**: [https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)

### AI / ML, LLM & Agentic Security
- **NIST AI Risk Management Framework (AI 100-1 & AI 600-1)**: [https://www.nist.gov/itl/ai-risk-management-framework](https://www.nist.gov/itl/ai-risk-management-framework)
- **MITRE ATLAS (Adversarial AI Threat Matrix)**: [https://atlas.mitre.org/](https://atlas.mitre.org/)
- **OWASP Top 10 for LLM Applications & Agentic AI**: [https://genai.owasp.org/](https://genai.owasp.org/)
- **CISA / NCSC Guidelines for Secure AI System Development**: [https://www.cisa.gov/resources-tools/resources/guidelines-secure-ai-system-development](https://www.cisa.gov/resources-tools/resources/guidelines-secure-ai-system-development)
- **EU AI Act Explorer**: [https://artificialintelligenceact.eu/](https://artificialintelligenceact.eu/)
- **CSA AI Safety Initiative (AICM & MAESTRO)**: [https://cloudsecurityalliance.org/research/working-groups/ai-safety](https://cloudsecurityalliance.org/research/working-groups/ai-safety)

---

## 2. High-Signal Engineering Blogs & Technical Guides

- **CNCF Blog — Security Tag**: [https://www.cncf.io/blog/](https://www.cncf.io/blog/) — Deep dives on Kyverno, Falco, Cilium, SPIFFE/SPIRE, Kubescape, and Sigstore.
- **Chainguard Academy / Blog**: [https://edu.chainguard.dev/](https://edu.chainguard.dev/) — Excellent deep technical articles on FIPS containers, Go FIPS, SLSA, SBOMs, distroless images, and CVE triage.
- **Red Hat Security & OpenShift FIPS Blog**: [https://www.redhat.com/en/blog/channel/security](https://www.redhat.com/en/blog/channel/security) — Real-world RHEL 9 FIPS, OpenSSL 3, SELinux, and OpenSCAP STIG guidance.
- **Canonical / Ubuntu Security Blog**: [https://canonical.com/blog/tag/security](https://canonical.com/blog/tag/security) — Official engineering posts on Ubuntu Pro FIPS 140-3, Canonical USG, AppArmor, and CIS/DISA STIG hardening.
- **Cloudflare Post-Quantum Cryptography Blog**: [https://blog.cloudflare.com/tag/post-quantum/](https://blog.cloudflare.com/tag/post-quantum/) — Production deployment lessons for Hybrid PQ TLS 1.3 (`X25519MLKEM768`), MTU fragmentation, and PQC adoption metrics.
- **Isovalent (Cilium / Tetragon) Blog**: [https://isovalent.com/blog/](https://isovalent.com/blog/) — Best technical explanations of eBPF networking, IPSec FIPS encryption, SPIRE mTLS, and Tetragon runtime enforcement.
- **Sysdig / Falco Security Blog**: [https://sysdig.com/blog/](https://sysdig.com/blog/) — Real-world container attack analysis mapped to MITRE ATT&CK and Falco detection rules.
- **Defense Unicorns Blog**: [https://www.defenseunicorns.com/blog](https://www.defenseunicorns.com/blog) — Practical DoD IL4–IL6, air-gapped Kubernetes (Zarf), cATO, and OSCAL (Lula) engineering.
- **Filippo Valsorda's Blog (Go Cryptography Maintainer)**: [https://words.filippo.io/](https://words.filippo.io/) — Authoritative deep dives into Go 1.24 native FIPS 140-3 (`GOFIPS140`) and post-quantum TLS (ML-KEM).

---

## 3. Recommended Talks, Videos & Channels

Search these official YouTube channels and conference tracks for up-to-date video sessions:
- **CNCF YouTube Channel (KubeCon + CloudNativeCon & CloudNativeSecurityCon tracks)**: [https://www.youtube.com/@cncf](https://www.youtube.com/@cncf)
  - Recommended topics to search: *"Kubernetes FIPS 140-3"*, *"Zero Trust SPIFFE SPIRE Cilium"*, *"Securing AI/LLM Workloads on Kubernetes"*, *"ValidatingAdmissionPolicy CEL vs Kyverno"*, *"Tetragon eBPF Runtime Enforcement"*, *"SLSA & Sigstore Cosign"*.
- **Isovalent YouTube Channel (Cilium, Hubble & Tetragon)**: [https://www.youtube.com/@isovalent](https://www.youtube.com/@isovalent) — Visual deep dives into eBPF NetworkPolicies, IPSec encryption, Hubble, and Tetragon.
- **Red Hat YouTube Channel**: [https://www.youtube.com/@RedHat](https://www.youtube.com/@RedHat) — RHEL 9 FIPS, OpenSCAP, SELinux, and OpenShift Compliance Operator demos.
- **Canonical Ubuntu YouTube Channel**: [https://www.youtube.com/@Ubuntu](https://www.youtube.com/@Ubuntu) — Ubuntu Pro, FIPS 140-3, and Canonical USG (`usg`) hardening sessions.
- **NIST Official YouTube Channel**: [https://www.youtube.com/@NIST](https://www.youtube.com/@NIST) — Official briefings on FIPS 140-3, Post-Quantum Cryptography (FIPS 203/204/205), Zero Trust, and NIST AI RMF.
- **MITRE SAF & OpenSCAP Workshops**: [https://saf.mitre.org/](https://saf.mitre.org/) — Practical walkthroughs of generating STIG checklists (`.ckl`), Heimdall dashboards, and automated OSCAL compliance.

---

## 4. Books & Hands-On Interactive Playgrounds

### Books
- *Kubernetes Security and Observability* — Brendan Creane & Amit Gupta (O'Reilly)
- *Container Security* — Liz Rice (O'Reilly) — Still the gold standard for Linux namespaces, cgroups, capabilities, seccomp, and rootless containers.
- *Hacking Kubernetes* — Andrew Martin & Michael Hausenblas (O'Reilly) — Threat-driven view of every Kubernetes layer.
- *Zero Trust Networks* — Razi Rais, Christina Morillo, Evan Gilman & Doug Barth (O'Reilly)

### Interactive Playgrounds & Learning Labs
- **Kubernetes Goat** (by Madhu Akula): [https://github.com/madhuakula/kubernetes-goat](https://github.com/madhuakula/kubernetes-goat) — Intentionally vulnerable K8s playground to practice real attack & defense safely.
- **Killercoda — Kubernetes Security (CKS) Scenarios**: [https://killercoda.com/areas/kubernetes](https://killercoda.com/areas/kubernetes) — Free browser-based hands-on labs for kube-bench, Falco, AppArmor, Audit Policy, NetworkPolicies, and etcd encryption.
- **Isovalent Interactive Labs**: [https://isovalent.com/labs/](https://isovalent.com/labs/) — Free browser labs for Cilium NetworkPolicies, IPSec encryption, Hubble, and Tetragon.
- **OWASP Gandalf / Prompt Injection Playgrounds** (Lakera): [https://gandalf.lakera.ai/](https://gandalf.lakera.ai/) — Hands-on understanding of LLM prompt injection & guardrails (`OWASP LLM01`).
- **CNCF CKS (Certified Kubernetes Security Specialist) Curriculum**: [https://github.com/cncf/curriculum](https://github.com/cncf/curriculum) — Great structured syllabus for platform security engineers.
