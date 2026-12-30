# Curated Public References, Docs, Blogs, Videos & Playgrounds

A hand-picked directory of the best **official portals, engineering guides, talks, and hands-on playgrounds** to go deeper on every topic covered in this repository.

---

## 1. Official Standards & Government Portals

### Cryptography & FIPS
- **NIST CMVP (Cryptographic Module Validation Program)**: [https://csrc.nist.gov/projects/cryptographic-module-validation-program](https://csrc.nist.gov/projects/cryptographic-module-validation-program) — Search active FIPS 140-3 validated modules and Security Policies.
- **Go Native FIPS 140-3 Cryptography Docs**: [https://go.dev/doc/security/fips140](https://go.dev/doc/security/fips140) — Official guide to `GOFIPS140`, `GODEBUG=fips140=only`, and Go 1.24+ FIPS architecture.
- **OpenSSL 3 FIPS Module Guide**: [https://docs.openssl.org/master/man7/fips_module/](https://docs.openssl.org/master/man7/fips_module/) — Official OpenSSL 3 FIPS provider configuration & self-tests.
- **NSA CNSA 2.0 Advisory**: [https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) — Post-quantum algorithm transition timelines.
- **NIST SP 800-52 Rev 2 (TLS Guidelines)**: [https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)

### Kubernetes & OS Hardening (DISA STIG, CIS, NSA/CISA, NIST)
- **DISA Cyber Exchange (STIG Library)**: [https://public.cyber.mil/stigs/](https://public.cyber.mil/stigs/) — Official Kubernetes STIG, RHEL 9 STIG, Ubuntu STIG, and Container Platform SRG downloads.
- **CIS Benchmarks Portal**: [https://www.cisecurity.org/cis-benchmarks](https://www.cisecurity.org/cis-benchmarks) — Official CIS Kubernetes, Linux, and Docker/containerd Benchmarks.
- **NSA & CISA Kubernetes Hardening Guide**: [https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
- **Kubernetes Official Security Documentation**: [https://kubernetes.io/docs/concepts/security/](https://kubernetes.io/docs/concepts/security/) — Pod Security Standards, KMS v2, Audit Policy, ValidatingAdmissionPolicy, Security Checklist.
- **NIST SP 800-53 Rev 5**: [https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- **NIST SP 800-190 (Container Security)**: [https://csrc.nist.gov/publications/detail/sp/800-190/final](https://csrc.nist.gov/publications/detail/sp/800-190/final)
- **NIST SP 800-207 (Zero Trust Architecture)**: [https://csrc.nist.gov/publications/detail/sp/800-207/final](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- **DoD Iron Bank (Registry1)**: [https://ironbank.dso.mil/](https://ironbank.dso.mil/) — Hardened DoD container images & build standards.

### Threat Frameworks & Supply Chain
- **MITRE ATT&CK Containers Matrix**: [https://attack.mitre.org/matrices/enterprise/containers/](https://attack.mitre.org/matrices/enterprise/containers/)
- **OWASP Kubernetes Security Cheat Sheet & Top 10**: [https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) and [https://owasp.org/www-project-kubernetes-top-ten/](https://owasp.org/www-project-kubernetes-top-ten/)
- **SLSA Framework**: [https://slsa.dev/](https://slsa.dev/)
- **Sigstore / Cosign Documentation**: [https://docs.sigstore.dev/](https://docs.sigstore.dev/)
- **CNCF Cloud Native Security Whitepaper**: [https://tag-security.cncf.io/](https://tag-security.cncf.io/)

### Global Certifications & Privacy Regulations
- **FedRAMP Official Portal**: [https://www.fedramp.gov/](https://www.fedramp.gov/)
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
- **Isovalent (Cilium / Tetragon) Blog**: [https://isovalent.com/blog/](https://isovalent.com/blog/) — Best technical explanations of eBPF networking, IPSec FIPS encryption, SPIRE mTLS, and Tetragon runtime enforcement.
- **Sysdig / Falco Security Blog**: [https://sysdig.com/blog/](https://sysdig.com/blog/) — Real-world container attack analysis mapped to MITRE ATT&CK and Falco detection rules.
- **Defense Unicorns Blog**: [https://www.defenseunicorns.com/blog](https://www.defenseunicorns.com/blog) — Practical DoD IL4–IL6, air-gapped Kubernetes (Zarf), cATO, and OSCAL (Lula) engineering.
- **Filippo Valsorda's Blog (Go Cryptography Maintainer)**: [https://words.filippo.io/](https://words.filippo.io/) — Authoritative deep dives into Go 1.24 native FIPS 140-3 (`GOFIPS140`) and post-quantum TLS (ML-KEM).

---

## 3. Recommended Talks, Videos & Channels

Search these official YouTube channels and conference tracks for up-to-date video sessions:
- **CNCF YouTube Channel (KubeCon + CloudNativeCon & CloudNativeSecurityCon tracks)**: [https://www.youtube.com/@cncf](https://www.youtube.com/@cncf)
  - Recommended topics to search: *"Kubernetes FIPS 140-3"*, *"Zero Trust SPIFFE SPIRE Cilium"*, *"Securing AI/LLM Workloads on Kubernetes"*, *"ValidatingAdmissionPolicy CEL vs Kyverno"*, *"Tetragon eBPF Runtime Enforcement"*, *"SLSA & Sigstore Cosign"*.
- **Black Hat / DEF CON Cloud Village Talks**: Practical offensive Kubernetes attack demos (RBAC escalation, container escapes, AI/MCP agent exploitation) that explain *why* hardening controls matter.
- **MITRE SAF & OpenSCAP Workshops** (YouTube): Practical walkthroughs of generating STIG checklists (`.ckl`), Heimdall dashboards, and automated OSCAL compliance.
- **Isovalent eBPF & Cilium Labs (YouTube)**: Visual deep dives into eBPF NetworkPolicies, Hubble, and Tetragon.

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
