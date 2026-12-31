# Kubernetes Vendor Security Fix Policies & Remediation SLAs

> **Last reviewed: December 30, 2026.** Based on public documentation. Negotiated contracts and customer-only policies can differ. To find the release that fixes a specific CVE, see [`docs/18-vendor-security-advisories-and-cve-tracking.md`](18-vendor-security-advisories-and-cve-tracking.md).

---

## 1. Short Answers

**Do all vendors provide fixes based on CVSS scores?** No. Vendors generally prioritize by severity, and most use CVSS somewhere, but few follow the raw NVD score. Vendors commonly rescore a CVE for their own product, use their own qualitative rating, and give extra priority to actively exploited flaws. **CVSS 7.0** is the most common dividing line for which fixes get backported.

**What is the general SLA?** There is no industry-wide SLA, and most Kubernetes vendors publish no fixed number of days. Where targets exist, they are usually goals or "reasonable efforts" commitments.

| Severity | Typical expectation | Evidence |
| :--- | :--- | :--- |
| Known exploited | 1–14 days | CISA BOD 26-04 (3 or 14 days); Defense Unicorns paid service (1–2 days) |
| Critical | About 7–30 days, often an emergency release | Red Hat 2025 average 12 days; Defense Unicorns 7 days; legacy FedRAMP 30 days |
| High / Important | About 14–30 days, or the next patch release | Red Hat 2025 average 24 days; Defense Unicorns 14 days; AKS and legacy FedRAMP 30 days |
| Medium / Moderate | About 60–90 days, or a later release | Red Hat 2025 average 79 days; legacy FedRAMP 90 days |
| Low | About 180 days, best effort, or no fix | Legacy FedRAMP 180 days; Red Hat 2025 average 204 days |

These ranges are a synthesis of the sources below. The long-standing benchmark is the legacy FedRAMP rule of **30 / 90 / 180 days** for high, moderate, and low risk. US federal rules adopted in 2026 are much faster for exposed, exploitable flaws (see section 4).

---

## 2. Comparison Across Vendors

| Platform | How severity is decided | Published fix timeline | Commitment type |
| :--- | :--- | :--- | :--- |
| **AWS EKS** | No EKS-specific scheme found. Amazon Linux uses its own CVSS assessment. | None found for EKS | — |
| **Azure AKS** | Kubernetes-style qualitative scale, adjusted for AKS | Weekly patching; no container image CVE with a vendor fix older than 30 days | Goal, referencing FedRAMP RA-5(d) |
| **Google GKE** | Kubernetes-style qualitative scale, adjusted for GKE | FedRAMP RA-5(d) timeframes | Goal |
| **GDC air-gapped** | CVSS assessment during incident handling | Refers to SLOs without publishing numbers | Internal SLO |
| **Red Hat OpenShift** | Red Hat four-level rating, plus a CVSS 7.0 threshold for Moderate | None. Publishes historical averages. | Policy on which CVEs are fixed |
| **RKE2 / SUSE** | SUSE-adjusted CVSS and likelihood of impact | None. No ETAs for dependency CVEs. | Prioritization guidance |
| **Rancher Government Solutions** | Defers to SUSE sources | None found | Support terms |
| **UDS Core** | CVSS v3, CISA KEV, and optionally FedRAMP risk ratings | 7–14 days to patch after an upstream fix (1 day for KEV with an enhanced tier) | Paid add-on, reasonable efforts |
| **Nutanix NKP** | CVSS, adjusted in Nutanix's vulnerability database | 45-day target for severe vulnerabilities (unconfirmed) | Target |
| **VMware VKS** | CVSS bands plus a qualitative rating that can differ | None. Critical fixes come first. | Policy and internal SLOs |
| **Upstream Kubernetes** | CVSS 3.1 with discretion for the fix lead | None. Out-of-band releases for Critical and High. | Community process |

---

## 3. Policies by Vendor

### AWS EKS

- No public EKS-specific remediation timeline or severity scheme was found.
- AWS patches the control plane and builds patched AMIs. You deploy them to managed and self-managed nodes ([shared responsibility](https://docs.aws.amazon.com/eks/latest/best-practices/reliability.html)). [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/automode.html) replaces nodes automatically and caps node lifetime at 21 days. That cap limits rollout time only after a patched AMI exists.
- [Amazon Linux](https://alas.aws.amazon.com/faqs.html) computes its own CVSS scores and prioritizes by severity, then by user impact, testing needs, and complexity.
- For [AL2023 kernels](https://docs.aws.amazon.com/linux/al2023/ug/kernel-lifecycle.html), CVEs at CVSS 7.0 or above and known exploited vulnerabilities are backported to all supported kernels. Lower-severity CVEs arrive through upstream rebases and are marked "No fix planned" if still unresolved after 60 days.
- [Support window](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html): 14 months standard plus 12 months extended.

### Azure AKS

- [AKS classifies](https://learn.microsoft.com/en-us/azure/aks/concepts-vulnerability-management) vulnerabilities on a qualitative Critical/High/Medium/Low scale that accounts for AKS configuration and hardening, so ratings can differ from other sources.
- CVEs with a vendor fix are patched weekly. On an up-to-date node image, you should have no container image CVE whose vendor fix is over 30 days old. CVEs without an upstream fix wait.
- Microsoft Support takes reports only for CVEs with a vendor fix older than 30 days, after you update the node image ([support policy](https://learn.microsoft.com/en-us/azure/aks/support-policies)).
- The policy cites FedRAMP RA-5(d) for timelines.
- [Support window](https://learn.microsoft.com/en-us/azure/aks/long-term-support): one year, plus one optional year of long-term support.

### Google GKE

- [GKE uses](https://docs.cloud.google.com/kubernetes-engine/docs/resources/security-patching) the same style of qualitative scale as AKS. Since May 7, 2026, most Linux kernel container breakouts are rated Medium. GKE has also rated Critical containerd CVEs as High because exploiting them requires permission to create Pods.
- GKE's goal is to release patches within the FedRAMP RA-5(d) timeframes. Security bulletins cover High and Critical issues.
- Google recommends upgrading at least monthly. Control planes [must be patched at least every 90 days](https://docs.cloud.google.com/kubernetes-engine/versioning), and accelerated patch auto-upgrades skip the soak time in a release channel.
- Support window: about 14 months, up to 24 months on the Extended channel.

### Google Distributed Cloud air-gapped

- [Security operations](https://docs.cloud.google.com/distributed-cloud/hosted/docs/latest/gdcag/security-operations) scan before release and continuously on site. An incident commander coordinates CVSS assessment and patch delivery.
- The [support policy](https://docs.cloud.google.com/distributed-cloud/hosted/docs/latest/gdcag/resources/support-deprecation) says patches follow "applicable service level objectives" but gives no numbers.
- Operators must apply a new minor version within 60 days (120 with grace) and patches as soon as possible. Google can require a migration when a critical flaw cannot be patched in an older version.
- Support window: one year per minor version.

### Red Hat OpenShift

- [Red Hat's own rating](https://access.redhat.com/security/updates/classification) (Critical, Important, Moderate, Low) drives priority. A CVSS score is published alongside it.
- The [OpenShift life cycle policy](https://access.redhat.com/support/policy/updates/openshift) covers Critical and Important CVEs, plus Moderate CVEs with CVSS 7.0 or higher. Under Red Hat's [general policy](https://access.redhat.com/sites/hub/files/2026-11/An%20Open%20Approach%20to%20Vulnerability%20Management%20v1.7.pdf), other Low and Moderate issues are normally out of scope unless there is a known exploit or a legal requirement.
- There is no fixed deadline. The [2025 risk report](https://www.redhat.com/rhdc/managed-files/rh-product-security-risk-report-2025-detail-3885851pr-202604-en.pdf) gives average time from disclosure to the *first* fix across all Red Hat products: Critical 12 days (only three CVEs), Important 24, Moderate 79, Low 204. Fixes for every product take longer.
- Support window for OpenShift 5: 24 months per minor version, extendable to 60 months on designated releases. OpenShift 4 follows the older terms.

### RKE2 / SUSE

- SUSE [recalculates CVSS](https://github.com/rancher/scans) for its products and [prioritizes](https://support.scc.suse.com/s/kb/SUSE-Rancher-s-CVE-Triage-Workflow-for-Software-Dependencies) issues most likely to affect them directly.
- SUSE [gives no ETA](https://support.scc.suse.com/s/kb/How-to-Inquire-About-CVEs-in-SUSE-Rancher-Prime-Product) for dependency CVEs in its scan portal. It prioritizes Critical and High, handles Medium and Low at lower priority, and only evaluates inquiries about the latest patch.
- The [Rancher Prime response targets](https://www.suse.com/support/rancher-prime/), such as one hour for Severity 1, measure how fast support replies.
- [Support window](https://www.suse.com/lifecycle/): recent RKE2 lines get about 12 months of maintenance and reach end of life around 18 months.

### Rancher Government Solutions

- No CVE fix timeline was found. The [support terms](https://ranchergovernment.com/support-and-maintenance-terms-of-service) say that fixes for escalated bugs go into an upcoming maintenance release or a backport, and that an SLA cannot be guaranteed for escalations.
- After end of maintenance, only security updates RGS deems critical are provided. Long-term support can add up to three years for selected products.

### Defense Unicorns UDS Core

- The open-source project [releases every two weeks](https://docs.defenseunicorns.com/core/main/concepts/platform/versioning-and-releases/) and cuts patch releases for urgent security issues, with no stated deadline.
- Customers who buy Vulnerability Remediation Support Services get these timeframes under the [terms effective December 15, 2026](https://defenseunicorns.com/legal/product-terms-and-conditions/):

| Category | First response | Time to mitigate (default) | Time to patch |
| :--- | :--- | :--- | :--- |
| CISA KEV | 1 hour | 2 days | 1 day (requires an enhanced KEV tier) |
| Critical (9.0–10.0) | 4 hours | 4 days | 7 days |
| High (7.0–8.9) | 24 hours | 16 days | 14 days |
| Medium / Low (below 7.0) | 48 hours | 48 days | 14 days |

- The patch clock starts when the upstream supplier makes a patched image available. Mitigation can instead follow the FedRAMP Class C matrix if the customer supplies that assessment.
- Exclusions include custom backports, vulnerabilities without a CVE, and patches that would void a FIPS validation.
- Under the [lifecycle policy](https://defenseunicorns.com/legal/software-lifecycle-and-end-of-life-eol-policy/), only the current minor gets all severities. The previous two minors get CVSS 7.0 and above.

### Nutanix NKP

- Nutanix's vulnerability database rates severity with an [adjusted CVSS score](https://portal.nutanix.com/page/solutions/BP-2206-NC2-Security-and-Compliance:patching-and-updates.html). The company policy is KB 4110 on the Support Portal, and customers [ask support](https://portal.nutanix.com/page/security/security-contact) about patch timelines.
- A [third-party copy of the NKP 2.18 release notes](https://skills.mahdtech.com/skills/engineering/nutanix-kubernetes-platform/resources/manual/release-notes/) describes daily scanning and a **45-day target** for a mitigation or patch for severe vulnerabilities. It also says fixes are prioritized for the next minor release. Confirm this in the official notes.
- [Support window](https://www.nutanix.com/support-services/support-policies-and-faqs): the current and previous two release families.

### VMware vSphere Kubernetes Service

- The [response policy](https://www.broadcom.com/support/vmware-services/security-response) maps ratings to CVSS bands and notes that the rating does not depend only on CVSS. VMware looks for workarounds for Critical issues.
- A [Broadcom KB article](https://knowledge.broadcom.com/external/article/314084/vmc-on-aws-thirdparty-security-scanning.html) summarizes the policy: Critical fixes start immediately and ship in the shortest reasonable time, Important fixes come in the next maintenance or update release, and Moderate and Low fixes come in the next planned release.
- VKr patches follow [internal SLOs](https://blogs.vmware.com/cloud-foundation/2025/07/24/unlocking-new-possibilities-extend-vmware-cloud-foundation-with-enhanced-vsphere-kubernetes-service-add-ons/), and Broadcom says critical and high fixes are often expedited within days.
- [Support window](https://www.vmware.com/products/cloud-infrastructure/vsphere-kubernetes-service): 24 months per minor from VKr 1.33.

### Upstream Kubernetes (DIY)

- The [security release process](https://github.com/kubernetes/committee-security-response/blob/main/security-release-process.md) is guided by CVSS 3.1, and the fix lead has the final say. Its timelines are suggestions.
- Critical and High fixes typically get an out-of-band release. Medium and Low fixes go into the next [monthly patch release](https://kubernetes.io/releases/patch-releases/).
- Vendors on the private distributors list normally get at least 7 days' notice before public disclosure.
- Each minor version is supported for about 14 months. On a self-built cluster, your team owns the SLA for every component.

---

## 4. Regulatory Benchmarks

These rules bind the organization operating the system. They are often stricter than what a software vendor promises.

| Framework | Basis | Timeframes |
| :--- | :--- | :--- |
| [Legacy FedRAMP RA-5(d)](https://github.com/FedRAMP/community/discussions/134) | Risk level | High 30 days, moderate 90, low 180, from discovery. A KEV due date takes precedence. |
| [FedRAMP VDR (2026)](https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/) | Potential agency impact (PAIN), likely exploitability, internet reachability | From 12 hours to 192 days. For the highest impact, 12 hours to 4 days when exploitable and internet-reachable. |
| [CISA BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) | Public exposure, KEV status, automatability, technical impact | 3, 14, or 60 days, or fix on the next system upgrade |
| [PCI DSS 6.3.3](https://docs.aws.amazon.com/prescriptive-guidance/latest/aws-security-reference-architecture-pci-data-security-standard-dss/vulnerability-and-patch-management.html) | Organization's risk ranking | Critical patches within one month of release |

FedRAMP's VDR rules took effect on December 7, 2026, with a grace period that ends March 7, 2027. The AKS and GKE pages still cite RA-5(d). The VDR timeframes are "SHOULD" expectations and can be met by mitigating a flaw to a lower impact level. For the highest impact level (PAIN-5):

| FedRAMP class | Likely exploitable, internet-reachable | Likely exploitable, internal | Not likely exploitable |
| :--- | :--- | :--- | :--- |
| A and B | 4 days | 8 days | 32 days |
| C | 2 days | 4 days | 16 days |
| D | 12 hours | 1 day | 8 days |

BOD 26-04, issued June 10, 2026, replaced BOD 19-02 and BOD 22-01 for US federal civilian agencies. KEV entries get 3 or 14 days. A publicly exposed flaw that is automatable and gives total control also gets 3 days, even when it is not in KEV.

---

## 5. Applying This to Your Platform

### Reading a vendor commitment

- **Clock start:** disclosure, discovery, customer notice, or availability of an upstream fix.
- **Clock stop:** a workaround, the first released fix, or a fix for your version.
- **Strength:** a contractual SLA with remedies, a target, or reasonable efforts.
- **Whose score:** NVD's or the vendor's adjusted rating.
- **Scope:** which components, release lines, and lifecycle phases are covered.
- **Support response versus fix time:** an hourly support SLA is not a patch deadline.

### A reasonable internal baseline

This is a suggested starting point for teams without a mandated framework. Follow your regulator where one applies.

| Priority | Criteria | Target |
| :--- | :--- | :--- |
| Emergency | In KEV, or exposed and easily exploitable with full compromise | Mitigate within 3 days; patch within 14 |
| Critical | CVSS 9.0+ | 15 days |
| High | CVSS 7.0–8.9 | 30 days |
| Medium | CVSS 4.0–6.9 | 90 days |
| Low | Below 4.0 | 180 days or the next routine upgrade |

Your exposure is the vendor's time to ship a fix **plus** your time to deploy it. To keep the total inside these targets:

1. Stay on a supported minor version and automate routine patching weekly or monthly.
2. Prepare mitigations you control, such as admission policies, network policies, and disabling features, for when no fix exists.
3. Use vendor VEX data to dismiss false positives, and record time-limited exceptions for the rest.
4. Measure actual vendor performance by comparing disclosure dates with fix dates for a sample of CVEs.

To automate detection and tracking against these targets, see [`docs/20-daily-vulnerability-monitoring-and-automation.md`](20-daily-vulnerability-monitoring-and-automation.md).
