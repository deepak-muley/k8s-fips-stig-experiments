# Compliance Control Crosswalk

A practical reference showing how **one engineering control** simultaneously satisfies **DISA STIG**, **CIS Kubernetes Benchmark**, **NSA/CISA**, **NIST SP 800-53 Rev 5**, **MITRE ATT&CK / ATLAS**, and **Global Certifications & Regulations** (FedRAMP, GDPR, OECD CRS, PCI-DSS v4.0, ISO 27001/42001, SOC 2, EU AI Act).

---

## Core Platform Control Crosswalk

| Engineering Control | Layer | DISA K8s STIG (V2Rx) | CIS K8s Benchmark | NSA / CISA Guide | NIST SP 800-53 Rev 5 | MITRE ATT&CK / ATLAS Mitigated | Certifications & Regulations Satisfied |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **FIPS 140-3 Validated Crypto & TLS 1.2/1.3 Ciphers** | L1–L5, L8 | V-242378, V-242418, V-242442 | 1.2.29, 2.1, 4.2.13 | Encryption in Transit | SC-8, SC-12, SC-13 | T1040 (Network Sniffing), T1557 (AiTM) | FedRAMP, DoD IL4–6, FIPS CMVP, PCI-DSS Req 4, HIPAA, GDPR Art. 32, OECD CRS |
| **etcd Encryption at Rest (KMS v2 / AES)** | L3 | V-242415 | 1.2.30, 1.2.31 | Secret Protection | SC-28, SC-12 | T1552.007 (Credentials in Data Store) | FedRAMP, DoD IL4–6, PCI-DSS Req 3, HIPAA, GDPR Art. 32, ISO 27001 A.8.24, SOC 2 CC6.1 |
| **Disable API & Kubelet Anonymous Auth** | L3–L4 | V-242386, V-242391 | 1.2.1, 4.2.1 | Authentication | IA-2, AC-3 | T1190 (Exploit Public App), T1078 | FedRAMP, CIS, PCI-DSS Req 7/8, SOC 2 CC6.1, ISO 27001 A.8.5, OECD CRS |
| **Kubernetes Audit Logging + Off-Cluster SIEM** | L3, L9 | V-242402, V-242403 | 1.2.22–1.2.25, 3.2 | Audit Logging | AU-2, AU-3, AU-6, AU-9 | T1070 (Indicator Removal) | FedRAMP ConMon, PCI-DSS Req 10, HIPAA, SOC 2 CC7.2, GDPR Art. 33, DORA, OECD CRS |
| **Least-Privilege RBAC & No Wildcard Bindings** | L3, L8 | V-242414, V-242438 | 5.1.1–5.1.6 | Authorization / RBAC | AC-2, AC-6 | T1078, T1098 (Account Manipulation) | FedRAMP, SOC 2 CC6.3, ISO 27001 A.5.15, PCI-DSS Req 7, GDPR Art. 25, OECD CRS |
| **Pod Security Admission (`restricted`) & Non-Root** | L6, L8 | V-242414, V-242436 | 5.2.1–5.2.12 | Non-Root / Immutable Containers | CM-7, AC-6, SC-39 | T1611 (Escape to Host), T1610 (Deploy Container) | FedRAMP, DoD IL4–5, PCI-DSS Req 2, SOC 2 CC6.6, ISO 27001 A.8.9 |
| **Default-Deny `NetworkPolicy` & Microsegmentation** | L5 | V-242382 | 5.3.1, 5.3.2 | Network Separation | SC-7, AC-4 | T1021 (Lateral Movement), T1041 (Exfiltration) | NIST 800-207 Zero Trust, PCI-DSS Req 1 (CDE), HIPAA, GDPR Art. 32, DORA |
| **OS Hardening (RHEL/Ubuntu STIG, SELinux, `auditd`)** | L1 | RHEL-09 / UBTU-22 STIG | CIS Linux L1/L2 | Host Hardening | CM-6, SI-7, AU-12 | T1611 (Escape to Host), T1068 (Priv Esc) | DoD IL4–6, FedRAMP, Common Criteria (OS PP), PCI-DSS Req 2, ISO 27001 |
| **SBOM (`syft`), CVE Scanning (`trivy`) & Signing (`cosign`)** | L7 | Container SRG | 5.5.1 (Image Provenance) | Supply Chain Hardening | SR-3, SR-4, SA-11, SI-7 | T1195 (Supply Chain Compromise) | EO 14028, SLSA, NIST SSDF, Iron Bank, **EU CRA**, DORA, SOC 2 CC8.1 |
| **Runtime Threat Detection (Falco / Tetragon)** | L6, L9 | Container SRG | — (Defense-in-Depth) | Threat Detection | SI-4, IR-4 | All Runtime ATT&CK Tactics | FedRAMP, PCI-DSS Req 11.5, SOC 2 CC7.2, ISO 27001 A.8.16, DORA, NIS2 |
| **External Secrets & Dynamic Credentials (Vault/KMS)** | L8 | V-242415 | 5.4.1, 5.4.2 | Secret Management | IA-5, SC-12, SC-28 | T1552 (Unsecured Credentials) | FedRAMP, PCI-DSS Req 3/8, SOC 2 CC6.1, GDPR Art. 32, OECD CRS |
| **AI Model Signing, SafeTensors, ML-BOM & Agent Sandboxing** | L2, L7, L8 | DoD AI / CDAO Guidance | — | NSA/CISA AI Guidelines | NIST AI RMF, SP 800-218A | **MITRE ATLAS** (AML.T0010, T0051, T0020), OWASP LLM01–LLM10 | **ISO/IEC 42001**, **EU AI Act**, NIST AI 600-1, CSA AICM |

---

## How to Use This Crosswalk During Audits

1. **Map once, satisfy many**: Tag your Terraform/Cluster API/Kyverno/Helm configurations with **NIST SP 800-53 Rev 5** control IDs (e.g., `SC-13`, `AC-6`, `AU-2`, `SC-7`). Almost every global standard (FedRAMP, ISO 27001, SOC 2, PCI-DSS, HIPAA, BSI C5, IRAP) publishes an official mapping to NIST SP 800-53.
2. **Automate evidence per control**: Pair each row above with an automated verification command (see [`CHECKLIST.md`](../CHECKLIST.md)) so auditors receive timestamped, repeatable machine evidence instead of manual screenshots.
3. **Separate Platform vs Application Inheritance**: In federal SSPs (System Security Plans) and SOC 2/ISO audits, clearly document which controls are **Inherited** from the cloud/OS, **Provided** by the Kubernetes platform team (Layers 1–7, 9), and **Shared / Customer Responsibility** for application teams (Layer 8 & AI governance).
