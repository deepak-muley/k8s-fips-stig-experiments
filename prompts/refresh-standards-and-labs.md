# Reusable Maintenance Prompt: Keep `k8s-fips-stig-experiments` Up To Date

Copy and paste the prompt below into Cursor (or your preferred AI coding assistant) inside this repository **quarterly**, before a major Kubernetes upgrade, or prior to a customer/federal compliance audit.

---

## Copy-Paste Maintenance Prompt

```text
You are maintaining the public repository `k8s-fips-stig-experiments` (a Kubernetes & AI platform security standards knowledge base, verification toolkit, runnable labs, enterprise blueprints, and Medium blog collection).

Today's date is <INSERT TODAY'S DATE>. Please perform a thorough freshness and accuracy audit of the entire repository and update everything that has changed since the last refresh.

### 1. Research Latest Versions & Regulatory Milestones (Use Web Search / Official Sources)
Verify current versions, deprecations, and enforcement dates for:
- **Cryptography**:
  - NIST FIPS 140-3 CMVP status & FIPS 140-2 sunset status
  - Go native FIPS 140-3 (`GOFIPS140`, `crypto/fips140`, `GODEBUG=fips140=only`, latest validated Go crypto module version) vs `GOEXPERIMENT=boringcrypto`
  - OpenSSL 3.x FIPS module versions
  - NSA CNSA 2.0 post-quantum algorithm transition milestones (ML-KEM, ML-DSA, LMS/XMSS)
- **Kubernetes & Hardening Benchmarks**:
  - Latest supported Kubernetes minor versions (N to N-2), deprecated/removed API server or kubelet flags, PSA / ValidatingAdmissionPolicy / KMS v2 / User Namespaces status
  - Latest **DISA Kubernetes STIG** revision (V2Rx / V3Rx), **RHEL 9 / RHEL 10 STIG**, and **Ubuntu 22.04 / 24.04 STIG**
  - Latest **CIS Kubernetes Benchmark** version and **NSA/CISA Kubernetes Hardening Guide** updates
  - Latest **MITRE ATT&CK for Containers** and **OWASP Kubernetes Top 10** updates
- **Global Certifications & Regulations**:
  - **FedRAMP** (20x / Rev 5 / OSCAL updates), **GovRAMP**, **DoD IL2–IL6 / CMMC 2.0**
  - **GDPR**, **OECD CRS / CARF (Crypto-Asset Reporting Framework)**, **PCI-DSS v4.x**, **ISO/IEC 27001/42001**, **SOC 2**, **HIPAA**, **Common Criteria / NIAP**
  - **EU DORA**, **EU Cyber Resilience Act (CRA)**, **EU NIS2**, **EU AI Act** enforcement milestones
- **AI / ML, LLM & Agentic Security**:
  - **NIST AI RMF (AI 100-1, AI 600-1)**, **NIST SP 800-218A**, **ISO/IEC 42001**
  - **MITRE ATLAS**, **OWASP Top 10 for LLM Applications**, **OWASP Agentic AI / MCP Security**
  - **CSA AICM / MAESTRO**, Sigstore `model-signing`, ML-BOM (CycloneDX / SPDX 3.0 AI), Confidential GPU / K8s AI tooling
- **Kubernetes Vendors & Distributions**:
  - Latest releases, FIPS 140-3 certificates, STIG coverage, default vs opt-in vs paid vs preview security features, deprecations, and FedRAMP/DoD IL scope for EKS, AKS, GKE, GDC air-gapped, OpenShift, RKE2, UDS Core, NKP, and VKS
  - Moved or new security advisory pages, CVE feeds, and public incident histories for the same platforms, plus changes to their CVE fix policies and SLAs
- **Essential Security Tools**:
  - Check for major changes, deprecations, or new de-facto tools across `trivy`, `kubescape`, `kube-bench`, `syft`, `cosign`, Kyverno, Cilium, Falco, Tetragon, OpenSCAP, Lula, Zarf, `modelscan`, and `garak`, and the monitoring tools Trivy Operator, Grype, OSV-Scanner, Dependency-Track, DefectDojo, and Renovate.

### 2. Update Repository Files Consistently
Review and update (only where facts, versions, flags, or links actually changed):
- `CHECKLIST.md` & `README.md`
- All guides under `docs/00-*.md` through `docs/23-*.md` (especially `docs/12-references-and-learning-resources.md`, `docs/13-k8s-distros-and-cloud-fips-matrix.md`, `docs/17-vendor-pros-cons-and-secure-platform-path.md`, `docs/18-vendor-security-advisories-and-cve-tracking.md`, `docs/19-vendor-security-fix-policies-and-slas.md`, `docs/20-daily-vulnerability-monitoring-and-automation.md`, `docs/21-tier-by-tier-platform-playbook.md`, `docs/22-operate-recover-and-respond.md`, `docs/23-ransomware-protection-and-recovery.md`, and `docs/14-post-quantum-cryptography-pqc.md` for PQC/CNSA 2.0/OpenSSL 3.5+ updates)
- `tools/fips-inspector/` (Go version in `go.mod`, FIPS module version, approved TLS 1.2/1.3 cipher checks) and `tools/scripts/*.sh`
- `labs/01-*` through `labs/08-*` (base image tags, Kubernetes API versions, Kind/kubeadm flags, Falco/Tetragon policies, AI manifests, `Dockerfile` versions)
- `.github/workflows/ci.yml` (Action versions, Go version, Trivy/Gitleaks gates)
- `blueprints/` (`rhel9-fips-stig.sh`, `ubuntu-pro-fips-stig.sh`, `containerd-hardened-config.toml`, `kubeadm-stig-fips-config.yaml`, `kubeadm-control-plane-hardened.yaml`)
- `blog/` (keep the Medium posts aligned with any major new standards, certifications, or tool shifts)

### 3. Verify Everything Locally Before Finishing
Run:
1. `make verify` (compiles standard + FIPS `fips-inspector`, runs Go unit tests, runs `GODEBUG=fips140=only` live enforcement test, syntax-checks all bash scripts, and runs `trivy config` against insecure vs remediated manifests)
2. Verify all internal relative Markdown links resolve to existing files.

### 4. Output a Crisp Changelog Summary
Summarize:
- What standards/versions changed and why
- Exact files modified
- Verification command results
- Any items requiring manual review (e.g., new official CMVP certificate numbers or newly released STIG XML profiles).
```

---

## Optional: Quick Focused Prompts

- **Only refresh AI Security**: *"Using the workflow in `prompts/refresh-standards-and-labs.md`, refresh ONLY AI/ML/LLM/Agentic security standards and tools across `docs/11-ai-ml-security-standards-and-k8s.md`, `CHECKLIST.md`, `docs/08-certifications-and-regulations.md`, and `docs/10-essential-tools-toolkit.md`."*
- **Add a new hands-on lab**: *"Add a new runnable lab `labs/07-<topic>/` following the exact style and `Makefile` integration of `labs/01`–`labs/06`, and link it in `README.md` and `CHECKLIST.md`."*
