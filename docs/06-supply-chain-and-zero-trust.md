# Software Supply Chain Security & Zero Trust Architecture

High-security Kubernetes platforms protect **two things equally**:
1. **What enters the cluster** (Software Supply Chain: SLSA, NIST SSDF, SBOMs, CVE scanning, cryptographic signing, Iron Bank / air-gapped registries).
2. **How components trust each other inside the cluster** (Zero Trust Architecture: NIST SP 800-207, SPIFFE/SPIRE, mTLS, microsegmentation).

---

## Part A: Software Supply Chain Security

### 1. Core Supply Chain Standards
- **SLSA (Supply-chain Levels for Software Artifacts)**:
  - **SLSA Level 1**: Automated build produces provenance metadata.
  - **SLSA Level 2**: Hosted build service generates **signed provenance**.
  - **SLSA Level 3**: Isolated, hardened, non-falsifiable build platform (no build-time secret/environment tampering).
- **NIST SSDF (SP 800-218)** & **EO 14028**: Requires Secure SDLC practices, machine-readable **SBOMs** (**SPDX** or **CycloneDX**), **VEX** (Vulnerability Exploitability eXchange — proving whether a CVE in a dependency is actually reachable), and software producer attestation.
- **EU Cyber Resilience Act (CRA)**: Makes SBOMs, secure defaults, and 24-hour actively-exploited vulnerability disclosure legally mandatory for software products sold in the EU.
- **DoD Iron Bank (Platform One)**: Hardened container image repository enforcing minimal base layers, non-root execution, full SBOMs, zero unmitigated Critical/High CVEs, and documented justifications.

### 2. The End-to-End Supply Chain Pipeline

```mermaid
flowchart LR
    Code["Source Code (Signed Git Commits + Gitleaks)"] --> Build["Hermetic Multi-Stage Build (Distroless / UBI / Iron Bank)"]
    Build --> SBOM["Generate SBOM (Syft: SPDX / CycloneDX)"]
    SBOM --> Scan["Scan Image & IaC (Trivy / Grype + VEX)"]
    Scan --> Sign["Sign Image & Attest SBOM (Cosign / Notation)"]
    Sign --> Registry["Private / Air-Gapped Registry (Harbor / Zarf)"]
    Registry --> Admit["K8s Admission Verify (Kyverno / Gatekeeper + Cosign)"]
```

### 3. Essential Verification Commands
```bash
# 1. Generate SPDX & CycloneDX SBOMs
syft <image> -o spdx-json=sbom.spdx.json
syft <image> -o cyclonedx-json=sbom.cdx.json

# 2. Scan image for Critical/High fixable CVEs and secrets
trivy image --severity HIGH,CRITICAL --ignore-unfixed <image>

# 3. Scan Kubernetes manifests / Helm charts / Dockerfiles
trivy config --severity HIGH,CRITICAL ./manifests/

# 4. Sign and verify container images with Cosign
cosign sign --key cosign.key <registry/image@sha256:digest>
cosign verify --key cosign.pub <registry/image@sha256:digest>
```

Try the full local hands-on pipeline in [`labs/05-supply-chain-sbom-cosign/README.md`](../labs/05-supply-chain-sbom-cosign/README.md) (`make lab-supply-chain`).

---

## Part B: Zero Trust Architecture on Kubernetes (NIST SP 800-207)

Traditional perimeter security ("hard shell, soft inside") fails in Kubernetes where pods share nodes and networks. **NIST SP 800-207** mandates:
1. **No implicit trust based on IP address or network location.**
2. **Every workload has a strong, short-lived cryptographic identity.**
3. **Every connection is mutually authenticated (mTLS) and authorized per request (least privilege).**
4. **Continuous verification and telemetry.**

### Implementing the 4 Pillars of Zero Trust in Kubernetes

| Zero Trust Pillar | Kubernetes Implementation | Standard / Tool |
| :--- | :--- | :--- |
| **1. Cryptographic Workload Identity** | Issue short-lived X.509 SVIDs (e.g., `spiffe://cluster.local/ns/payments/sa/api`) instead of relying on static API keys or long-lived SA tokens | **SPIFFE / SPIRE**, Istio Citadel, Cilium SPIRE integration |
| **2. Encrypted Transport (mTLS & Node-to-Node)** | Enforce strict mTLS between all microservices (`PeerAuthentication: STRICT`) + FIPS IPSec between nodes | **Istio (FIPS build)**, **Linkerd**, **Cilium IPSec FIPS** |
| **3. L3/L4 + L7 Microsegmentation** | Default-deny `NetworkPolicy` everywhere + L7 authorization policies restricting exact HTTP methods/paths (e.g., only `POST /v1/charge` from `checkout` to `payments`) | **CiliumNetworkPolicy**, **Istio `AuthorizationPolicy`**, K8s `NetworkPolicy` |
| **4. Continuous Telemetry & Policy Enforcement** | Observe every L3/L4/L7 flow and syscall; automatically alert or kill unauthorized behavior | **Cilium Hubble**, **Falco**, **Tetragon**, **Kyverno** |

### Example: Istio Strict mTLS + L7 AuthorizationPolicy
```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default-strict-mtls
  namespace: payments
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-checkout-to-payments
  namespace: payments
spec:
  selector:
    matchLabels:
      app: payments-api
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/checkout/sa/checkout-svc"]
      to:
        - operation:
            methods: ["POST"]
            paths: ["/v1/charge"]
```

Try the NetworkPolicy Zero Trust lab in [`labs/04-network-zero-trust/README.md`](../labs/04-network-zero-trust/README.md).
