# Post-Quantum Cryptography (PQC) Compatibility & Migration Guide for Kubernetes

Building a future-proof Kubernetes platform requires planning for **Post-Quantum Cryptography (PQC)** *now* — not when a Cryptographically Relevant Quantum Computer (CRQC) arrives. Adversaries already execute **"Harvest Now, Decrypt Later" (HNDL)** attacks: capturing encrypted TLS traffic, backups, and secrets today to decrypt them years from now once quantum hardware matures.

---

## 1. Finalized NIST PQC Standards (What Replaces What)

Quantum computers break **asymmetric** cryptography (RSA, Diffie-Hellman, ECDH, ECDSA) via **Shor's algorithm**, while halving the effective security strength of **symmetric** ciphers and hashes via **Grover's algorithm**.

| Cryptographic Function | Classical (Quantum-Vulnerable or Weakened) | Post-Quantum Replacement Standard | Status & Notes |
| :--- | :--- | :--- | :--- |
| **Key Establishment / TLS Key Exchange** | RSA key transport, ECDHE (`P-256`, `P-384`, `X25519`) | **FIPS 203 — ML-KEM** (formerly CRYSTALS-Kyber): `ML-KEM-768` (NIST L3) & **`ML-KEM-1024`** (NIST L5 / CNSA 2.0) | Finalized Aug 2024. Deployed first in **hybrid TLS 1.3** (`X25519MLKEM768`, `SecP256r1MLKEM768`). Native in **Go 1.24+** (`crypto/mlkem`). |
| **Digital Signatures (PKI / X.509 / mTLS / Signing)** | RSA-2048/4096, ECDSA (`P-256`, `P-384`), Ed25519 | **FIPS 204 — ML-DSA** (formerly CRYSTALS-Dilithium): `ML-DSA-65` & **`ML-DSA-87`** (CNSA 2.0) | Finalized Aug 2024. Primary replacement for X.509 certificates, JWTs, and OCI signing. |
| **Stateless Hash-Based Signatures (Backup)** | RSA / ECDSA | **FIPS 205 — SLH-DSA** (formerly SPHINCS+) | Finalized Aug 2024. Conservative hash-only security assumption; larger signatures (~8–50 KB). |
| **Firmware & Software Code Signing** | RSA / ECDSA | **NIST SP 800-208 — LMS / XMSS** (stateful hash-based) | Earliest **NSA CNSA 2.0** mandate for firmware, bootloaders, and software release signing. |
| **Backup KEM Standard** | RSA / ECDH | **HQC** (selected by NIST 2025 as non-lattice backup to ML-KEM) | Standardization in progress as code-based hedge against lattice cryptanalysis. |
| **Symmetric Encryption (Data at Rest / TLS Bulk)** | AES-128 (weakened to ~64-bit quantum security) | **AES-256-GCM** | **Already quantum-resistant!** Upgrade all AES-128 keys (etcd, LUKS, TLS, KMS) to **AES-256** immediately. |
| **Cryptographic Hashing** | SHA-1 (broken), SHA-256 (acceptable for general, CNSA 2.0 prefers higher) | **SHA-384 / SHA-512 / SHA3-384 / SHA3-512** | **Already quantum-resistant!** Prefer SHA-384/SHA-512 for long-lived signatures and CNSA 2.0 compliance. |

---

## 2. Global Regulatory & Federal PQC Timelines (2025–2035)

| Mandate / Framework | Issuing Body | Key Deadlines & Requirements |
| :--- | :--- | :--- |
| **NSA CNSA 2.0** (National Security Systems) | US NSA | **Software/Firmware Signing**: Prefer LMS/XMSS now, exclusively by **2030**.<br>**Web Browsers, Servers & Cloud Services (TLS)**: Support ML-KEM-1024 / ML-DSA-87 by **2025–2026**, exclusively by **2033**.<br>**Traditional Networking & Infrastructure**: Support by **2026**, exclusively by **2030**.<br>**Full NSS Transition Complete**: **2033–2035**. |
| **NIST IR 8547** (Transition to PQC Standards) | US NIST | Deprecates 112-bit/128-bit classical asymmetric crypto (RSA-2048, ECDSA P-256) by **2030**; disallows classical-only asymmetric crypto by **2035**. |
| **US OMB M-23-02 & Quantum Computing Cybersecurity Preparedness Act** | White House / CISA / OMB | Mandates federal agencies to maintain an annual cryptographic inventory (**CBOM**) prioritizing High-Value Assets (HVAs) and requiring PQC-ready procurement clauses. |
| **EU Coordinated PQC Roadmap, BSI (Germany), ANSSI (France), UK NCSC** | EU / National Cyber Agencies | Mandates cryptographic inventories by **2026**, hybrid PQ TLS for critical infrastructure/sovereign clouds by **2028–2030**, and complete transition for high-assurance systems by **2030–2035**. |

---

## 3. Where PQC Applies Across Every Layer of a Kubernetes Platform

| K8s Layer | PQC Impact & What Must Change | Readiness & Action Today |
| :--- | :--- | :--- |
| **L0–L1: Hardware, Boot & Linux OS** | UEFI Secure Boot & firmware signing migrate to **LMS/XMSS**; disk encryption (LUKS) must use **AES-256-XTS**; **OpenSSL 3.5+** adds native ML-KEM & ML-DSA support (OpenSSL 3.0–3.4 via `oqsprovider`). | Upgrade LUKS/KMS disks to AES-256; track RHEL 10 / Ubuntu 24.04+ OpenSSL 3.5+ PQC packages; verify TPM 2.0/firmware PQC roadmaps with OEMs. |
| **L3–L4: Control Plane (`kube-apiserver`, `etcd`, `kubelet`)** | Because Kubernetes is written in **Go**, building K8s with **Go 1.24+** automatically brings native **Hybrid PQ TLS 1.3 (`X25519MLKEM768`)** key exchange! `etcd` encryption at rest should use **AES-256** (KMS v2). | Upgrade to Kubernetes versions compiled with **Go 1.24+**; verify `etcd` KMS v2 uses AES-256; plan PKI cert-size testing for ML-DSA X.509 certificates. |
| **L5: Ingress / Gateway, CNI & Service Mesh** | **Highest HNDL priority!** North-south Ingress/Gateway (Envoy, NGINX, HAProxy, Cloudflare/AWS ALB) and east-west mTLS (Istio/Envoy, Cilium) carry sensitive traffic exposed to interception. | Enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`)** on Ingress/Gateway & Envoy right now; use AES-256-GCM for Cilium/Calico IPSec. |
| **L5–L6: PKI & Workload Identity (`cert-manager`, Vault, SPIRE)** | Transitioning root/intermediate CAs and short-lived SVIDs from RSA/ECDSA to **ML-DSA** or composite certs. | Ensure PKI automation (`cert-manager` + Vault + SPIRE) can hot-rotate every cert cluster-wide in hours (**crypto-agility** is prerequisite #1!). |
| **L7: Supply Chain Signing (`cosign`, `notation`, Git)** | Container image, Helm chart, SBOM, and AI model signatures must transition to **ML-DSA** / **LMS/XMSS** so long-lived release signatures remain trustworthy. | Track Sigstore / Notary v2 ML-DSA support; avoid hardcoding RSA-only verification policies; pin immutable **SHA-384/SHA-512** digests where supported. |
| **L8: Applications & Databases** | App TLS clients/servers, JWT signing, field-level encryption (GDPR/CRS/HIPAA), and DB connections. | Compile Go apps on **Go 1.24+** (gets `X25519MLKEM768` + `crypto/mlkem` natively); use AES-256-GCM for app/DB encryption; avoid hardcoded algorithm assumptions. |

---

## 4. Critical Engineering Pitfalls & Compatibility Constraints

### A. Hybrid PQC + FIPS 140-3 Compatibility
During the 2025–2030 transition, **do not deploy pure unverified PQC alone** — use **Hybrid Key Exchange** (combining a classical ECDHE key share + an ML-KEM key share so security holds if *either* breaks).
- **Important FIPS Nuance**: `X25519MLKEM768` pairs `ML-KEM-768` with `X25519`. In strict FIPS 140-3 mode, verify whether your validated module approves `X25519MLKEM768` (allowed when the FIPS-approved ML-KEM component provides the validated security strength under NIST SP 800-56C/SP 800-227) or requires **`SecP256r1MLKEM768` / `SecP384r1MLKEM1024`** (pairing NIST P-256/P-384 with ML-KEM). Always test with `GODEBUG=fips140=only` and check your CMVP Security Policy!

### B. Packet Size, MTU & Buffer Impacts (Real Ops Gotcha!)
PQC keys and signatures are significantly larger than elliptic-curve keys:
- **ECDSA P-256**: Public key ~64 B, Signature ~64 B
- **ML-KEM-768**: Public key ~1,184 B, Ciphertext ~1,088 B (TLS `ClientHello` crosses 1 TCP packet -> ~1.5 KB!)
- **ML-DSA-65 / ML-DSA-87**: Public key ~1,952–2,592 B, Signature ~3,309–4,627 B!
- **Kubernetes Impact**:
  - Legacy middleboxes/firewalls that drop multi-packet TLS `ClientHello` messages can break `X25519MLKEM768` handshakes — **test Ingress/firewall paths before enabling cluster-wide!**
  - Larger ML-DSA X.509 cert chains increase Envoy/NGINX header buffer memory, SPIRE SVID sizes, and `etcd` Secret sizes (remember Kubernetes `etcd` max object size is 1.5 MiB).

---

## 5. Cryptographic Bill of Materials (CBOM) & Crypto-Agility

You cannot migrate what you cannot see. Before migrating to PQC:
1. **Generate a CBOM (CycloneDX 1.6 CBOM)**: Inventory every TLS endpoint, cipher suite, X.509 certificate algorithm, SSH key, KMS key, and crypto library across your clusters and container images (tools: **IBM CBOMkit**, **CycloneDX**, **OpenSSL/testssl.sh**, and our **`fips-inspector`**).
2. **Design for Crypto-Agility**:
   - Externalize TLS/cipher configs via Gateway API / Ingress / Service Mesh policies (never hardcode cipher suites inside app code).
   - Automate 100% of certificate issuance and rotation (`cert-manager` + Vault + SPIRE) so swapping key algorithms across 1,000 pods is a single declarative config change.

---

## 6. Phased PQC Readiness Roadmap for Your Kubernetes Platform

- **Now (2026 — Quick Wins & Zero-Regret Moves)**:
  - Upgrade all symmetric encryption at rest (`etcd` KMS v2, LUKS, PVs, backups, IPSec) to **AES-256** and hashes to **SHA-384/512**.
  - Build a **CBOM** of your clusters and apps; automate certificate rotation with `cert-manager` + SPIRE/Vault.
  - Enable **Hybrid PQ TLS 1.3 (`X25519MLKEM768`)** on external Ingress/Gateway and Go 1.24+ workloads; test middlebox/firewall compatibility.
- **Medium Term (2027–2029 — Hybrid Across the Platform)**:
  - Roll out **OpenSSL 3.5+ / FIPS-validated ML-KEM** across Linux OS images, Envoy/Istio FIPS mesh, and internal `kube-apiserver`/`etcd` TLS.
  - Pilot **ML-DSA** certificates in staging PKI (`cert-manager` / Vault) and measure TLS handshake latency, MTU, and `etcd` size impact.
  - Adopt PQC signing (`LMS/XMSS` or `ML-DSA`) for firmware, container images, and SBOMs.
- **Long Term (2030–2035 — Full CNSA 2.0 / NIST IR 8547 Compliance)**:
  - Sunset classical-only RSA-2048/ECDSA-256 across all control planes, service meshes, PKI roots, and supply-chain verifiers.

---

## 7. Hands-On Verification Right Now (`fips-inspector pqc`)

Test Go 1.24's native **FIPS 203 ML-KEM-768 & ML-KEM-1024** cryptography (even under strict `GODEBUG=fips140=only`!) and probe live TLS endpoints for **Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768`)** support:

```bash
# 1. Run local FIPS 203 ML-KEM-768 & ML-KEM-1024 self-tests + probe a live TLS endpoint for PQC
make test-pqc

# 2. Check whether your Ingress, API server, or any domain supports Hybrid PQ TLS 1.3
./bin/fips-inspector pqc cloudflare.com:443
./bin/fips-inspector pqc --insecure 127.0.0.1:6443
```

---

## 8. Primary Official Sources, Blogs & Evidence
- **NIST Standards**: [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography) · [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) · [NIST IR 8547 (Transition Timeline)](https://csrc.nist.gov/pubs/ir/8547/ipd)
- **National Security & CBOM**: [NSA CNSA 2.0 Post-Quantum Resources](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) · [OWASP CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/)
- **Implementation Docs & Blogs**: [Go `crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) · [Go Native FIPS 140-3](https://go.dev/doc/security/fips140) · [Cloudflare Post-Quantum Blog](https://blog.cloudflare.com/tag/post-quantum/) · [Filippo Valsorda's Crypto Blog](https://words.filippo.io/) · [NIST Official YouTube](https://www.youtube.com/@NIST)
