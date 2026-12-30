# FIPS 140-2 / FIPS 140-3 Deep Dive for Kubernetes

**FIPS (Federal Information Processing Standards) 140-2 / 140-3** is one of the most misunderstood — and most frequently misconfigured — requirements on Kubernetes platforms. Simply setting `--tls-cipher-suites` on `kube-apiserver` is **NOT** enough to be FIPS compliant.

---

## 1. What FIPS Actually Requires

FIPS compliance has **two distinct requirements**, and both must be true:

1. **Approved Algorithms & Key Sizes** (e.g., AES-128/256-GCM, SHA-256/384/512, RSA >= 2048-bit, ECDSA P-256/P-384, TLS 1.2/1.3). Disallowed algorithms include MD5 (for security), SHA-1 (for signing), RC4, 3DES, Blowfish, and ChaCha20-Poly1305.
2. **CMVP-Validated Cryptographic Module** — The code *executing* those algorithms must be a NIST **Cryptographic Module Validation Program (CMVP)** validated module running in **FIPS-approved mode** (with startup Power-On Self-Tests / POST).

> **Key Takeaway**: Standard upstream Go `crypto/*` (without `GOFIPS140` / `BoringCrypto`) implements AES-256-GCM correctly, **but it is NOT FIPS-validated** unless compiled with a FIPS-validated module and running in FIPS mode!

---

## 2. FIPS 140-2 vs FIPS 140-3

- **FIPS 140-2**: Legacy US/Canada standard. Existing certificates sunset in September 2026 (moved to Historical List).
- **FIPS 140-3**: Current standard aligned with **ISO/IEC 19790:2012** and **ISO/IEC 24759**. Stricter self-tests, explicit service indicators, tighter key zeroization, and mandatory SSP (Security Policy) adherence.
- **Security Levels (1–4)**: Software modules in Linux/Go/OpenSSL are typically validated at **Level 1** (software crypto boundary). Hardware Security Modules (HSMs) used for KMS/PKI roots are typically **Level 2 or Level 3** (physical tamper evidence/response).

---

## 3. Where FIPS Applies in a Kubernetes Stack

| Layer | Crypto Engine | How FIPS Is Enabled | How to Verify |
| :--- | :--- | :--- | :--- |
| **1. Linux Kernel** | Kernel Crypto API | Kernel boot param `fips=1` (`fips-mode-setup --enable` on RHEL 9; `pro enable fips-updates` on Ubuntu Pro) | `cat /proc/sys/crypto/fips_enabled` -> `1` |
| **2. OS Userspace / C/Python/Nginx** | **OpenSSL 3 FIPS Provider** (`fips.so`) | System crypto policy (`update-crypto-policies --set FIPS`) + `openssl.cnf` activating `fips` provider + `fipsmodule.cnf` | `openssl list -providers` shows `fips` active; `openssl md5` fails |
| **3. Container Runtime & K8s Binaries** (`containerd`, `kube-apiserver`, `etcd`, `kubelet`, `coredns`) | **Go Crypto** (`GOFIPS140` or `BoringCrypto` or Red Hat `go-toolset` OpenSSL backend) | Compile every Go binary with `GOFIPS140=v1.0.0` (Go 1.24+) or `GOEXPERIMENT=boringcrypto` (Linux cgo) or vendor FIPS builds (RKE2, EKS/AKS/GKE FIPS, OpenShift FIPS, NKP FIPS) | `./bin/fips-inspector binary <path>` or `go version -m <path>` |
| **4. TLS Endpoints** (API server, etcd, kubelet, Ingress) | Go / OpenSSL / Envoy BoringSSL-FIPS | `--tls-min-version=VersionTLS12` + FIPS-only `--tls-cipher-suites` | `./bin/fips-inspector tls <host>:<port>` |
| **5. CNI Node Encryption** | Kernel IPSec vs WireGuard | Use **IPSec (AES-GCM)** on FIPS kernel — **NOT** WireGuard (WireGuard uses ChaCha20-Poly1305 & BLAKE2s, which are NOT FIPS-approved!) | `ip xfrm state` / `cilium status` |
| **6. Service Mesh** (Istio / Envoy) | **Envoy BoringSSL-FIPS** | Use a FIPS-built Envoy/Istio distribution (upstream Istio requires FIPS build flags or commercial FIPS builds) | `envoy --version` (`boringssl-fips`) |
| **7. Application Workloads** | Go / OpenSSL / Java BCFIPS / .NET | Go `GOFIPS140` + `GODEBUG=fips140=only`; Python/Node linked to OpenSSL 3 FIPS; Java `-Dcom.redhat.fips=true` or BCFIPS | Language-specific self-test + TLS probe |

---

## 4. Go 1.24+ Native FIPS (`GOFIPS140`) vs `GOEXPERIMENT=boringcrypto`

Most of Kubernetes (`kube-apiserver`, `etcd`, `containerd`, `cilium`, `kyverno`, `coredns`) is written in **Go**. Historically, Go FIPS required CGo + BoringCrypto; starting in **Go 1.24**, Go introduced a **native pure-Go FIPS 140-3 cryptographic module**!

### Approach A: Go 1.24+ Native FIPS 140-3 (`GOFIPS140`)
- **Pure Go (no CGo required!)** — works cross-platform (Linux, macOS, ARM64, AMD64) and keeps static binaries simple.
- **Build-time**: `GOFIPS140=v1.0.0 go build ...` embeds the frozen FIPS 140-3 cryptographic module snapshot (`crypto/internal/fips140`).
- **Runtime modes via `GODEBUG`**:
  - `GODEBUG=fips140=off`: FIPS module disabled (default unless built with `GOFIPS140`).
  - `GODEBUG=fips140=on`: Uses the FIPS 140-3 module for approved algorithms; non-FIPS algorithms (like `crypto/md5`) still work unless restricted.
  - `GODEBUG=fips140=only`: **Strict enforcement** — any call to a non-FIPS algorithm (like `md5.New()`, `rc4.NewCipher()`, or non-FIPS TLS ciphers) **panics or returns an error**!
- **Programmatic check**: `crypto/fips140.Enabled()` returns `true` when active.
- **CMVP validation status note**: Always verify the current NIST CMVP certificate number for the exact Go Cryptographic Module version (`v1.0.0` etc.) before citing it in a federal SSP.

### Approach B: `GOEXPERIMENT=boringcrypto` (Linux + CGo)
- Links Go's `crypto/*` against Google's **BoringCrypto** (`goboringcrypto_linux_amd64.syso`, CGo required, Linux AMD64/ARM64 only).
- Widely used in Kubernetes 1.25–1.32 FIPS distributions (e.g., RKE2, Rancher, upstream k8s-fips builds).
- Note: Red Hat OpenShift uses a separate OpenSSL-backed Go fork (`golang-fips/go` / `go-toolset`) that delegates Go crypto calls to the host's CMVP-validated **RHEL OpenSSL 3 FIPS module**.

### How to Inspect Any Go Binary for FIPS
Run our built-in tool:
```bash
make test-fips-runtime
./bin/fips-inspector binary /path/to/kube-apiserver
```
Or manually with standard Go/Linux tools:
```bash
go version -m /path/to/binary | grep -E "GOFIPS140|GOEXPERIMENT|fips|boring"
go tool nm /path/to/binary | grep -E "_Cfunc__goboringcrypto|crypto/internal/fips140" | head -n 20
```

---

## 5. FIPS-Approved TLS Cipher Suites for Kubernetes

When configuring `kube-apiserver`, `kubelet`, `etcd`, and Ingress controllers:
- **Minimum TLS version**: `VersionTLS12` (TLS 1.3 is also approved; note that in TLS 1.3, Go automatically uses FIPS-approved AES-GCM suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` and drops `TLS_CHACHA20_POLY1305_SHA256` when in FIPS mode).
- **Recommended TLS 1.2 FIPS cipher suite list**:
  ```text
  TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  ```
- **Avoid**: `CBC` suites (Lucky13/padding oracle concerns, deprecated in NIST SP 800-52 Rev 2), `RSA` key exchange without `ECDHE` (no forward secrecy), `SHA1`, `RC4`, `3DES`, and `CHACHA20_POLY1305` (not FIPS-approved).

---

## 6. Critical Nuance: macOS / Docker Desktop vs Real Linux FIPS Hosts

When experimenting locally on macOS (or Windows Docker Desktop):
- **Containers share the host Linux kernel**. On macOS, Docker Desktop / Colima runs a lightweight Linux VM whose kernel is **not** booted with `fips=1`, so `/proc/sys/crypto/fips_enabled` will be `0` inside local containers.
- **What you CAN test locally on macOS**:
  1. **Go 1.24 native `GOFIPS140` + `GODEBUG=fips140=only`** (runs natively on macOS and Linux containers!).
  2. **Go `GOEXPERIMENT=boringcrypto`** builds & binary inspection inside Linux Docker containers.
  3. **OpenSSL 3 FIPS provider** enforcement inside Docker containers (using explicit `OPENSSL_CONF` with `fips = fips_sect` and `fipsmodule.cnf`).
  4. **Kubernetes TLS cipher suites, etcd encryption at rest, and `fips-inspector tls` probes** in a local hardened Kind cluster.
- **What requires a real FIPS Linux host (RHEL 9 / Ubuntu Pro FIPS)**:
  - Kernel-level FIPS mode (`/proc/sys/crypto/fips_enabled == 1`), kernel IPSec FIPS, and inheriting CMVP OS-level validation for OpenSSL/kernel crypto. See [`blueprints/os-hardening/`](../blueprints/os-hardening/).

---

## 7. Common FIPS Pitfalls in Production Kubernetes

1. **WireGuard CNI in a FIPS cluster**: WireGuard uses ChaCha20-Poly1305 and Curve25519 (not FIPS-approved). Use **Cilium/Calico IPSec** with AES-GCM instead.
2. **Third-party Helm charts / sidecars**: Even if your control plane is FIPS-validated, an upstream Prometheus, NGINX Ingress, or app container built without FIPS crypto breaks the accreditation boundary. Every component touching federal data in transit/at rest must use validated crypto.
3. **MD5 in non-cryptographic code paths**: Legacy tools using `md5` for ETag/caching or object hashing will crash under `GODEBUG=fips140=only` or OpenSSL FIPS unless refactored to SHA-256 or explicitly scoped outside the FIPS boundary.
4. **SSH & Bastion lockouts**: Enabling OS FIPS mode immediately breaks legacy SSH clients using `ssh-rsa` (SHA-1) or `ed25519` (note: Ed25519 was only recently added in FIPS 186-5; older RHEL 8/9 FIPS profiles require ECDSA P-256/P-384 or RSA-SHA2-256/512). Always test SSH keys before rebooting into FIPS mode!

---

## 8. Polyglot Application FIPS Quick Reference (Beyond Go & OpenSSL)

Kubernetes platforms rarely run Go alone. Here is how to enable and verify FIPS 140-3 across the most common application runtimes:

| Language / Runtime | How to Enable FIPS Mode | How to Verify It Is Active | Common Gotcha |
| :--- | :--- | :--- | :--- |
| **Go 1.24+** | Build with `GOFIPS140=v1.0.0`; run with `GODEBUG=fips140=only` (or `GOEXPERIMENT=boringcrypto` on Linux CGo) | `crypto/fips140.Enabled() == true`; `./bin/fips-inspector runtime` | Under `fips140=only`, `cipher.NewGCM` with arbitrary caller IVs is rejected — use Go 1.24's `cipher.NewGCMWithRandomNonce(block)`! |
| **Python 3.x** | Run on a FIPS-enabled Linux base (RHEL 9 UBI / Ubuntu Pro FIPS) dynamically linked to OpenSSL 3 FIPS (`OPENSSL_CONF`) | `python3 -c "import hashlib; hashlib.md5(b'x')"` raises `ValueError: [digital envelope routines] unsupported` | For non-cryptographic checksums (e.g., cache keys), pass `hashlib.md5(data, usedforsecurity=False)`. |
| **Java (JDK 17 / 21)** | On RHEL/UBI: OpenJDK auto-detects host FIPS (`-Dcom.redhat.fips=true`). Portable/vendor-neutral: configure **Bouncy Castle FIPS (`bc-fips` + `bctls-fips`)** as top JCA/JSSE provider in `java.security` | `java -XshowSettings:security:providers -version` shows `BCFIPS` or `SunPKCS11-NSS-FIPS` | Standard JKS keystores are not FIPS-compliant — migrate keystores to **BCFKS** or **PKCS12** with FIPS algorithms. |
| **Node.js (20 / 22 LTS)** | Run Node linked to OpenSSL 3 FIPS with `--force-fips` (or `NODE_OPTIONS=--force-fips`) | `node -p "require('crypto').getFips()"` returns `1` | Native npm C++ addons bundling static non-FIPS OpenSSL bypass Node's FIPS flag — audit native modules! |
| **.NET 8 / 9 (C#)** | On FIPS Linux hosts, .NET delegates crypto to the system OpenSSL 3 FIPS provider automatically | `MD5.Create()` throws `CryptographicException` when host OpenSSL FIPS mode is enforced | Avoid `MD5`/`SHA1`/`DES`/`RC2` in legacy serialization or token helpers. |

---

## Hands-On Lab

Try all three FIPS modes yourself right now in [`labs/01-fips-go-and-openssl/README.md`](../labs/01-fips-go-and-openssl/README.md) or run:
```bash
make test-fips-runtime
```
