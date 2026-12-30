# Lab 01: Hands-On FIPS 140-3 in Go 1.24, BoringCrypto & OpenSSL 3

This lab lets you **see FIPS enforcement with your own eyes** across the two crypto stacks that power 95% of Kubernetes and cloud-native workloads: **Go** and **OpenSSL 3**.

---

## Part 1: Go 1.24 Native FIPS 140-3 (Runs Locally on macOS or Linux — No Docker Needed!)

From the repository root:
```bash
make test-fips-runtime
```

What you will observe:
1. **Standard build (`./bin/fips-inspector runtime`)**: `crypto/fips140 enabled=false`. Both FIPS-approved (`SHA-256`, `AES-256-GCM`, `ECDSA P-384`) and non-FIPS (`MD5`, `RC4`) algorithms succeed.
2. **Go 1.24 Native FIPS (`GOFIPS140=v1.0.0`, `GODEBUG=fips140=on`)**: `crypto/fips140 enabled=true`. Approved algorithms route through Go's frozen FIPS 140-3 module.
3. **Strict FIPS Enforcement (`GODEBUG=fips140=only`)**: `SHA-256`, `AES-256-GCM`, and `ECDSA P-384` **PASS**, while `MD5` and `RC4` are **HARD-BLOCKED (panic/error)** at runtime!
4. **Binary Inspection (`./bin/fips-inspector binary <path>`)**: Clearly distinguishes the standard binary from the `GOFIPS140=v1.0.0` binary.

---

## Part 2: Go `GOEXPERIMENT=boringcrypto` & OpenSSL 3 FIPS (Docker Labs)

Run both Linux container experiments:
```bash
bash labs/01-fips-go-and-openssl/run-docker-labs.sh
```

### What Happens Inside:
1. **`Dockerfile.boringcrypto`**: Compiles `fips-inspector` on Linux with `CGO_ENABLED=1 GOEXPERIMENT=boringcrypto`, then inspects the ELF binary to prove `_Cfunc__goboringcrypto` / `GOEXPERIMENT=boringcrypto` is embedded (how RKE2 and many K8s FIPS distros build `kube-apiserver` and `etcd`).
2. **`openssl-fips-demo/Dockerfile`**: Installs and configures the OpenSSL 3 FIPS provider (`fips.so` + `fipsmodule.cnf`), then proves:
   - `openssl list -providers` shows `fips` active.
   - `echo hello | openssl md5` **FAILS** (disallowed by FIPS!).
   - `echo hello | openssl sha256` **SUCCEEDS** (FIPS-approved!).

---

## Official Public OSS Documentation & References
- **Go Native FIPS 140-3 Cryptography**: [https://go.dev/doc/security/fips140](https://go.dev/doc/security/fips140) · [Go Official Blog on FIPS 140-3](https://go.dev/blog/fips140)
- **Go Post-Quantum `crypto/mlkem` (FIPS 203)**: [https://pkg.go.dev/crypto/mlkem](https://pkg.go.dev/crypto/mlkem)
- **OpenSSL 3 FIPS Module Guide**: [https://docs.openssl.org/master/man7/fips_module/](https://docs.openssl.org/master/man7/fips_module/)
- **NIST CMVP (Validated FIPS Modules)**: [https://csrc.nist.gov/projects/cryptographic-module-validation-program](https://csrc.nist.gov/projects/cryptographic-module-validation-program)
