# `fips-inspector` CLI

A zero-dependency Go 1.24 utility to inspect:
1. **`runtime`**: Live Go 1.24+ FIPS 140-3 runtime status (`crypto/fips140.Enabled()`) and self-tests proving that approved algorithms (AES-256-GCM, SHA-256, ECDSA P-384) pass while non-FIPS algorithms (MD5, RC4) are blocked under `GODEBUG=fips140=only`.
2. **`binary <path>`**: Inspects any compiled Go binary (`kube-apiserver`, `etcd`, `containerd`, or your app) for `GOFIPS140`, `GOEXPERIMENT=boringcrypto`, build tags, and embedded FIPS symbols.
3. **`tls [--insecure] <host:port>`**: Connects to a TLS endpoint and grades TLS version, cipher suite, and certificate key strength against FIPS 140-3 / NIST SP 800-52 Rev 2 / DISA STIG.

## Build & Run

```bash
# Build both standard and Go 1.24 native FIPS binaries from repo root
make test-fips-runtime

# Probe a public or Kubernetes API server TLS endpoint
./bin/fips-inspector tls kubernetes.io:443
./bin/fips-inspector tls --insecure 127.0.0.1:6443
```
