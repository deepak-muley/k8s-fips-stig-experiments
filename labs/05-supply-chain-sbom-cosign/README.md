# Lab 05: Software Supply Chain Security (Distroless + FIPS + Syft SBOM + Trivy + Cosign)

This lab walks through the complete **SLSA / NIST SSDF / EO 14028 / DoD Iron Bank / EU CRA** supply chain pipeline locally:
1. Build a hardened multi-stage **Distroless**, **non-root**, **Go 1.24 native FIPS (`GOFIPS140=v1.0.0`)** container image (`Dockerfile.hardened`).
2. Generate machine-readable **SPDX** and **CycloneDX** SBOMs (`syft`).
3. Scan the image for `HIGH`/`CRITICAL` CVEs and misconfigurations (`trivy`).
4. Generate an ephemeral **Cosign** keypair, cryptographically sign the SBOM artifact, and verify the signature offline (and show the exact OCI registry `cosign sign` workflow).

## Run the Lab
```bash
make lab-supply-chain
```

---

## Official Public OSS Documentation & References
- **Google Distroless Container Images**: [https://github.com/GoogleContainerTools/distroless](https://github.com/GoogleContainerTools/distroless)
- **Anchore Syft (SBOM Generation)**: [https://github.com/anchore/syft](https://github.com/anchore/syft)
- **Aqua Trivy (Vulnerability & Config Scanner)**: [https://trivy.dev/](https://trivy.dev/)
- **Sigstore Cosign (Container & Artifact Signing)**: [https://docs.sigstore.dev/](https://docs.sigstore.dev/)
- **SLSA Supply Chain Framework**: [https://slsa.dev/](https://slsa.dev/) · **Go Native FIPS 140-3**: [https://go.dev/doc/security/fips140](https://go.dev/doc/security/fips140)
