#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-}"
if [[ -z "${TARGET}" ]]; then
  echo "Usage: $0 <container-image-ref> [cosign-public-key-path]"
  echo "Example: $0 alpine:3.21"
  exit 2
fi
COSIGN_PUB="${2:-}"

OUT_DIR=".lab-tmp/supply-chain"
mkdir -p "${OUT_DIR}"
SAFE_NAME="$(echo "${TARGET}" | tr '/:@' '___')"

echo "================================================================"
echo " Supply Chain Inspector (Syft SBOM + Trivy CVE + Cosign Verify)"
echo " Target: ${TARGET}"
echo "================================================================"

echo ""
echo "--- 1. Generate SPDX & CycloneDX SBOMs (Syft) ---"
if command -v syft >/dev/null 2>&1; then
  syft "${TARGET}" -o spdx-json="${OUT_DIR}/${SAFE_NAME}.spdx.json" >/dev/null
  syft "${TARGET}" -o cyclonedx-json="${OUT_DIR}/${SAFE_NAME}.cdx.json" >/dev/null
  echo "  [OK] Generated ${OUT_DIR}/${SAFE_NAME}.spdx.json"
  echo "  [OK] Generated ${OUT_DIR}/${SAFE_NAME}.cdx.json"
else
  echo "  [SKIP] syft not installed"
fi

echo ""
echo "--- 2. Vulnerability & Secret Scan (Trivy) ---"
if command -v trivy >/dev/null 2>&1; then
  trivy image --severity HIGH,CRITICAL --scanners vuln,secret,misconfig "${TARGET}" || true
else
  echo "  [SKIP] trivy not installed"
fi

echo ""
echo "--- 3. Cryptographic Signature Verification (Cosign) ---"
if command -v cosign >/dev/null 2>&1; then
  if [[ -n "${COSIGN_PUB}" ]]; then
    cosign verify --key "${COSIGN_PUB}" "${TARGET}"
  else
    echo "  [INFO] No public key provided. Pass a cosign .pub key as arg 2, or verify keyless with:"
    echo "         cosign verify --certificate-identity-regexp='.*' --certificate-oidc-issuer-regexp='.*' ${TARGET}"
  fi
else
  echo "  [SKIP] cosign not installed"
fi
