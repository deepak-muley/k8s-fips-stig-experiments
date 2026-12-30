#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

WORK_DIR=".lab-tmp/lab05-supply-chain"
IMAGE_TAG="k8s-sec-lab/fips-inspector:hardened"
mkdir -p "${WORK_DIR}"

echo "================================================================"
echo " Lab 05: Hardened Distroless Build + Syft SBOM + Trivy + Cosign"
echo "================================================================"

echo ""
echo "--- 1. Build Hardened Distroless Non-Root Go 1.24 FIPS Image ---"
docker build -f labs/05-supply-chain-sbom-cosign/Dockerfile.hardened -t "${IMAGE_TAG}" .

echo ""
echo "--- 2. Run Container to Prove Strict GODEBUG=fips140=only Enforcement ---"
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges "${IMAGE_TAG}" runtime

echo ""
echo "--- 3. Generate SPDX & CycloneDX SBOMs with Syft ---"
syft "docker:${IMAGE_TAG}" -o "spdx-json=${WORK_DIR}/sbom.spdx.json" >/dev/null
syft "docker:${IMAGE_TAG}" -o "cyclonedx-json=${WORK_DIR}/sbom.cdx.json" >/dev/null
echo "  [OK] ${WORK_DIR}/sbom.spdx.json ($(wc -c < "${WORK_DIR}/sbom.spdx.json" | tr -d ' ') bytes)"
echo "  [OK] ${WORK_DIR}/sbom.cdx.json ($(wc -c < "${WORK_DIR}/sbom.cdx.json" | tr -d ' ') bytes)"

echo ""
echo "--- 4. Scan Image with Trivy (HIGH & CRITICAL CVEs) ---"
trivy image --severity HIGH,CRITICAL "${IMAGE_TAG}"

echo ""
echo "--- 5. Sign & Verify SBOM Artifact with Local Ephemeral Cosign Keypair ---"
if [[ ! -f "${WORK_DIR}/cosign.key" ]]; then
  COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix "${WORK_DIR}/cosign"
fi
COSIGN_PASSWORD="" cosign sign-blob --yes \
  --key "${WORK_DIR}/cosign.key" \
  --output-signature "${WORK_DIR}/sbom.spdx.json.sig" \
  "${WORK_DIR}/sbom.spdx.json"

cosign verify-blob \
  --key "${WORK_DIR}/cosign.pub" \
  --signature "${WORK_DIR}/sbom.spdx.json.sig" \
  "${WORK_DIR}/sbom.spdx.json"

echo ""
echo "================================================================"
echo " [PASS] Supply chain pipeline verified end-to-end!"
echo " For OCI registries, push and sign by immutable digest:"
echo "   cosign sign --key cosign.key registry.example.com/app@sha256:<digest>"
echo "================================================================"
