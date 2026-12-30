#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

echo "================================================================"
echo " Lab 01A: Go GOEXPERIMENT=boringcrypto Linux Container Build"
echo "================================================================"
docker build -f labs/01-fips-go-and-openssl/Dockerfile.boringcrypto -t k8s-sec-lab/go-boringcrypto:local .
docker run --rm k8s-sec-lab/go-boringcrypto:local

echo ""
echo "================================================================"
echo " Lab 01B: OpenSSL 3 FIPS Provider Enforcement (MD5 vs SHA-256)"
echo " (First build compiles OpenSSL 3 FIPS module — takes ~2-3 mins)"
echo "================================================================"
docker build -f labs/01-fips-go-and-openssl/Dockerfile.openssl-fips -t k8s-sec-lab/openssl-fips:local .
docker run --rm k8s-sec-lab/openssl-fips:local
