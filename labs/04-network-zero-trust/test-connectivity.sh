#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "=== Applying Zero Trust Default-Deny & Least-Privilege NetworkPolicies ==="
kubectl apply -f "${REPO_ROOT}/labs/04-network-zero-trust/default-deny-all.yaml"
kubectl apply -f "${REPO_ROOT}/labs/04-network-zero-trust/allow-dns-and-app.yaml"

echo ""
echo "=== Active NetworkPolicies in zero-trust-demo ==="
kubectl -n zero-trust-demo get networkpolicies -o wide

echo ""
echo "[NOTE] Packet enforcement requires a NetworkPolicy-capable CNI (Cilium or Calico)."
echo "       Verify your CNI pods in kube-system:"
kubectl -n kube-system get pods -l 'k8s-app in (cilium,calico-node,kindnet)' --no-headers 2>/dev/null || true
