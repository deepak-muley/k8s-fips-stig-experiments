#!/usr/bin/env bash
set -euo pipefail

echo "================================================================"
echo " Kubernetes Cluster Compliance Inspector (CIS / NSA / MITRE / STIG)"
echo "================================================================"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "[ERROR] kubectl not found in PATH."
  exit 1
fi

CTX="$(kubectl config current-context 2>/dev/null || true)"
if [[ -z "${CTX}" ]]; then
  echo "[ERROR] No active kubectl context found. Start a cluster first (e.g., make lab-kind-hardened)."
  exit 1
fi

echo "Active Context : ${CTX}"
kubectl version --short 2>/dev/null || kubectl version 2>/dev/null | head -n 4

echo ""
echo "--- 1. Live Cluster Quick Security Posture Checks ---"

echo "[Check] Namespaces with Pod Security Admission (PSA) enforce labels:"
PSA_COUNT="$(kubectl get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.labels.pod-security\.kubernetes\.io/enforce}{"\n"}{end}' | awk '$2 != ""' | wc -l | tr -d ' ')"
TOTAL_NS="$(kubectl get ns --no-headers | wc -l | tr -d ' ')"
echo "  Namespaces with PSA enforce label: ${PSA_COUNT}/${TOTAL_NS}"

echo "[Check] NetworkPolicy coverage across non-system namespaces:"
NP_COUNT="$(kubectl get networkpolicies --all-namespaces --no-headers 2>/dev/null | wc -l | tr -d ' ')"
echo "  Total NetworkPolicies defined: ${NP_COUNT}"

echo "[Check] ClusterRoleBindings granting cluster-admin:"
kubectl get clusterrolebindings -o jsonpath='{range .items[?(@.roleRef.name=="cluster-admin")]}{.metadata.name}{" -> "}{range .subjects[*]}{.kind}:{.name}{" "}{end}{"\n"}{end}' | sed 's/^/  /'

echo "[Check] kube-apiserver security flags (if static pod visible in kube-system):"
APISERVER_POD="$(kubectl -n kube-system get pods -l component=kube-apiserver -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
if [[ -n "${APISERVER_POD}" ]]; then
  ARGS="$(kubectl -n kube-system get pod "${APISERVER_POD}" -o jsonpath='{.spec.containers[0].command}' 2>/dev/null || true)"
  for flag in "--anonymous-auth=false" "--profiling=false" "--audit-policy-file" "--encryption-provider-config" "--tls-min-version" "--tls-cipher-suites"; do
    if echo "${ARGS}" | grep -q -- "${flag}"; then
      echo "  [PASS] Found ${flag}"
    else
      echo "  [WARN] Missing ${flag}"
    fi
  done
else
  echo "  [INFO] kube-apiserver static pod not visible (managed control plane such as EKS/AKS/GKE)."
fi

echo ""
echo "--- 2. Kubescape (NSA/CISA & MITRE ATT&CK) ---"
if command -v kubescape >/dev/null 2>&1; then
  echo "Running: kubescape scan framework nsa --severity-threshold high"
  kubescape scan framework nsa --severity-threshold high || true
  echo ""
  echo "Running: kubescape scan framework mitre --severity-threshold high"
  kubescape scan framework mitre --severity-threshold high || true
else
  echo "[SKIP] kubescape not installed."
fi

echo ""
echo "--- 3. kube-bench (CIS Kubernetes Benchmark) ---"
if [[ "${CTX}" == kind-* ]] && command -v docker >/dev/null 2>&1; then
  NODE_CONTAINER="${CTX#kind-}-control-plane"
  if docker ps --format '{{.Names}}' | grep -qx "${NODE_CONTAINER}"; then
    echo "[INFO] Detected local Kind cluster (${NODE_CONTAINER})."
    echo "       To run full CIS kube-bench inside the Kind node container:"
    echo "       docker run --rm --pid=host --network=host --volumes-from ${NODE_CONTAINER} aquasec/kube-bench:latest run --targets master,node,etcd,policies"
  fi
elif command -v kube-bench >/dev/null 2>&1; then
  echo "[INFO] kube-bench binary installed locally. On a Linux K8s node run:"
  echo "       sudo kube-bench run --targets master,node,etcd,policies"
fi

echo ""
echo "================================================================"
echo " Compliance scan complete."
echo "================================================================"
