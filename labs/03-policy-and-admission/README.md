# Lab 03: Pod Security Admission (PSA), Native CEL Policies & Kyverno

This lab demonstrates **three layers of Kubernetes Admission Control** mapped to **CIS 5.2**, **DISA K8s STIG**, **NSA/CISA**, and **MITRE ATT&CK (`T1611`)**:
1. **Built-in Pod Security Admission (`psa-restricted-namespace.yaml`)** — Zero external controllers required.
2. **Built-in CEL `ValidatingAdmissionPolicy` (`validating-admission-policy.yaml`)** — Native Kubernetes GA policy-as-code blocking `:latest` tags, `hostPath`, and missing resource limits.
3. **Kyverno ClusterPolicies (`kyverno-policies/`)** — Production reference policies including **Cosign image signature verification**.

---

## Try It Against a Cluster (e.g., `make lab-kind-hardened`)

```bash
# 1. Create the restricted namespace (PSA enforce/warn/audit = restricted)
kubectl apply -f labs/03-policy-and-admission/psa-restricted-namespace.yaml

# 2. Apply the native Kubernetes CEL ValidatingAdmissionPolicy
kubectl apply -f labs/03-policy-and-admission/validating-admission-policy.yaml

# 3. Try deploying an insecure pod (EXPECTED: REJECTED by PSA & CEL!)
kubectl apply -f labs/03-policy-and-admission/workloads/bad-pod.yaml

# 4. Deploy the hardened compliant pod (EXPECTED: ADMITTED!)
kubectl apply -f labs/03-policy-and-admission/workloads/good-pod.yaml
kubectl -n secure-apps get pods
```

## Static Verification (No Cluster Needed)
```bash
trivy config --severity HIGH,CRITICAL labs/03-policy-and-admission/workloads/bad-pod.yaml
trivy config --severity HIGH,CRITICAL labs/03-policy-and-admission/workloads/good-pod.yaml
```
