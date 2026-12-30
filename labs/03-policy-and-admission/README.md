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

---

## Official Public OSS Documentation & References
- **Kubernetes Pod Security Admission (PSA)**: [https://kubernetes.io/docs/concepts/security/pod-security-admission/](https://kubernetes.io/docs/concepts/security/pod-security-admission/) — How namespace labels (`enforce`, `audit`, `warn`) work in depth.
- **Kubernetes Pod Security Standards (`privileged`, `baseline`, `restricted`)**: [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/) — Exact fields enforced by each profile.
- **Kubernetes `ValidatingAdmissionPolicy` (Native CEL)**: [https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) — Writing GA CEL expressions without external webhooks.
- **Kubernetes Security Contexts**: [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) — `runAsNonRoot`, `readOnlyRootFilesystem`, capabilities, and `seccompProfile`.
- **Kyverno Policy Engine**: [https://kyverno.io/docs/](https://kyverno.io/docs/) · **Sigstore Cosign**: [https://docs.sigstore.dev/](https://docs.sigstore.dev/) · **Trivy**: [https://trivy.dev/](https://trivy.dev/)
