# Lab 06: MITRE ATT&CK for Kubernetes Scenarios (Safe Static Analysis Lab)

This lab contrasts **intentionally vulnerable manifests** (representing common real-world MITRE ATT&CK Kubernetes attack vectors) against their **hardened remediated equivalents**.

Everything runs safely via **static analysis (`trivy config` & `kubescape scan`)** — no host compromise or privileged pods are executed!

---

## Scenarios Covered

| File | MITRE ATT&CK Technique | Vulnerability | Remediation |
| :--- | :--- | :--- | :--- |
| `01-host-escape.yaml` | `T1611` Escape to Host | `privileged: true`, `hostPID: true`, `hostPath: /`, root UID | Non-root UID `10001`, drop `ALL` caps, `readOnlyRootFilesystem`, `emptyDir`, `seccompProfile: RuntimeDefault` |
| `02-rbac-wildcard.yaml` | `T1078` Valid Accounts / `T1098` Persistence | `ClusterRole` with `verbs: ["*"]`, `resources: ["*"]`, `secrets` & `pods/exec` | Namespace-scoped `Role` granting read-only `get`/`list` strictly on `configmaps` |
| `03-credential-access.yaml` | `T1552.007` Container API / Credential Access | Automounted ServiceAccount token + hardcoded secret in env var + `:latest` image | `automountServiceAccountToken: false`, `secretKeyRef`, pinned image digest, resource limits |

---

## Run Static Verification Locally

```bash
# 1. Scan insecure manifests (EXPECT: multiple HIGH / CRITICAL findings)
trivy config --severity HIGH,CRITICAL labs/06-mitre-attack-scenarios/manifests/insecure/
kubescape scan framework mitre labs/06-mitre-attack-scenarios/manifests/insecure/

# 2. Scan remediated manifests (EXPECT: 0 HIGH / CRITICAL findings!)
trivy config --severity HIGH,CRITICAL labs/06-mitre-attack-scenarios/manifests/remediated/
kubescape scan framework mitre labs/06-mitre-attack-scenarios/manifests/remediated/
```

---

## Official Public OSS Documentation & References
- **MITRE ATT&CK Containers Matrix**: [https://attack.mitre.org/matrices/enterprise/containers/](https://attack.mitre.org/matrices/enterprise/containers/)
- **Kubernetes RBAC Authorization**: [https://kubernetes.io/docs/reference/access-authn-authz/rbac/](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- **Kubernetes Configure a Security Context**: [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- **Trivy Misconfiguration Docs** & **Kubescape Docs**: [https://trivy.dev/](https://trivy.dev/) · [https://kubescape.io/docs/](https://kubescape.io/docs/)
