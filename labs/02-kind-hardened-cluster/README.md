# Lab 02: Baseline vs Hardened Kind Cluster (DISA STIG / CIS / NSA / FIPS TLS)

This lab lets you spin up a **hardened local Kubernetes cluster** with `kind` implementing real DISA STIG, CIS Benchmark, and NSA/CISA control-plane and kubelet settings — then verify the difference using `kubescape`, `kube-bench`, and `fips-inspector tls`.

---

## What `kind-hardened.yaml` Enables

| Control | Standard Reference | Configuration Applied |
| :--- | :--- | :--- |
| Disable anonymous auth | CIS 1.2.1 / STIG V-242386 | `--anonymous-auth=false` on API server & kubelet |
| Disable profiling | CIS 1.2.18 / STIG V-242393 | `--profiling=false` on API server, controller-manager, scheduler |
| FIPS TLS 1.2/1.3 cipher suites | CIS 1.2.29 / STIG V-242378 / NIST 800-52 | `--tls-min-version=VersionTLS12` + FIPS ECDHE AES-GCM suites |
| `etcd` Secrets Encryption at Rest | CIS 1.2.30 / STIG V-242415 | `--encryption-provider-config=/etc/kubernetes/enc/encryption-config.yaml` (`aescbc`) |
| Kubernetes Audit Logging | CIS 1.2.22–25 / STIG V-242402 | `--audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml` + log rotation |
| Localhost Controller/Scheduler Bind | CIS 1.3.7 / 1.4.2 | `--bind-address=127.0.0.1` |
| Kubelet Hardening | CIS 4.2.x / STIG V-242391 | Webhook authz, `readOnlyPort: 0`, TLS 1.2 + FIPS ciphers |

> **Security Note**: `encryption-config.yaml` uses a static demo key strictly for local Kind learning. In production, ALWAYS use **Kubernetes KMS v2** backed by an HSM / Cloud KMS / Vault.

---

## Step-by-Step Instructions

### 1. Create the Hardened Kind Cluster (run from repo root)
```bash
make lab-kind-hardened
```

### 2. Run Our Compliance Inspector Against It
```bash
make scan-cluster
```

### 3. Probe the API Server TLS Endpoint with `fips-inspector`
```bash
API_PORT="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' | sed 's|https://||')"
./bin/fips-inspector tls --insecure "${API_PORT}"
```

### 4. Verify `etcd` Encryption at Rest
Create a secret and inspect the raw value stored in etcd (you will see the `k8s:enc:aescbc:v1:key1:` prefix instead of plaintext!):
```bash
kubectl create secret generic fips-lab-secret --from-literal=api-key=super-secret-value
docker exec k8s-sec-hardened-control-plane sh -c \
  'ETCDCTL_API=3 etcdctl \
    --cacert=/etc/kubernetes/pki/etcd/ca.crt \
    --cert=/etc/kubernetes/pki/etcd/server.crt \
    --key=/etc/kubernetes/pki/etcd/server.key \
    get /registry/secrets/default/fips-lab-secret | hexdump -C | head -n 6'
```

### 5. Inspect Live Kubernetes Audit Logs
```bash
docker exec k8s-sec-hardened-control-plane tail -n 5 /var/log/kubernetes/audit/audit.log
```

### 6. Optional: Compare Against Baseline Cluster
```bash
make lab-kind-baseline
make scan-cluster
```

### 7. Clean Up
```bash
make lab-kind-delete
```

---

## Official Public OSS Documentation & References
- **Kubernetes Encrypting Confidential Data at Rest (`etcd`)**: [https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- **Kubernetes KMS v2 Provider**: [https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
- **Kubernetes Auditing (`AuditPolicy`)**: [https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- **Kind Cluster Configuration**: [https://kind.sigs.k8s.io/docs/user/configuration/](https://kind.sigs.k8s.io/docs/user/configuration/)
- **Aqua `kube-bench` (CIS Kubernetes)** & **Kubescape (NSA/CISA & MITRE)**: [https://github.com/aquasecurity/kube-bench](https://github.com/aquasecurity/kube-bench) · [https://kubescape.io/docs/](https://kubescape.io/docs/)
