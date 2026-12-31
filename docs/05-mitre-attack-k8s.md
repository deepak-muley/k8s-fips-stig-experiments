# MITRE ATT&CK for Containers & Kubernetes

**MITRE ATT&CK** models how real attackers compromise Kubernetes clusters. Unlike static compliance checklists, mapping your controls to ATT&CK tactics reveals **attack chains** — how an initial misconfiguration turns into cluster-admin takeover.

---

## 1. The Kubernetes Kill Chain (Tactic by Tactic)

| ATT&CK Tactic | Common K8s Techniques | Real-World Misconfiguration | Preventive Control | Detection Control |
| :--- | :--- | :--- | :--- | :--- |
| **Initial Access** | `T1190` Exploit Public-Facing App, `T1078` Valid Accounts, Exposed Kube API / Dashboard | Public `6443` API server, anonymous auth enabled, vulnerable web container, exposed Kubelet `10250` | Private API endpoint, `--anonymous-auth=false`, `trivy` CVE gating, WAF/Ingress TLS | API audit logs (`401`/`403` spikes), Ingress logs |
| **Execution** | `T1609` Container Administration Command (`kubectl exec`), `T1610` Deploy Container | Over-broad `pods/exec` RBAC, attackers deploying rogue crypto-miner/backdoor pods | RBAC least privilege (deny `pods/exec` in prod), Kyverno image signature verification | Audit log `pods/exec` alerts; Falco rule `Terminal shell in container` |
| **Persistence** | `T1098` Account Manipulation, `T1053.007` Container Orchestration Job (CronJob), Backdoor DaemonSet, Malicious MutatingWebhook | Allowing non-admins to create `MutatingWebhookConfiguration`, `ClusterRoleBinding`, or `CronJob` | Restrict webhook/RBAC/DaemonSet creation to GitOps controller only | Audit logs on `ValidatingWebhook`/`MutatingWebhook` & `ClusterRoleBinding` creation |
| **Privilege Escalation** | `T1611` Escape to Host, Privileged Container, `hostPath` Mount, `CAP_SYS_ADMIN` / `hostPID` | Pod with `privileged: true` or mounting `/` or `/var/run/docker.sock` / `/run/containerd/containerd.sock` | **Pod Security Admission (`enforce: restricted`)**, CEL `ValidatingAdmissionPolicy`, User Namespaces, gVisor/Kata | Falco/Tetragon container escape & mount syscall alerts; `kubescape` |
| **Defense Evasion** | `T1070` Indicator Removal (delete audit/pod logs), `T1036` Masquerading (pod named `kube-proxy` in app namespace) | Local-only audit logs, writable root filesystem, permissive `kube-system` RBAC | Off-cluster tamper-evident SIEM shipping, `readOnlyRootFilesystem: true`, restrict `kube-system` | SIEM heartbeat alerting; AIDE file integrity monitoring |
| **Credential Access** | `T1552.007` Container API / ServiceAccount Token, Cloud Metadata (`169.254.169.254`), Unencrypted `etcd` Secrets | `automountServiceAccountToken: true` on all pods, unrestricted egress to cloud IMDS, `secrets` readable via RBAC | `automountServiceAccountToken: false`, block IMDS via `NetworkPolicy` + IMDSv2, `etcd` KMS v2 encryption, short-lived projected tokens | Falco alert on reading `/var/run/secrets/kubernetes.io/serviceaccount/token`; audit logs on `secrets` `list`/`get` |
| **Discovery** | `T1613` Container & Resource Discovery, `T1046` Network Service Discovery | Attackers running `kubectl get secrets -A`, scanning pod CIDR, querying CoreDNS | Least-privilege RBAC, default-deny `NetworkPolicy`, distroless images (no `curl`/`nmap`/`sh`) | Falco/Tetragon unexpected network scan or binary execution alerts |
| **Lateral Movement** | `T1021` Remote Services, Pod-to-Pod East-West pivoting, Compromised Node pivoting via kubelet | Flat pod network (no NetworkPolicies), shared node credentials, permissive service mesh | Default-deny `NetworkPolicy`, `NodeRestriction` admission plugin, Zero Trust mTLS (SPIFFE/SPIRE) | Cilium Hubble / Istio flow logs showing denied/anomalous east-west traffic |
| **Collection & Exfiltration** | `T1041` Exfiltration Over C2, Dumping `etcd` or database backups | Unrestricted pod egress to the public internet | Egress `NetworkPolicy` / egress gateway allowlists, DLP | DNS anomaly detection, egress gateway logs |
| **Impact** | `T1496` Resource Hijacking (Cryptojacking), `T1485` Data Destruction | Missing `ResourceQuota` / `LimitRange`, writable PVs without immutable backups | `ResourceQuota` + `LimitRange`, immutable air-gapped backups, signed images only ([`docs/23`](23-ransomware-protection-and-recovery.md)) | CPU/GPU anomaly alerts, Falco crypto-mining pool domain detection, mass PVC/namespace delete alerts |

---

## 2. Example Attack Chain & How Defense-in-Depth Breaks It

Consider a classic real-world Kubernetes compromise:
1. **Initial Access (`T1190`)**: Attacker exploits an RCE bug in a web app pod.
   - *Broken at Layer 7/8*: Distroless image has no `/bin/sh` or `curl`; `readOnlyRootFilesystem: true` blocks dropping a payload.
2. **Credential Access (`T1552.007`)**: Attacker tries to read `/var/run/secrets/kubernetes.io/serviceaccount/token` or curl `169.254.169.254`.
   - *Broken at Layer 5/8*: `automountServiceAccountToken: false` removes the token; Egress `NetworkPolicy` blocks IMDS.
3. **Privilege Escalation (`T1611`)**: Attacker tries to mount the host filesystem or exploit a kernel syscall.
   - *Broken at Layer 2/6*: PSA `restricted` + `seccomp: RuntimeDefault` + `drop: ["ALL"]` + SELinux/AppArmor blocks container breakout.
4. **Lateral Movement (`T1021`)**: Attacker tries to reach the database or another namespace.
   - *Broken at Layer 5*: Default-deny `NetworkPolicy` + mTLS rejects unauthorized connections.
5. **Detection (Layer 6/9)**: Even if an attacker attempts step 1, **Falco/Tetragon** fires an immediate high-severity alert to the SIEM before step 2 succeeds.

---

## 3. Automated MITRE ATT&CK Scanning

Run `kubescape` with the built-in MITRE ATT&CK framework against either static manifests or a live cluster:
```bash
# Static manifest scan (try our Lab 06 insecure vs remediated manifests!)
kubescape scan framework mitre labs/06-mitre-attack-scenarios/manifests/insecure/
kubescape scan framework mitre labs/06-mitre-attack-scenarios/manifests/remediated/

# Live cluster scan
kubescape scan framework mitre
```

See the safe, hands-on MITRE ATT&CK lab in [`labs/06-mitre-attack-scenarios/README.md`](../labs/06-mitre-attack-scenarios/README.md).

> **Running AI/ML workloads?** Pair MITRE ATT&CK with **MITRE ATLAS** (Adversarial Threat Landscape for AI Systems) — see [`docs/11-ai-ml-security-standards-and-k8s.md`](11-ai-ml-security-standards-and-k8s.md).
