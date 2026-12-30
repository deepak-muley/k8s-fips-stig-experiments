# Lab 07: Runtime Threat Detection & Blocking (Falco + Tetragon eBPF)

Static scanning (`trivy`, `kubescape`) and admission control (PSA, Kyverno) stop **known** misconfigurations before deployment. **Runtime security** catches **zero-day exploits and post-exploitation attacker activity** in real time (Layer 6 & 9 — **MITRE ATT&CK**, **NIST SI-4**, **PCI-DSS Req 11.5**, **FedRAMP ConMon**).

---

## Artifacts Included
1. [`falco-custom-rules.yaml`](falco-custom-rules.yaml) — Custom **Falco** rules detecting:
   - Interactive shell spawned inside a container (`MITRE T1609`)
   - Unauthorized read of Kubernetes ServiceAccount token (`MITRE T1552.007`)
   - Binary execution from `/tmp` or `/dev/shm` (`MITRE T1059` / fileless payload staging)
   - Sensitive host file reads such as `/etc/shadow` (`MITRE T1003`)
2. [`tetragon-tracing-policy.yaml`](tetragon-tracing-policy.yaml) — **Cilium Tetragon** eBPF `TracingPolicy` that not only alerts, but can **synchronously block (`Sigkill`)** unauthorized container processes attempting to read Kubernetes ServiceAccount tokens or execute staged payloads from `/tmp`.

---

## Deploying on a Cluster (e.g., Kind / Linux K8s)

### Option A: Falco (Detection & SIEM Alerting)
```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
helm upgrade --install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set driver.kind=modern_ebpf \
  --set-file customRules.k8s-sec-rules\.yaml=labs/07-runtime-falco-tetragon/falco-custom-rules.yaml

# Watch live alerts:
kubectl -n falco logs -l app.kubernetes.io/name=falco -f
```

### Option B: Cilium Tetragon (eBPF Detection + In-Kernel Enforcement)
```bash
helm repo add cilium https://helm.cilium.io && helm repo update
helm upgrade --install tetragon cilium/tetragon --namespace kube-system

# Apply the TracingPolicy (starts in observe mode; uncomment Sigkill action to enforce blocking):
kubectl apply -f labs/07-runtime-falco-tetragon/tetragon-tracing-policy.yaml

# Stream real-time eBPF security events:
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra getevents -o compact
```

## Safe Trigger Test (In a Non-Production Sandbox Namespace Only)
```bash
kubectl run falco-test --image=alpine:3.21 --restart=Never -- sleep 300
kubectl exec falco-test -- sh -c "ls /var/run/secrets/kubernetes.io/serviceaccount/"
# Observe the MITRE T1609 (shell) & T1552.007 (SA token) alerts in Falco/Tetragon logs!
kubectl delete pod falco-test
```

---

## Official Public OSS Documentation & References
- **Falco Official Documentation (Custom Rules & Modern eBPF Driver)**: [https://falco.org/docs/](https://falco.org/docs/)
- **Cilium Tetragon Documentation (`TracingPolicy` & In-Kernel Enforcement)**: [https://tetragon.io/docs/](https://tetragon.io/docs/)
- **MITRE ATT&CK Containers Matrix**: [https://attack.mitre.org/matrices/enterprise/containers/](https://attack.mitre.org/matrices/enterprise/containers/)
