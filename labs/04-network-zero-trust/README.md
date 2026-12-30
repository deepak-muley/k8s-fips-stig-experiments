# Lab 04: Zero Trust Network Microsegmentation (`NetworkPolicy`)

By default, Kubernetes allows **every pod in every namespace to talk to every other pod** and reach the public internet (and cloud metadata IP `169.254.169.254`). This violates **NIST SP 800-207 (Zero Trust)**, **PCI-DSS Req 1**, **DISA STIG V-242382**, **CIS 5.3.2**, and **NSA/CISA Network Separation**.

> **Important Note**: Kind's default CNI (`kindnetd`) does **not** enforce `NetworkPolicy`. To test live packet dropping locally, install **Cilium** or **Calico** in your Kind cluster (disable default CNI in Kind config, then `cilium install` or `kubectl apply -f calico.yaml`).

---

## Policies Included
1. [`default-deny-all.yaml`](default-deny-all.yaml): Blocks all ingress and egress by default in namespace `zero-trust-demo`.
2. [`allow-dns-and-app.yaml`](allow-dns-and-app.yaml): Grants strictly least-privilege rules:
   - Allows DNS egress (`UDP/TCP 53`) only to `kube-dns` in `kube-system`.
   - Allows `frontend` pods to reach `backend` pods **only** on port `8080`.
   - Explicitly blocks cloud IMDS (`169.254.169.254/32`) and arbitrary internet egress.
3. [`allow-operator-to-apiserver.yaml`](allow-operator-to-apiserver.yaml): Allows a platform CR-watching operator to reach `kube-dns:53` and `kube-apiserver:6443` (plus inbound `9443` for admission webhooks).
4. [`allow-prometheus-scrape.yaml`](allow-prometheus-scrape.yaml): Allows `monitoring/prometheus` to scrape labeled metrics pods inside a default-deny app namespace.

## Apply & Inspect
```bash
bash labs/04-network-zero-trust/test-connectivity.sh
```

---

## Real-World Pattern: Default-Deny + Platform Controllers Watching CRs Across All Namespaces

A common question when rolling out `default-deny-all` is: *"If every namespace has default-deny, how do platform operators (Flux, CAPI, Kyverno, cert-manager, External Secrets, custom controllers) watch CR creations across all namespaces — and how do Prometheus or Ingress reach app pods?"*

### 1. Operators Watching CRs Across All Namespaces Talk ONLY to `kube-apiserver`
- Watching Custom Resources across namespaces does **not** send network packets to pods in application namespaces — the controller communicates **only with `kube-apiserver`**.
- Putting `default-deny-all` in application namespaces (`app-*`) will **not** break CR watching.
- If you also apply default-deny **egress** inside the **operator's own namespace** (`platform-system`, `flux-system`, etc.), you must explicitly allow egress to **DNS (`kube-dns:53`)** and **`kube-apiserver`**.
- **Post-DNAT Gotcha**: Standard Kubernetes `NetworkPolicy` evaluates destination IPs *after* Service DNAT — allowing the `kubernetes` Service ClusterIP (`10.96.0.1:443`) usually does **not** match! Allow the actual `kube-apiserver` endpoint CIDR (`kubectl get endpoints kubernetes -o wide`, port `6443`), or use Cilium's `toEntities: ["kube-apiserver"]`:

```yaml
# Option A: Standard Kubernetes NetworkPolicy (in the operator's namespace)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-operator-to-apiserver
  namespace: platform-system
spec:
  podSelector:
    matchLabels:
      app: my-cr-operator
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    - to:
        - ipBlock:
            cidr: 10.0.0.0/24 # Replace with your kube-apiserver / control-plane endpoint CIDR
      ports:
        - protocol: TCP
          port: 6443
```

```yaml
# Option B (Recommended on Cilium): No hardcoded control-plane IPs needed
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-operator-to-apiserver
  namespace: platform-system
spec:
  endpointSelector:
    matchLabels:
      app: my-cr-operator
  egress:
    - toEntities:
        - kube-apiserver
      toPorts:
        - ports:
            - port: "6443"
              protocol: TCP
```

> **Admission Webhooks Note**: If your platform controller registers a Mutating/Validating Webhook (e.g., Kyverno, Gatekeeper, cert-manager), **`kube-apiserver` connects inbound** to the webhook pod (typically port `9443`) — so add an **Ingress** rule allowing `kube-apiserver` / control-plane CIDR on `9443` in that controller's namespace.

### 2. Platform Services Connecting Directly to Pods Across All Namespaces (Prometheus, Ingress/Gateway)
When a platform pod actually initiates TCP traffic into pods across every app namespace, remember that `NetworkPolicy` is **additive** and **both sides** (caller Egress + target Ingress) must allow the connection:
- **Standard K8s + GitOps / Kyverno `generate`**: Automatically stamp a small allow policy alongside `default-deny-all` into every new app namespace:
  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: allow-prometheus-scrape
    namespace: app-team-a
  spec:
    podSelector: {} # Or scope to pods labeled metrics: "true"
    policyTypes:
      - Ingress
    ingress:
      - from:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: monitoring
            podSelector:
              matchLabels:
                app.kubernetes.io/name: prometheus
        ports:
          - protocol: TCP
            port: 9090
  ```
- **Cluster-Wide CNI Policies (Cleanest at Scale)**: Use **`CiliumClusterwideNetworkPolicy`** (Cilium) or **`GlobalNetworkPolicy`** (Calico) to allow `monitoring/prometheus` or `ingress-nginx` cleanly in **one** cluster-wide resource instead of duplicating YAML across dozens of namespaces.

### 3. Safe Rollout Order
1. Apply `default-deny-all` to **application namespaces** first (`app-*`, `ai-*`), leaving `kube-system` and platform namespaces until Phase 2/3.
2. When hardening platform namespaces, explicitly allow `kube-dns:53`, `kube-apiserver:6443`, and inbound webhook ports (`9443`).
3. Verify zero unexpected packet drops using `hubble observe --verdict DROPPED` (Cilium) before enforcing in production.

---

## Official Public OSS Documentation & References
- **Kubernetes Network Policies**: [https://kubernetes.io/docs/concepts/services-networking/network-policies/](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — In-depth explanation of default-deny ingress/egress, `podSelector`, `namespaceSelector`, and `ipBlock`.
- **Cilium IPSec Transparent Encryption (FIPS)**: [https://docs.cilium.io/en/stable/security/network/encryption-ipsec/](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/)
- **SPIFFE / SPIRE Workload Identity**: [https://spiffe.io/docs/latest/spiffe-about/overview/](https://spiffe.io/docs/latest/spiffe-about/overview/)
- **NIST SP 800-207 (Zero Trust Architecture)**: [https://csrc.nist.gov/publications/detail/sp/800-207/final](https://csrc.nist.gov/publications/detail/sp/800-207/final)
