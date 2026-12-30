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

## Apply & Inspect
```bash
bash labs/04-network-zero-trust/test-connectivity.sh
```

---

## Official Public OSS Documentation & References
- **Kubernetes Network Policies**: [https://kubernetes.io/docs/concepts/services-networking/network-policies/](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — In-depth explanation of default-deny ingress/egress, `podSelector`, `namespaceSelector`, and `ipBlock`.
- **Cilium IPSec Transparent Encryption (FIPS)**: [https://docs.cilium.io/en/stable/security/network/encryption-ipsec/](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/)
- **SPIFFE / SPIRE Workload Identity**: [https://spiffe.io/docs/latest/spiffe-about/overview/](https://spiffe.io/docs/latest/spiffe-about/overview/)
- **NIST SP 800-207 (Zero Trust Architecture)**: [https://csrc.nist.gov/publications/detail/sp/800-207/final](https://csrc.nist.gov/publications/detail/sp/800-207/final)
