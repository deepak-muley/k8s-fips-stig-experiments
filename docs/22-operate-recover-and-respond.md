# Operate, Recover & Respond: Keeping a Hardened Kubernetes Platform Secure

Hardening a cluster on day one is the start. A platform stays secure while the team can **operate it without standing privilege**, **recover it after deletion or ransomware**, and **respond when detection fires**. This guide covers the operational controls that sit beside the technical baseline in [`docs/01`](01-layer-by-layer-guide.md) and the tiered playbook in [`docs/21`](21-tier-by-tier-platform-playbook.md).

> **Related guides:** For the step-by-step tier actions, see [`docs/21`](21-tier-by-tier-platform-playbook.md). For ATO evidence, backup control mapping (`CP-9` / `CP-10`), and incident reporting (`IR-4` / `IR-6`), see [`docs/07`](07-audit-and-ato-readiness.md). For detection and purple-teaming, see [`docs/05`](05-mitre-attack-k8s.md), [`labs/07`](../labs/07-runtime-falco-tetragon/README.md), and [`docs/16`](16-offensive-testing-and-ai-pentesting.md). For the ransomware-specific before/after playbook, see [`docs/23`](23-ransomware-protection-and-recovery.md).

```mermaid
flowchart LR
    Scope["1. Scope: data, tenants, threat model"] --> Operate["2. Operate: GitOps, JIT access, fail-closed policy"]
    Operate --> Detect["3. Detect: audit, Falco/Tetragon, SIEM"]
    Detect --> Respond["4. Respond: isolate, preserve, rotate, rebuild"]
    Respond --> Recover["5. Recover: etcd + PV restore drills"]
    Recover --> Operate
```

---

## 1. Scope the Platform Before You Harden It

Write these four facts down before changing cluster flags. They decide which later controls are mandatory.

| Decision | What to record | Why it changes the design |
| :--- | :--- | :--- |
| **Data classification** | Public, internal, PII, PHI, PCI, CUI, classified | Sets encryption, residency, logging, and backup retention |
| **Tenancy** | One team, many internal teams, untrusted SaaS tenants | Soft namespace isolation vs dedicated clusters ([`docs/15`](15-k8s-official-security-concepts.md)) |
| **Threat model** | Internet attacker, compromised app, malicious tenant, insider admin, supply-chain implant | Chooses sandboxing, egress control, and management-cluster isolation |
| **Trust boundary** | Which clusters, CI systems, registries, KMS, and SIEMs share fate | A shared management cluster or GitOps controller is cluster-admin for every workload cluster |

*Done when:* every production cluster has an owner, a data class, a tenant model, and a written list of accepted exceptions with an expiry date.

---

## 2. Privileged Access: OIDC Is the Start

Tier 1 replaces shared `cluster-admin` kubeconfigs with SSO/OIDC and least-privilege RBAC. Day-two operations still need a way to grant, record, and revoke power.

### What to implement

1. **Phishing-resistant MFA** on the IdP for `kubectl`, the registry, Vault/OpenBao, GitOps, and the SIEM. Prefer FIDO2/WebAuthn or PIV/CAC over SMS or TOTP alone (`IA-2(1)` / `IA-2(6)`).
2. **No standing cluster-admin for humans.** Bind day-to-day groups to namespace or read-only roles. Grant `cluster-admin` only through a just-in-time (JIT) path with a ticket, an expiry, and a second approver.
3. **Session recording** for `kubectl exec`, `attach`, `port-forward`, and break-glass host access. Store the recordings in the same off-cluster, tamper-evident store as audit logs.
4. **A written break-glass procedure.** Keep the emergency kubeconfig (for Cluster API, `clusterctl get kubeconfig`) in a sealed, MFA-gated vault. Use it only when OIDC is down. After use: rotate the credential, review the audit log, and file an incident note.
5. **Quarterly access recertification.** Export `ClusterRoleBinding` / `RoleBinding` objects and have each owner confirm or remove them. Alert on new `cluster-admin`, `impersonate`, `bind`, `escalate`, `pods/exec`, `nodes/proxy`, webhook, and CSR-approve grants ([`docs/15`](15-k8s-official-security-concepts.md)).
6. **Vendor and support access** is time-boxed, logged, and limited to the namespaces or clusters named in the ticket. Support staff never receive a standing kubeconfig.

### Verify

```bash
kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name'
kubectl who-can impersonate users
kubectl who-can create pods/exec -A
kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token
```

Humans should authenticate with OIDC. Break-glass bindings should be few, named, and reviewed.

---

## 3. GitOps and CI Are Cluster-Admin

Argo CD, Flux, and CI runners usually hold more Kubernetes power than any person. Treat them as production control planes.

### What to implement

1. **Git is the source of truth.** Cluster flags, RBAC, NetworkPolicies, PSA labels, and admission policies live in Git. Manual `kubectl edit` is an incident, except during a declared break-glass window.
2. **Protect the Git path.** Require signed commits or signed tags, branch protection, required review, and no force-push on the production branch.
3. **Least-privilege GitOps controllers.** Give the controller only the namespaces and resource kinds it must manage. A single controller with cluster-wide `*` on Secrets is a cluster takeover waiting to happen.
4. **No auto-sync of unreviewed changes.** Production syncs from a reviewed commit. Image automation may open a pull request; a human or a policy gate still merges it.
5. **Isolate CI runners.** Runners that can push to the registry or talk to the cluster sit on dedicated nodes or a dedicated cluster, with default-deny egress and short-lived OIDC federation to cloud IAM. Long-lived cloud access keys stay out of CI variables.
6. **Pin and sign what GitOps deploys.** Manifests reference images by `@sha256:`. Admission verifies Cosign/Notation signatures ([`labs/05`](../labs/05-supply-chain-sbom-cosign/README.md)).
7. **Harden the GitOps control plane itself.** Private UI/API, OIDC + MFA, audit logs shipped off-cluster, and the same PSA / NetworkPolicy baseline as other platform namespaces.

### Verify

```bash
# Production changes should show up as Git commits, then as controller sync events
git log --oneline -5
kubectl get applications -A 2>/dev/null || kubectl get kustomizations -A
kubectl auth can-i '*' '*' --as=system:serviceaccount:<gitops-ns>:<gitops-sa>
```

The last command should return `no` unless that controller is intentionally cluster-scoped and documented as such.

---

## 4. The Management Cluster Is the Crown Jewel

On Cluster API, CAREN, NKP, and similar fleets, the **management cluster** creates and upgrades every workload cluster. Compromise of that cluster is compromise of the fleet.

Apply the full Tier 1 baseline to the management cluster first, then add:

- A private API endpoint and OIDC with phishing-resistant MFA
- etcd encryption (KMS v2) and encrypted node disks
- Default-deny NetworkPolicy in platform namespaces
- Signed add-on images and a GitOps controller with least privilege
- Separate cloud accounts or projects from workload clusters where the provider allows it
- Backup of management-cluster etcd **and** the Git repository that defines the fleet
- A documented blast-radius statement: who can create a `Cluster`, rotate credentials, or change a ClusterClass

Workload-cluster hardening in [`docs/21`](21-tier-by-tier-platform-playbook.md) assumes the management cluster is already at least as locked down as the clusters it creates.

---

## 5. Admission Webhooks Must Fail Closed

Kyverno, Gatekeeper, and custom webhooks enforce signature checks and org policy. If the webhook is down, deleted, or times out, Kubernetes follows `failurePolicy`.

| Setting | Required production value | Why |
| :--- | :--- | :--- |
| `failurePolicy` | `Fail` | A down webhook must reject the request, not skip policy |
| Replicas | At least 2, across nodes | A single webhook pod is a cluster-wide outage or a bypass |
| `timeoutSeconds` | Short and tested | A hung webhook stalls the API server |
| Namespace / RBAC | Only platform admins can change webhook configs | Creating a `MutatingWebhookConfiguration` is a persistence technique (`T1098`) |
| Native CEL first | Use `ValidatingAdmissionPolicy` for simple rules | CEL runs inside the API server and has no webhook failure domain |

Keep a break-glass plan for webhook outages: a named admin can temporarily set `failurePolicy: Ignore` only during a declared incident, then restore `Fail` and review audit logs.

```bash
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -o custom-columns='NAME:.metadata.name,FAIL:.webhooks[*].failurePolicy,TIMEOUT:.webhooks[*].timeoutSeconds'
```

Every production webhook should show `Fail`.

---

## 6. Backup, Restore & Ransomware Recovery

etcd encryption and disk encryption protect confidentiality. Restoring a deleted cluster, a wiped namespace, or a ransomware event needs tested backups. NIST SP 800-53 `CP-9` / `CP-10` require recovery testing. The ransomware-specific before/after playbook is in [`docs/23`](23-ransomware-protection-and-recovery.md).

### What to back up

| Asset | How | Notes |
| :--- | :--- | :--- |
| **etcd** | Scheduled `etcdctl snapshot save` (or the managed-control-plane equivalent) | Encrypt snapshots with the same KMS/HSM bar as etcd. Store them off-cluster. |
| **Persistent volumes** | CSI snapshots + Velero (or vendor backup) | etcd holds the PV *object*; the data lives on the volume. Back up both. |
| **Cluster config** | Git (already the source of truth) | GitOps makes cluster rebuild a sync, not a archaeology project. |
| **Management cluster + fleet Git** | Same as above, on the management cluster | Losing fleet state loses every workload cluster definition. |
| **KMS / PKI material** | HSM or KMS backup / replica per vendor procedure | Restore needs the keys that decrypt the snapshot. |
| **Registry and SBOMs** | Harbor replication or immutable object storage | Rebuilds need the exact signed images. |

### Recovery rules

1. **Encrypt backups** with AES-256 and keys that are not stored only on the cluster being backed up.
2. **Keep an immutable or offline copy.** Object-lock / WORM storage, a separate account, or an air-gapped copy. An attacker with cluster-admin should not be able to delete every backup.
3. **Write down RTO and RPO** per cluster class (for example: management cluster RPO 1h / RTO 4h).
4. **Restore on a schedule.** At least quarterly, restore etcd and a sample PV into an isolated cluster and prove workloads come back. Record the drill as evidence.
5. **After ransomware or cluster-admin theft:** restore onto clean nodes from golden images, rotate cluster credentials, and treat old nodes as untrusted.

### Verify

```bash
# Self-managed / kubeadm example — adjust paths to your distro
sudo ETCDCTL_API=3 etcdctl --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  snapshot save /var/lib/etcd-backup/snapshot.db
etcdutl --write-out=table snapshot status /var/lib/etcd-backup/snapshot.db
velero backup get
velero restore get
```

Record the date of the last successful restore drill next to the backup job status.

---

## 7. Incident Response & Forensics

Detection without a practiced response leaves Falco and the SIEM as expensive log sinks. Write the runbook before the first page.

### Runbook skeleton

1. **Detect and declare.** SIEM alert, Falco/Tetragon event, or audit-log spike (`401`/`403`, unexpected `pods/exec`, new `ClusterRoleBinding`). Name an incident commander.
2. **Contain.** Cordon and drain the node, or apply a deny-all NetworkPolicy to the namespace. Disable the compromised ServiceAccount or OIDC group. Do **not** delete the pod until evidence is copied if forensics matter.
3. **Preserve evidence.** Copy Kubernetes audit logs, Falco/Tetragon events, node `auditd` logs, and the pod spec. Snapshot the node disk if host escape is suspected. Record who collected what, and when.
4. **Eradicate.** Rebuild nodes from the golden image. Rotate ServiceAccount tokens, kubelet certs, registry credentials, and any secret the workload could read. If cluster-admin or the cluster CA may be compromised, rotate the CA and reissue kubeconfigs.
5. **Recover.** Restore from the last known-good backup if integrity is in doubt. Re-sync GitOps. Watch runtime alerts closely for recurrence.
6. **Notify.** Meet the clock that applies: GDPR 72h, EU CRA/NIS2/DORA 24h, FedRAMP/CISA timelines in [`docs/07`](07-audit-and-ato-readiness.md).
7. **Learn.** Update the runbook, add a detection if the path was silent, and close the finding in the POA&M or exception log.

### Practice

- Run a **tabletop** twice a year: stolen kubeconfig, crypto-miner, ransomware of etcd, leaked CI token.
- Run a **technical drill** at least annually: isolate a staging namespace, restore etcd, and confirm SIEM alerts fired ([`docs/16`](16-offensive-testing-and-ai-pentesting.md)).
- Keep forensics access **read-only, MFA-gated, and session-recorded**. After triage, terminate the touched node and bake the permanent fix into the golden image ([`docs/01`](01-layer-by-layer-guide.md)).

---

## 8. Remaining Technical Controls That Belong in Day-Two Operations

These items already appear in the checklist, MITRE guide, or layer guide. They belong in platform operations because they fail quietly.

| Control | What to do | Verify |
| :--- | :--- | :--- |
| **`ResourceQuota` + `LimitRange`** | Set CPU, memory, object-count, and GPU quotas on every app namespace | `kubectl get resourcequota,limitrange -A` |
| **`AlwaysPullImages`** | Enable on multi-tenant clusters so a tenant cannot run another tenant's cached image | API server `--enable-admission-plugins` includes `AlwaysPullImages` |
| **IPv6 / dual-stack** | Write NetworkPolicies for both families, or disable IPv6 if unused | `kubectl get networkpolicies -A -o yaml` shows IPv6 peers where the cluster is dual-stack |
| **Controlled egress** | After default-deny, send required internet traffic through an egress gateway or FQDN allowlist (Cilium `toFQDNs`) | Hubble / flow logs show denied unexpected egress |
| **Cloud workload identity** | Use IRSA, EKS Pod Identity, Azure Workload Identity, or GKE Workload Identity. Keep static cloud keys out of pods | No long-lived cloud keys in Secrets |
| **PV / CSI encryption** | Encrypt volumes and restrict who can create or restore snapshots | StorageClass uses encrypted volumes; snapshot RBAC is least-privilege |
| **Ephemeral debug containers** | Restrict `pods/ephemeralcontainers` and `kubectl debug` in production; PSA `restricted` still applies to debug profiles you allow | `kubectl who-can create pods/ephemeralcontainers -A` |
| **CoreDNS** | Log DNS where policy allows, keep CoreDNS patched, and allow DNS only to `kube-dns` | NetworkPolicy DNS allow is present; CoreDNS version is in the N-2 / vendor window |
| **KMS key operations** | Rotate KMS keys on a schedule; document what the API server does if KMS is unreachable; re-encrypt Secrets after rotation | EncryptionConfiguration references the current key; a rotation drill succeeded |
| **Cluster CA rotation** | `cert-manager` rotates Ingress certs. Cluster CA, etcd CA, and kubelet certs need their own rotation and a compromise procedure | `kubeadm certs check-expiration` (or distro equivalent) |
| **HA and upgrades** | Run an odd number of control-plane nodes, set PodDisruptionBudgets on platform add-ons, and upgrade control plane then nodes inside the supported N-2 window | `kubectl get nodes`; upgrade runbook names rollback steps |
| **Time sync** | Chrony/NTP on every node. Audit timestamps, cert validity, and TOTP all depend on it | `chronyc tracking` or distro equivalent |
| **Add-on inventory** | Every operator (CNI, CSI, Kyverno, cert-manager, ESO, GitOps) is attack surface. Track version, owner, and CVE feed ([`docs/20`](20-daily-vulnerability-monitoring-and-automation.md)) | Inventory matches `kubectl get deploy,ds -A` in platform namespaces |
| **Vulnerability disclosure** | Publish a security contact for the platform itself (`security.txt` or an internal equivalent) | Contact is monitored |

---

## 9. How This Maps to the Tiers

| Tier | Operate / recover / respond bar |
| :--- | :--- |
| **Tier 1** | Scope the cluster. OIDC + MFA. Git as source of truth. Encrypted etcd snapshots. `ResourceQuota`. Webhooks `failurePolicy: Fail`. A written break-glass and IR contact. Dual-stack NetworkPolicy if IPv6 is on. |
| **Tier 2** | JIT cluster-admin, session recording, quarterly access reviews. PV backups + quarterly restore drills. IR runbook and tabletop. Management-cluster hardening. Least-privilege GitOps. PV encryption. Egress gateway or FQDN allowlists. |
| **Tier 3** | Immutable / air-gapped backups inside the authorization boundary. In-boundary SIEM and IR. HSM-backed backup keys. Restore drills as ConMon evidence. Dedicated management cluster per impact level where required. |

Exit checks for these items are folded into [`docs/21`](21-tier-by-tier-platform-playbook.md).

---

## 10. Combined Verification

```bash
# Access
kubectl get clusterrolebindings | grep cluster-admin
# Policy failure mode
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -o custom-columns='NAME:.metadata.name,FAIL:.webhooks[*].failurePolicy'
# Quotas and dual-stack policy presence
kubectl get resourcequota,limitrange,networkpolicies -A
# Backup freshness (examples)
velero backup get
# Runtime detection still present
kubectl -n falco get ds falco || kubectl -n kube-system get ds tetragon
```

A secure platform also restores etcd, revokes a stolen admin session, and shows who approved the last GitOps sync.

---

## Primary Official Sources

- **NIST SP 800-61 Rev. 3** (Incident Response) · **NIST SP 800-34** (Contingency Planning) · **NIST SP 800-53** `AC`, `AU`, `CP`, `IR`
- **Kubernetes**: [RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) · [Admission Control](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) · [etcd disaster recovery](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster)
- **Velero**: [https://velero.io/docs/](https://velero.io/docs/)
- **CISA**: [Incident response playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks)
