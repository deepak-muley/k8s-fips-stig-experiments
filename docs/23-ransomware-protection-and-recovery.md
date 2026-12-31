# Ransomware Protection & Recovery for a Kubernetes Platform

[`docs/22`](22-operate-recover-and-respond.md) covers backups, restore drills, and a general incident-response skeleton. This guide is the ransomware-specific playbook: **what to put in place before an attack**, and **how to recover a Kubernetes platform after one**.

Ransomware on Kubernetes is usually **cluster-admin theft plus destruction**. The attacker deletes namespaces, encrypts or wipes PersistentVolumes, encrypts node disks, and then hunts for backups. Modern crews also **steal data first** (double extortion) and only then encrypt. Recovery succeeds when backups, Git, images, and keys survive even if the live cluster does not.

> **Related guides:** Day-two operations in [`docs/22`](22-operate-recover-and-respond.md). MITRE Impact (`T1485` Data Destruction) in [`docs/05`](05-mitre-attack-k8s.md). Tier exit criteria in [`docs/21`](21-tier-by-tier-platform-playbook.md). ATO backup controls (`CP-9` / `CP-10`) in [`docs/07`](07-audit-and-ato-readiness.md).

```mermaid
flowchart LR
    Before["Before: harden, isolate backups, detect"] --> Attack["Attack: destroy, encrypt, delete backups"]
    Attack --> Contain["Contain: freeze GitOps, isolate, preserve"]
    Contain --> Rebuild["Rebuild clean cluster from Git + golden images"]
    Rebuild --> Restore["Restore etcd/PVs from verified immutable backups"]
    Restore --> Rotate["Rotate every credential the attacker could have read"]
```

---

## 1. What Ransomware Looks Like on Kubernetes

Treat these as the assets an attacker will try to destroy or hold hostage:

| Asset | What the attacker does | Why encryption-at-rest is not enough |
| :--- | :--- | :--- |
| **etcd** | Deletes objects, or encrypts/wipes `/var/lib/etcd` on control-plane nodes | etcd encryption protects confidentiality. A wiped etcd is still gone. |
| **PersistentVolumes** | Encrypts files inside the volume, deletes PVCs, or deletes cloud disks/snapshots | Disk encryption does not stop a process that can write to the mounted volume. |
| **Node disks** | Encrypts the host filesystem after a container escape or stolen SSH/cloud key | Golden-image rebuild is the recovery path. |
| **Backups** | Uses stolen backup credentials to delete snapshots, buckets, or Velero backups | CISA: most ransomware crews look for accessible backups and delete or encrypt them. |
| **Git / GitOps** | Force-pushes, deletes the repo, or points the controller at a malicious commit | Without Git, cluster rebuild becomes archaeology. |
| **Registry** | Deletes or overwrites images so rebuilds pull attacker content | Rebuilds need the exact signed digests. |
| **KMS / cloud IAM** | Schedules key deletion, disables keys, or deletes snapshot stores | A backup you cannot decrypt is unusable. |
| **Management cluster** | Destroys Cluster API state so every workload cluster is lost with it | Fleet recovery starts at the management cluster and fleet Git. |

Cloud sync is a trap: if live files are encrypted and a sync job copies them over the last good copy, the "backup" becomes ciphertext. Versioned or immutable storage is required.

---

## 2. Before an Attack: Protect the Platform

Do the Tier 1 baseline in [`docs/21`](21-tier-by-tier-platform-playbook.md) first. Ransomware crews use the same doors as any other intrusion: public API, stolen kubeconfig, privileged pods, IMDS, and over-broad RBAC. Then add the ransomware-specific controls below.

### 2.1 Make destruction harder

1. **No standing cluster-admin.** OIDC + MFA, JIT admin, and a sealed break-glass kubeconfig ([`docs/22`](22-operate-recover-and-respond.md)).
2. **Least privilege on destructive verbs.** Alert on `delete` of Namespaces, PersistentVolumeClaims, VolumeSnapshots, and on `deletecollection`. Restrict who can delete `ValidatingWebhookConfiguration` objects and CRDs.
3. **PSA `restricted` + signed images.** Stops the easy path of scheduling a privileged encryptor DaemonSet.
4. **Default-deny egress.** Limits both exfiltration (double extortion) and download of the encryptor payload.
5. **Block IMDS and use workload identity.** Stolen node cloud credentials are a common way to delete disks and snapshots.
6. **Protect the management cluster and GitOps** to the same bar as production. A fleet wipe starts there.

### 2.2 Make backups survive cluster-admin

CISA and NIST both require **offline or otherwise attacker-inaccessible, encrypted backups**, tested on a schedule. On Kubernetes that means:

| Rule | Implementation |
| :--- | :--- |
| **3-2-1** | Three copies, two media/locations, one offline or immutable. |
| **Separate account / project** | Backup buckets and snapshot vaults live outside the cluster's cloud account where possible. |
| **Separate credentials** | The cluster identity can **write** backups. Delete, retention, and object-lock changes require a different identity with MFA. |
| **Immutability** | Object Lock / WORM, snapshot vault lock, or an air-gapped copy. Versioning alone is not enough if the attacker can delete versions. |
| **Encrypt backups** | AES-256. Backup keys are **not** stored only on the cluster being backed up. |
| **Back up more than etcd** | etcd snapshots **and** PV/CSI data **and** Git **and** registry digests **and** KMS/PKI material. |
| **Protect KMS keys** | Enable deletion protection and a waiting period. Replicate keys per vendor procedure. |
| **Keep Git offline-capable** | Mirror the fleet and app repos. IaC is how you rebuild the cluster. |
| **Golden images** | Keep current hardened node images so you can replace every node instead of cleaning infected ones. |

Managed control planes (EKS/AKS/GKE) still need **your** PV, Git, registry, and IAM backups. The provider's etcd durability is not a ransomware plan.

### 2.3 Detect ransomware-like behavior early

Ship these signals to the off-cluster SIEM and page on them:

- Burst of `delete` / `deletecollection` on namespaces, PVCs, PVs, or VolumeSnapshots
- Unexpected `VolumeSnapshot` or cloud-snapshot deletion
- New privileged DaemonSet, CronJob, or unsigned image
- Falco/Tetragon: mass file writes/renames, unexpected encryption binaries, writes under `/var/lib/etcd`
- Backup job failure, backup-bucket policy change, or object-lock change
- KMS key disable / schedule-deletion events
- Git force-push or GitOps sync from an unreviewed commit
- Sudden loss of SIEM heartbeat (defense evasion)

```bash
# Destructive RBAC blast radius
kubectl who-can delete namespaces
kubectl who-can delete persistentvolumeclaims -A
kubectl who-can delete volumesnapshots -A
# Backup freshness
velero backup get
# Standing cluster-admin
kubectl get clusterrolebindings | grep cluster-admin
```

### 2.4 Prove you can recover

At least quarterly, restore **etcd + a sample PV + Git sync** into an **isolated** cluster. Confirm:

- The backup decrypts with the recovery keys
- Workloads start from signed image digests
- The restore did not need the production cluster-admin kubeconfig
- RTO/RPO were met

An untested backup is not a ransomware control.

---

## 3. After an Attack: Contain, Rebuild, Restore

Follow the IR roles in [`docs/22`](22-operate-recover-and-respond.md). Ransomware adds a few hard rules.

### 3.1 Contain first

1. **Declare the incident** and name a commander. Use out-of-band comms if chat/email may be compromised.
2. **Freeze GitOps sync** so a poisoned repo cannot redeploy the encryptor.
3. **Isolate the cluster**: cut Ingress, pause node autoscaling, and apply deny-all NetworkPolicy where the API still works. Isolate infected nodes from the network.
4. **Disable compromised identities**: OIDC groups, CI tokens, Git deploy keys, backup write keys, cloud keys pulled from IMDS.
5. **Preserve evidence** before wiping: audit logs, Falco events, ransom notes, disk snapshots of affected nodes, backup-bucket access logs. Copy logs off-cluster if they still exist.
6. **Do not restore onto the infected cluster.** Do not "clean" nodes in place. Do not reconnect recovered systems to the old network until they are known clean.
7. **Treat payment as a legal/executive decision**, not as the recovery plan. Paying does not prove the attacker deleted stolen data, and it does not rebuild trust in the cluster.

### 3.2 Decide what is still trustworthy

| Question | If the answer is no |
| :--- | :--- |
| Are backups immutable and were they unreachable with cluster credentials? | Assume backups may be deleted or encrypted. Check the offline/immutable copy first. |
| Is Git intact and are recent commits reviewed? | Restore Git from the mirror before rebuilding. |
| Are registry images still present at the signed digests? | Restore the registry from replication before scheduling pods. |
| Can you still use the KMS keys that decrypt backups? | Recovery stops until keys are restored. This is why key deletion protection exists. |
| When did the intrusion start? | Restore from the last backup **before** that time. A backup taken after compromise can reinstall the attacker. |

NIST IR 8374: **verify backup integrity before restoration** (`RC.RP-03`).

### 3.3 Rebuild in this order

1. **Identity and keys.** Restore IdP, KMS/HSM, and PKI in a clean account or clean network path.
2. **Git and registry.** Restore mirrors. Confirm Cosign/Notation signatures on the images you will run.
3. **Management cluster** (if you run one). New nodes from golden images. Restore management etcd from a pre-compromise snapshot if needed. Re-apply Cluster / ClusterClass from Git.
4. **Workload cluster control plane.** New control-plane nodes from golden images. Restore etcd with `etcdutl snapshot restore` only from a verified pre-compromise snapshot, **or** recreate the cluster from Git if etcd integrity is in doubt. Recreating from Git is safer when cluster-admin was stolen.
5. **Workers.** Replace every node from the golden image. Do not reuse disks from encrypted or escaped hosts.
6. **Platform add-ons.** CNI, CSI, cert-manager, policy, GitOps, backup agent — from signed charts/images.
7. **Persistent data.** Restore PVs/CSI snapshots from the immutable copy into the new cluster. Scan restored volumes before mounting them into production pods.
8. **Applications.** GitOps sync. Confirm PSA, NetworkPolicy, and signature admission are enforcing **before** opening Ingress.
9. **Watch for reinfection.** Keep runtime detection and SIEM on. Look for the same identities, images, and egress destinations.

```bash
# Example self-managed etcd restore — stop API servers first; follow your distro docs
etcdutl --data-dir /var/lib/etcd-restore snapshot restore /var/lib/etcd-backup/snapshot.db
# Then restore a sample volume into the isolated cluster and prove the app starts
velero restore create --from-backup <verified-backup-name>
```

### 3.4 Rotate everything the attacker could have read

Assume cluster-admin means the attacker read every Secret. After rebuild, rotate:

- Cluster CA, etcd CA, front-proxy CA, and all kubeconfigs
- OIDC client secrets and break-glass credentials
- ServiceAccount tokens (they die with the old cluster if you rebuilt; still rotate external audiences)
- Registry, Git, CI, backup, and cloud credentials
- Database and application secrets that lived in the cluster
- KMS data keys if policy requires re-encryption after compromise

Then re-issue short-lived credentials only.

### 3.5 Notify and close

Meet the reporting clock that applies (GDPR 72h, EU CRA/NIS2/DORA 24h, FedRAMP/CISA — [`docs/07`](07-audit-and-ato-readiness.md)). Record: timeline, patient-zero path, backups used, credentials rotated, and the detection that should have fired earlier. Update the runbook.

---

## 4. Minimum Bar by Tier

| Tier | Ransomware bar |
| :--- | :--- |
| **Tier 1** | Encrypted off-cluster etcd snapshots. Git as source of truth. OIDC + MFA. Named IR owner. Backup credentials cannot be deleted with the same identity the cluster uses every day. |
| **Tier 2** | PV backups + immutable copy. Quarterly restore drill into an isolated cluster. SIEM alerts on mass delete and backup-policy change. Management-cluster and registry backups. |
| **Tier 3** | Air-gapped or locked immutable backups inside the authorization boundary. HSM-backed backup keys with deletion protection. Restore drills as ConMon evidence. Rebuild from golden images and signed artifacts only. |

---

## 5. Combined Verification

```bash
# Can a stolen daily credential destroy recovery?
kubectl who-can delete persistentvolumeclaims -A
kubectl who-can delete volumesnapshots -A
# Are backups recent, and did a restore succeed?
velero backup get
velero restore get
# Are destructive changes visible off-cluster?
# Confirm SIEM has alerts for namespace/PVC delete bursts and backup-bucket policy changes
```

A platform is ready for ransomware when a cluster-admin compromise still leaves **Git, signed images, decryptable immutable backups, and KMS keys** intact, and the team has already restored them once.

---

## Primary Official Sources

- **CISA / NIST #StopRansomware Guide**: [https://www.cisa.gov/stopransomware/ransomware-guide](https://www.cisa.gov/stopransomware/ransomware-guide) — offline encrypted backups, golden images, IaC, clean-network recovery
- **NIST IR 8374 Rev. 1** (Ransomware Risk Management, CSF 2.0 Profile): [https://csrc.nist.gov/pubs/ir/8374/r1/final](https://csrc.nist.gov/pubs/ir/8374/r1/final) — `PR.DS-11` backup protection, `RC.RP-03` verify backups before restore
- **NIST SP 800-61 Rev. 3** · **NIST SP 800-34** · **NIST SP 800-53** `CP-9`, `CP-10`, `IR-4`
- **Kubernetes etcd backup/restore**: [https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster)
- **CISA Kubernetes hardening**: NSA/CISA Kubernetes Hardening Guide (prevention baseline)
